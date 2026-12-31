//! The set of zones served by this node, with atomic snapshot swaps.
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use dns_config::{Config, ZoneConfig, ZoneType};
use dns_core::names::Suffixes;
use dns_core::proto::rr::{LowerName, Name, RData, Record};
use dns_core::tsig::{KeyRing, TsigKey, now};
use ipnet::IpNet;
use serde::Serialize;

use crate::alias::{AliasStatus, Found, Table};
use crate::journal::{Diff, Journal};
use crate::zone::{Zone, ZoneRef};

// Persisted signatures depend on signing implementation details, not only on
// keys and expiration times. Bump this marker on any incompatible signer fix
// to prevent reusing previously generated, cryptographically invalid RRSIGs.
const SIGNED_CACHE_FORMAT: &str = "; EasyDNS signed cache format 2 (DNSSEC 0.1.5)";

/// Role of a zone on this node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ZoneKind {
    Primary,
    Secondary,
}

/// Observable zone state (API, metrics, `easydns zones show`).
#[derive(Debug, Clone, Default, Serialize)]
pub struct ZoneStatus {
    pub serial: Option<u32>,
    pub loaded: bool,
    pub expired: bool,
    pub records: usize,
    pub source: Option<String>,
    pub last_refresh_unix: Option<u64>,
    pub last_success_unix: Option<u64>,
    pub next_refresh_unix: Option<u64>,
    pub expires_at_unix: Option<u64>,
    pub last_error: Option<String>,
    pub notifies_sent: u64,
    pub notifies_failed: u64,
}

/// One transfer (in or out) for the history endpoint.
#[derive(Debug, Clone, Serialize)]
pub struct TransferEvent {
    pub time_unix: u64,
    pub direction: &'static str,
    pub kind: String,
    pub peer: String,
    pub serial: Option<u32>,
    pub records: usize,
    pub ok: bool,
    pub error: Option<String>,
    pub duration_ms: u64,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Changes whenever any zone snapshot is published or a zone expires/recovers. Caches of
/// encoded answers compare it to detect stale entries.
static DATA_GENERATION: AtomicU64 = AtomicU64::new(1);

/// Current zone data generation.
pub fn data_generation() -> u64 {
    DATA_GENERATION.load(Ordering::Acquire)
}

fn bump_data_generation() {
    DATA_GENERATION.fetch_add(1, Ordering::AcqRel);
}

/// A served zone (primary or secondary).
pub struct ZoneEntry {
    pub name: Name,
    pub lname: LowerName,
    pub kind: ZoneKind,
    pub config: ZoneConfig,
    pub views: Vec<String>,
    data: RwLock<Option<ZoneRef>>,
    expired: AtomicBool,
    /// Per-server generation shared by all entries in the owning ZoneStore.
    generation: Arc<AtomicU64>,
    pub journal: Mutex<Journal>,
    status: Mutex<ZoneStatus>,
    history: Mutex<VecDeque<TransferEvent>>,
    /// Wakes the secondary refresh task (NOTIFY / manual sync).
    pub refresh_trigger: tokio::sync::Notify,
    /// A manual sync and a scheduled refresh must not interleave disk writes.
    pub refresh_lock: tokio::sync::Mutex<()>,
    pub shutdown: AtomicBool,
    write_lock: Mutex<()>,
    pub transfer_acl: Vec<IpNet>,
    pub notify_acl: Vec<IpNet>,
    pub update_acl: Vec<IpNet>,
    /// Clients whose updates a secondary relays to its primaries.
    pub update_forwarding_acl: Vec<IpNet>,
    pub transfer_key: Option<TsigKey>,
    pub notify_key: Option<TsigKey>,
    pub client_key: Option<TsigKey>,
    /// Transfers over TLS (secondary).
    pub transfer_tls: Option<TransferTls>,
    pub update_keys: Vec<TsigKey>,
    pub update_policy: Vec<crate::update::PolicyRule>,
    /// Primary: zone file. Secondary: snapshot file.
    pub file: PathBuf,
    pub notify_count: AtomicU64,
    /// Queries answered from this zone since the server started (kept across reloads).
    pub queries: Arc<AtomicU64>,
    pub max_records: usize,
    /// DNSSEC signer (primary zones with `dnssec:`).
    signer: Mutex<Option<crate::signing::ZoneSigner>>,
    /// The zone as it is edited, when what is published differs from it: signed zones and
    /// zones with ANAME. Its serial is always the published one.
    source: Mutex<Option<ZoneRef>>,
    /// Addresses of ANAME targets. Changed only while `write_lock` is held.
    aliases: Mutex<Table>,
    alias_table_file: PathBuf,
    /// Published version of an unsigned zone with ANAME, so that a restart continues with
    /// the same serial.
    alias_file: PathBuf,
    signed_file: PathBuf,
    keys_dir: Option<PathBuf>,
}

/// Outcome of an atomic full-zone replacement.
/// `unchanged` is important for REST clients: a successful no-op must not be
/// reported as an edit which was written to disk.
pub struct ReplaceOutcome {
    pub serial: u32,
    pub removed: usize,
    pub added: usize,
    pub unchanged: bool,
}

/// Distinguish invalid replacement content from a filesystem failure so the
/// REST API can return an actionable HTTP status instead of always using 422.
pub enum ReplaceError {
    Invalid(String),
    Storage(String),
}

impl std::fmt::Debug for ZoneEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZoneEntry").field("name", &self.name.to_string()).field("kind", &self.kind).finish()
    }
}

fn acl_contains(acl: &[IpNet], ip: IpAddr) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    };
    acl.iter().any(|n| n.contains(&ip))
}

/// Move a server-written file from its pre-0.1.2 location to the current one (together
/// with `<file>.meta.json` when present), so an upgrade keeps using it. Returns the path
/// to use: the new one, or the old one when it could not be moved.
fn migrate_default(new: PathBuf, old: PathBuf, what: &str) -> PathBuf {
    if !new.exists() && old.is_file() {
        let meta = |p: &Path| {
            let mut m = p.as_os_str().to_owned();
            m.push(".meta.json");
            PathBuf::from(m)
        };
        let moved = new
            .parent()
            .map_or(Ok(()), std::fs::create_dir_all)
            .and_then(|_| std::fs::rename(&old, &new))
            .and_then(|_| if meta(&old).exists() { std::fs::rename(meta(&old), meta(&new)) } else { Ok(()) });
        match moved {
            Ok(()) => tracing::info!(from = %old.display(), to = %new.display(), "moved {what} to the new location"),
            Err(e) => {
                tracing::warn!(path = %old.display(), error = %e, "could not move {what}; using the old location");
                return old;
            }
        }
    }
    new
}

/// Default copy of a secondary zone: `<data_dir>/zones/secondary/<zone>.zone`.
///
/// Versions before 0.1.1 kept it in `<data_dir>/secondary/`. An existing old copy (with
/// its `.meta.json`) is moved to the new place, so an upgrade keeps serving the zone from
/// the local copy instead of transferring everything again.
fn default_secondary_file(data_dir: &Path, zone_ascii: &str) -> PathBuf {
    migrate_default(
        data_dir.join("zones").join("secondary").join(format!("{zone_ascii}zone")),
        data_dir.join("secondary").join(format!("{zone_ascii}zone")),
        "secondary zone copy",
    )
}

/// Last signed version of a DNSSEC zone: `<data_dir>/zones/signed/<zone>.zone`.
///
/// Versions before 0.1.2 kept it in `<data_dir>/signed/`; it is moved, so the first start
/// after an upgrade reuses the signatures instead of re-signing under the same serial.
fn default_signed_file(data_dir: &Path, zone_ascii: &str) -> PathBuf {
    migrate_default(
        data_dir.join("zones").join("signed").join(format!("{zone_ascii}zone")),
        data_dir.join("signed").join(format!("{zone_ascii}zone")),
        "signed zone",
    )
}

/// TLS settings of a secondary's transfers, with the CA file resolved.
#[derive(Debug, Clone)]
pub struct TransferTls {
    name: String,
    ca_file: Option<PathBuf>,
    pins: Vec<dns_core::pin::SpkiPin>,
}

impl TransferTls {
    /// Read the CA file (again at every refresh, so a renewed one is picked up).
    pub fn target(&self) -> Result<dns_core::client::TlsTarget, String> {
        let ca = match &self.ca_file {
            Some(p) => Some(std::fs::read(p).map_err(|e| format!("transfer.tls.ca_file {}: {e}", p.display()))?),
            None => None,
        };
        let config = dns_core::pin::transfer_client_config(ca.as_deref(), &self.pins).map_err(|e| e.to_string())?;
        Ok(dns_core::client::TlsTarget { name: self.name.clone(), config })
    }
}

impl ZoneEntry {
    fn new(cfg: &Config, zc: &ZoneConfig, ring: &KeyRing, generation: Arc<AtomicU64>) -> Result<Self, String> {
        let name = dns_core::names::parse_name(&zc.name).map_err(|e| e.to_string())?;
        let key = |k: &Option<String>| -> Result<Option<TsigKey>, String> {
            match k {
                None => Ok(None),
                Some(n) => ring.get_str(n).cloned().map(Some).ok_or_else(|| format!("zone {}: unknown key {n}", zc.name)),
            }
        };
        let mut notify_acl = cfg.expand_acl(&zc.allow_notify)?;
        if notify_acl.is_empty() {
            notify_acl = zc.primaries.iter().map(|a| IpNet::from(a.ip())).collect();
        }
        let kind = match zc.zone_type {
            ZoneType::Primary => ZoneKind::Primary,
            ZoneType::Secondary => ZoneKind::Secondary,
        };
        let file = match (&zc.file, kind) {
            (Some(f), _) => cfg.zone_file_path(f),
            (None, _) => default_secondary_file(&cfg.data_dir(), &name.to_ascii()),
        };
        let journal_path = cfg.data_dir().join("journal").join(format!("{}jnl", name.to_ascii()));
        let mut update_keys = Vec::new();
        for k in &zc.update_keys {
            update_keys.push(ring.get_str(k).cloned().ok_or_else(|| format!("zone {}: unknown key {k}", zc.name))?);
        }
        let keys_dir = zc.dnssec.as_ref().map(|d| cfg.resolve_path(&d.keys_dir));
        let signer = match (&zc.dnssec, &keys_dir) {
            (Some(d), Some(dir)) if zc.zone_type == ZoneType::Primary => {
                Some(crate::signing::ZoneSigner::load(d, dir, &name).map_err(|e| format!("zone {}: {e}", zc.name))?)
            }
            _ => None,
        };
        let signed_file = default_signed_file(&cfg.data_dir(), &name.to_ascii());
        let alias_dir = cfg.data_dir().join("zones").join("alias");
        let alias_table_file = alias_dir.join(format!("{}json", name.to_ascii()));
        Ok(Self {
            aliases: Mutex::new(if kind == ZoneKind::Primary { Table::load(&alias_table_file) } else { Table::default() }),
            alias_table_file,
            alias_file: alias_dir.join(format!("{}zone", name.to_ascii())),
            signer: Mutex::new(signer),
            source: Mutex::new(None),
            signed_file,
            keys_dir,
            lname: LowerName::new(&name),
            name,
            kind,
            config: zc.clone(),
            views: zc.views.clone(),
            data: RwLock::new(None),
            expired: AtomicBool::new(false),
            generation,
            journal: Mutex::new(Journal::load(&journal_path, zc.journal_size)),
            status: Mutex::new(ZoneStatus::default()),
            history: Mutex::new(VecDeque::new()),
            refresh_trigger: tokio::sync::Notify::new(),
            refresh_lock: tokio::sync::Mutex::new(()),
            shutdown: AtomicBool::new(false),
            write_lock: Mutex::new(()),
            transfer_acl: cfg.expand_acl(&zc.transfer_acl)?,
            notify_acl,
            update_acl: cfg.expand_acl(&zc.update_acl)?,
            update_forwarding_acl: cfg.expand_acl(&zc.allow_update_forwarding)?,
            transfer_key: key(&zc.transfer_tsig_key)?,
            notify_key: key(&zc.notify_tsig_key)?,
            client_key: key(&zc.transfer.tsig_key)?,
            transfer_tls: match &zc.transfer.tls {
                None => None,
                Some(t) => Some(TransferTls {
                    name: t.name.trim_end_matches('.').to_string(),
                    ca_file: t.ca_file.as_ref().map(|p| cfg.resolve_path(p)),
                    pins: t.pin_sha256.iter().map(|p| dns_core::pin::parse_pin(p)).collect::<Result<_, _>>()?,
                }),
            },
            update_keys,
            update_policy: crate::update::compile_policy(&zc.update_policy).map_err(|e| format!("zone {}: update_policy: {e}", zc.name))?,
            file,
            notify_count: AtomicU64::new(0),
            queries: Arc::default(),
            max_records: zc.transfer.max_records,
        })
    }

    /// Do the TSIG keys of this zone still have the same secrets?
    fn keys_unchanged(&self, ring: &KeyRing) -> bool {
        let c = &self.config;
        let one = |have: &Option<TsigKey>, name: &Option<String>| have.as_ref() == name.as_deref().and_then(|n| ring.get_str(n));
        one(&self.transfer_key, &c.transfer_tsig_key)
            && one(&self.notify_key, &c.notify_tsig_key)
            && one(&self.client_key, &c.transfer.tsig_key)
            && self.update_keys.iter().zip(&c.update_keys).all(|(k, n)| Some(k) == ring.get_str(n))
    }

    /// Signing was switched on or off: start from what `old` published, so that the serial
    /// goes on and secondaries get the difference. (With other changes the file is simply
    /// read anew.)
    fn continue_from(&self, old: &ZoneEntry) {
        if self.kind == ZoneKind::Primary && old.kind == ZoneKind::Primary && self.is_signed() != old.is_signed() && self.file == old.file {
            *self.data.write().unwrap_or_else(|e| e.into_inner()) = old.snapshot_any();
            let source = lock(&old.source).clone();
            *lock(&self.source) = source;
        }
    }

    /// Current snapshot, or `None` if not loaded / expired.
    pub fn current(&self) -> Option<ZoneRef> {
        if self.expired.load(Ordering::Acquire) {
            return None;
        }
        self.data.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// [`ZoneEntry::current`] for a short look: the zone cannot be replaced meanwhile.
    pub fn read(&self) -> Option<impl std::ops::Deref<Target = Option<ZoneRef>> + '_> {
        if self.expired.load(Ordering::Acquire) {
            return None;
        }
        Some(self.data.read().unwrap_or_else(|e| e.into_inner()))
    }

    /// Snapshot regardless of expiry (for refresh logic and diagnostics).
    pub fn snapshot_any(&self) -> Option<ZoneRef> {
        self.data.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn is_expired(&self) -> bool {
        self.expired.load(Ordering::Acquire)
    }

    pub fn set_expired(&self, v: bool) {
        if self.expired.swap(v, Ordering::AcqRel) != v {
            self.generation.fetch_add(1, Ordering::AcqRel);
            bump_data_generation();
        }
        lock(&self.status).expired = v;
    }

    /// Atomically publish a new snapshot; queries see either the old or the new zone.
    pub fn install(&self, zone: Zone, diffs: Vec<Diff>) {
        let serial = zone.serial();
        let records = zone.record_count();
        {
            let mut j = lock(&self.journal);
            for d in diffs {
                j.push(d);
            }
        }
        *self.data.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(zone));
        self.generation.fetch_add(1, Ordering::AcqRel);
        bump_data_generation();
        let mut st = lock(&self.status);
        st.serial = Some(serial);
        st.loaded = true;
        st.records = records;
    }

    pub fn status(&self) -> ZoneStatus {
        lock(&self.status).clone()
    }

    pub fn update_status(&self, f: impl FnOnce(&mut ZoneStatus)) {
        f(&mut lock(&self.status));
    }

    pub fn record_transfer(&self, ev: TransferEvent) {
        let mut h = lock(&self.history);
        if h.len() >= 100 {
            h.pop_front();
        }
        h.push_back(ev);
    }

    pub fn transfers(&self) -> Vec<TransferEvent> {
        lock(&self.history).iter().cloned().collect()
    }

    pub fn transfer_allowed_from(&self, ip: IpAddr) -> bool {
        acl_contains(&self.transfer_acl, ip)
    }
    pub fn notify_allowed_from(&self, ip: IpAddr) -> bool {
        acl_contains(&self.notify_acl, ip)
    }
    /// Whether `ip` is in `update_acl` (true when the list is empty).
    pub fn update_allowed_from(&self, ip: IpAddr) -> bool {
        self.update_acl.is_empty() || acl_contains(&self.update_acl, ip)
    }

    /// Whether a secondary relays an UPDATE from `ip` to its primaries.
    pub fn forwards_update_from(&self, ip: IpAddr) -> bool {
        self.kind == ZoneKind::Secondary && !self.update_forwarding_acl.is_empty() && acl_contains(&self.update_forwarding_acl, ip)
    }

    pub fn visible_in(&self, view: Option<&str>) -> bool {
        self.views.is_empty() || view.is_some_and(|v| self.views.iter().any(|x| x == v))
    }

    // ---------------- Primary operations ----------------

    pub fn is_signed(&self) -> bool {
        lock(&self.signer).is_some()
    }

    /// Editable primary source, excluding automatically generated DNSSEC data.
    /// The published signed snapshot is only suitable for querying/transfer,
    /// not as the input to the full-zone editor.
    pub fn editable_primary_snapshot(&self) -> Option<(Zone, u32)> {
        if self.kind != ZoneKind::Primary {
            return None;
        }
        // Keep the content and its ETag consistent under concurrent updates.
        let _g = lock(&self.write_lock);
        let cur = self.current()?;
        let src = lock(&self.source).clone();
        Some(((*src.unwrap_or_else(|| Arc::clone(&cur))).clone(), cur.serial()))
    }

    /// The zone as record editors see it: what is published, but with ANAME records instead
    /// of the addresses that stand for them. Its serial is the published one.
    pub fn editing_view(&self) -> Option<ZoneRef> {
        let _g = (self.kind == ZoneKind::Primary).then(|| lock(&self.write_lock));
        let cur = self.current()?;
        let Some(src) = lock(&self.source).clone().filter(|s| s.has_aname()) else { return Some(cur) };
        if !self.is_signed() {
            return Some(src);
        }
        let mut recs = src.all_records();
        cur.for_each_record(|r| {
            if dns_core::dnssec::is_dnssec_type(r.record_type()) {
                recs.push(r);
            }
        });
        Zone::from_records(&self.name, recs).ok().map(Arc::new)
    }

    // ---------------- ANAME ----------------

    fn alias_names(src: &Zone) -> Vec<Name> {
        crate::alias::records(src).unwrap_or_default().into_iter().map(|(_, _, t)| t).collect()
    }

    /// ANAME targets to look up at `now`.
    pub fn aliases_due(&self, now: u64) -> Vec<Name> {
        let Some(src) = lock(&self.source).clone().filter(|s| s.has_aname()) else { return Vec::new() };
        let table = lock(&self.aliases);
        let mut names = Self::alias_names(&src);
        names.sort();
        names.dedup();
        names.retain(|n| table.get(n).is_none_or(|t| t.next_unix <= now));
        names
    }

    /// ANAME records with the state of their targets.
    pub fn alias_status(&self) -> Vec<AliasStatus> {
        let Some(src) = lock(&self.source).clone().filter(|s| s.has_aname()) else { return Vec::new() };
        let table = lock(&self.aliases);
        crate::alias::records(&src)
            .unwrap_or_default()
            .into_iter()
            .map(|(name, ttl, target)| {
                let t = table.get(&target).cloned().unwrap_or_default();
                AliasStatus {
                    name: name.to_string(),
                    target: target.to_string(),
                    ttl,
                    addresses: t.addresses,
                    checked_unix: t.checked_unix,
                    changed_unix: t.changed_unix,
                    next_unix: (t.next_unix != 0).then_some(t.next_unix),
                    error: t.error,
                }
            })
            .collect()
    }

    /// Is the target of a record about to be added unknown so far?
    pub fn alias_unknown(&self, target: &Name) -> bool {
        self.kind == ZoneKind::Primary && !lock(&self.aliases).contains(target)
    }

    /// Remember addresses for a record about to be added, so that its first version is
    /// published with them. Targets in use are left to [`Self::apply_aliases`].
    pub fn learn_aliases(&self, found: Vec<(Name, Found)>) {
        let _g = lock(&self.write_lock);
        let used = lock(&self.source).clone().map(|s| Self::alias_names(&s)).unwrap_or_default();
        let mut table = lock(&self.aliases);
        for (target, f) in found {
            if !table.contains(&target) && !used.iter().any(|u| crate::alias::key(u) == crate::alias::key(&target)) {
                table.update(&target, f, now());
            }
        }
    }

    /// Take over looked-up addresses. Publishes a new version of the zone when some of them
    /// changed, and returns whether it did.
    pub fn apply_aliases(&self, found: Vec<(Name, Found)>) -> Result<bool, String> {
        let _g = lock(&self.write_lock);
        let Some(src) = lock(&self.source).clone().filter(|s| s.has_aname()) else { return Ok(false) };
        let before = {
            let mut table = lock(&self.aliases);
            let before = table.clone();
            let mut changed = false;
            for (target, f) in found {
                changed |= table.update(&target, f, now());
            }
            if !changed {
                return Ok(false);
            }
            before
        };
        let signer = lock(&self.signer);
        let Some(cur) = self.snapshot_any() else { return Ok(false) };
        let serial = dns_core::serial::next_serial(cur.serial(), self.config.serial_strategy, now());
        if let Err(e) = self.publish_derived(signer.as_ref(), (*src).clone(), serial) {
            // the next lookup must see the difference again
            *lock(&self.aliases) = before;
            return Err(e);
        }
        tracing::info!(zone = %self.name, serial, "addresses of ANAME targets changed");
        Ok(true)
    }

    /// What is published for `src`, if that is something else than `src` itself.
    fn render(&self, signer: Option<&crate::signing::ZoneSigner>, src: &Zone) -> Result<Option<Zone>, String> {
        let expanded =
            if src.has_aname() { Some(crate::alias::expand(src, &lock(&self.aliases)).map_err(|e| e.to_string())?) } else { None };
        match signer {
            Some(s) => s.sign(expanded.as_ref().unwrap_or(src), now() as u32).map(Some),
            None => Ok(expanded),
        }
    }

    /// Write what a restart needs to continue with `served`.
    fn persist_derived(&self, signed: bool, src: &Zone, served: &Zone) -> Result<(), String> {
        if signed {
            self.persist_signed(served)?;
        } else {
            let text = dns_core::zonefile::emit(&self.name, &served.all_records());
            dns_core::zonefile::atomic_write(&self.alias_file, text.as_bytes())
                .map_err(|e| format!("cannot save {}: {e}", self.alias_file.display()))?;
        }
        if src.has_aname() {
            let mut table = lock(&self.aliases);
            table.retain(&Self::alias_names(src));
            table.save(&self.alias_table_file)?;
        }
        Ok(())
    }

    /// The zone file alone describes the zone again.
    fn drop_alias_files(&self) {
        for f in [&self.alias_file, &self.alias_table_file] {
            match std::fs::remove_file(f) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    tracing::warn!(path = %f.display(), error = %e, "cannot remove a file that is not needed any more");
                }
                _ => {}
            }
        }
    }

    /// Journal entry for `old` -> `new`, with the edited form for zones with ANAME.
    fn diff_for(old: &Zone, new: &Zone, old_src: Option<&Zone>, new_src: &Zone) -> Diff {
        let (rm, add) = old.diff(new);
        let mut d = Diff::new(old.soa().clone(), new.soa().clone(), rm, add);
        let old_src = old_src.unwrap_or(old);
        if old_src.has_aname() || new_src.has_aname() {
            d.edited = Some(old_src.diff(new_src));
        }
        d
    }

    /// Replace the *entire* primary source. Unlike `modify`, this preserves
    /// changes to SOA fields other than the serial. The serial ETag is checked
    /// while holding the same write lock as the disk write, preventing an edit
    /// made just after the HTTP handler's preflight check from being lost.
    ///
    /// `Ok(None)` means the expected serial is stale. No file is touched.
    pub fn replace_primary(&self, desired: Zone, expected_serial: u32) -> Result<Option<ReplaceOutcome>, ReplaceError> {
        if self.kind != ZoneKind::Primary {
            return Err(ReplaceError::Invalid("zone is not a primary zone".into()));
        }
        let _g = lock(&self.write_lock);
        let cur = self.snapshot_any().ok_or_else(|| ReplaceError::Invalid("zone not loaded".into()))?;
        if cur.serial() != expected_serial {
            return Ok(None);
        }
        if self.is_signed() && desired.all_records().iter().any(|r| dns_core::dnssec::is_dnssec_type(r.record_type())) {
            return Err(ReplaceError::Invalid("signed-zone replacement must contain only editable source records; export the zone again to remove generated DNSSEC records".into()));
        }
        let old_src = lock(&self.source).clone();
        if self.is_signed() && old_src.is_none() {
            return Err(ReplaceError::Invalid("signed zone source not loaded".into()));
        }
        let base = old_src.clone().unwrap_or_else(|| Arc::clone(&cur));
        let (rm, add) = base.diff(&desired);
        let mut proposed_soa = desired.soa().clone();
        let requested_serial = desired.serial();
        if let RData::SOA(soa) = &mut proposed_soa.data {
            soa.serial = cur.serial();
        }
        let soa_changed = &proposed_soa != base.soa();
        let serial_changed = requested_serial != cur.serial();
        if serial_changed && !dns_core::serial::is_newer(requested_serial, cur.serial()) {
            return Err(ReplaceError::Invalid(format!(
                "requested SOA serial {requested_serial} is not newer than current serial {}",
                cur.serial()
            )));
        }
        if rm.is_empty() && add.is_empty() && !soa_changed && !serial_changed {
            return Ok(Some(ReplaceOutcome { serial: cur.serial(), removed: 0, added: 0, unchanged: true }));
        }
        let new_serial =
            if serial_changed { requested_serial } else { dns_core::serial::next_serial(cur.serial(), self.config.serial_strategy, now()) };
        let mut soa = desired.soa().clone();
        if let RData::SOA(s) = &mut soa.data {
            s.serial = new_serial;
        }
        let new_src = desired.with_soa(soa).map_err(|e| ReplaceError::Invalid(e.to_string()))?;

        // Validate that the published form (signatures, ANAME addresses) can be produced
        // *before* changing the authoritative source file. On a failure the live zone and
        // its source file must both remain unchanged.
        let served = self.render(lock(&self.signer).as_ref(), &new_src).map_err(ReplaceError::Invalid)?;
        self.commit(&cur, old_src.as_deref(), new_src, served).map_err(ReplaceError::Storage)?;
        Ok(Some(ReplaceOutcome { serial: new_serial, removed: rm.len(), added: add.len(), unchanged: false }))
    }

    /// Save an edited zone and publish it.
    fn commit(&self, cur: &Zone, old_src: Option<&Zone>, new_src: Zone, served: Option<Zone>) -> Result<(), String> {
        // The published copy is written first: it is expendable if the subsequent
        // source-file write fails, whereas the source must never be published
        // without a durably written published copy.
        if let Some(z) = &served {
            self.persist_derived(self.is_signed(), &new_src, z)?;
        }
        let text = dns_core::zonefile::emit(&self.name, &new_src.all_records());
        dns_core::zonefile::atomic_write(&self.file, text.as_bytes())
            .map_err(|e| format!("could not save zone file {}: {e}", self.file.display()))?;
        if old_src.is_some_and(Zone::has_aname) && !new_src.has_aname() {
            self.drop_alias_files();
        }
        let diff = Self::diff_for(cur, served.as_ref().unwrap_or(&new_src), old_src, &new_src);
        match served {
            Some(z) => {
                self.install(z, vec![diff]);
                *lock(&self.source) = Some(Arc::new(new_src));
            }
            None => {
                *lock(&self.source) = None;
                self.install(new_src, vec![diff]);
            }
        }
        Ok(())
    }

    /// DS records to publish in the parent (signed zones).
    pub fn ds_records(&self) -> Vec<Record> {
        lock(&self.signer).as_ref().map(|s| s.ds_records(&self.name)).unwrap_or_default()
    }

    /// DNSSEC key states (signed zones).
    pub fn dnssec_status(&self) -> Option<serde_json::Value> {
        let g = lock(&self.signer);
        let s = g.as_ref()?;
        let t = now();
        Some(serde_json::json!({
            "denial": if s.nsec3.is_some() { "nsec3" } else { "nsec" },
            "nsec3": s.nsec3.as_ref().map(|p| serde_json::json!({ "iterations": p.iterations, "salt": data_encoding::HEXLOWER.encode(&p.salt), "opt_out": p.opt_out })),
            "keys": s.key_status(t),
            "ds": s.ds_records(&self.name).iter().map(|r| r.data.to_string()).collect::<Vec<_>>(),
            "pending_ds": s.pending_ds(&self.name, t).iter().map(|(tag, _)| *tag).collect::<Vec<_>>(),
            "next_key_event": s.next_key_event(t),
        }))
    }

    /// KSK successors waiting for their DS at the parent, with the expected DS records.
    pub fn pending_ds(&self) -> Vec<(u16, Record)> {
        lock(&self.signer).as_ref().map(|s| s.pending_ds(&self.name, now())).unwrap_or_default()
    }

    /// The parent publishes the DS of key `tag` (KSK rollover continues).
    pub fn mark_ds_seen(&self, tag: u16) -> Result<bool, String> {
        match lock(&self.signer).as_mut() {
            Some(s) => s.mark_ds_seen(tag, now()),
            None => Ok(false),
        }
    }

    /// Parent servers configured for DS checks.
    pub fn parental_agents(&self) -> Vec<std::net::SocketAddr> {
        self.config.dnssec.as_ref().map(|d| d.parental_agents.clone()).unwrap_or_default()
    }

    fn with_serial(zone: &Zone, serial: u32) -> Result<Zone, String> {
        let mut soa = zone.soa().clone();
        if let RData::SOA(s) = &mut soa.data {
            s.serial = serial;
        }
        zone.with_soa(soa).map_err(|e| e.to_string())
    }

    fn persist_signed(&self, z: &Zone) -> Result<(), String> {
        let text = format!("{SIGNED_CACHE_FORMAT}\n{}", dns_core::zonefile::emit(&self.name, &z.all_records()));
        dns_core::zonefile::atomic_write(&self.signed_file, text.as_bytes())
            .map_err(|e| format!("cannot persist DNSSEC signed zone {}: {e}", self.signed_file.display()))
    }

    fn signed_cache_current(&self) -> bool {
        use std::io::BufRead as _;
        let Ok(file) = std::fs::File::open(&self.signed_file) else { return false };
        let mut line = String::new();
        std::io::BufReader::new(file).read_line(&mut line).is_ok() && line.trim_end() == SIGNED_CACHE_FORMAT
    }

    /// Publish `src` with `serial`: signed, and with addresses in place of ANAME records.
    fn publish_derived(&self, signer: Option<&crate::signing::ZoneSigner>, src: Zone, serial: u32) -> Result<(), String> {
        let src = Self::with_serial(&src, serial)?;
        let served = match self.render(signer, &src)? {
            Some(z) => z,
            None => src.clone(),
        };
        let old_src = lock(&self.source).clone();
        let diffs = match self.snapshot_any() {
            Some(old) => vec![Self::diff_for(&old, &served, old_src.as_deref(), &src)],
            None => Vec::new(),
        };
        self.persist_derived(signer.is_some(), &src, &served)?;
        self.install(served, diffs);
        *lock(&self.source) = Some(Arc::new(src));
        Ok(())
    }

    /// (Re)load a primary zone from its file. Returns `Ok(true)` if a new version was published.
    pub fn load_primary_file(&self) -> Result<bool, String> {
        let _g = lock(&self.write_lock);
        let signed = self.is_signed();
        let keep = |r: &Record| !(signed && dns_core::dnssec::is_dnssec_type(r.record_type()));
        let new = Zone::from_file(&self.file, &self.name, usize::MAX, &keep).map_err(|e| format!("{}: {e}", self.file.display()))?;
        // Without ANAME left, the serial in the file may still be behind the published one.
        let signing_ended = !new.is_signed() && self.snapshot_any().is_some_and(|z| z.is_signed());
        if signed || new.has_aname() || self.alias_file.is_file() || signing_ended {
            let changed = self.load_derived(new)?;
            self.loaded_from_file();
            return Ok(changed);
        }
        let cur = self.snapshot_any();
        let changed = match &cur {
            None => {
                self.install(new, Vec::new());
                true
            }
            Some(old) => {
                let (rm, add) = old.diff(&new);
                let soa_changed = old.soa().data != new.soa().data;
                if rm.is_empty() && add.is_empty() && !soa_changed {
                    false
                } else if !dns_core::serial::is_newer(new.serial(), old.serial()) {
                    return Err(format!(
                        "zone {} changed but SOA serial {} is not newer than {} - keeping the old version",
                        self.name,
                        new.serial(),
                        old.serial()
                    ));
                } else {
                    let diff = Diff::new(old.soa().clone(), new.soa().clone(), rm, add);
                    self.install(new, vec![diff]);
                    true
                }
            }
        };
        self.loaded_from_file();
        Ok(changed)
    }

    fn loaded_from_file(&self) {
        self.update_status(|s| {
            s.source = Some(self.file.display().to_string());
            s.last_success_unix = Some(now());
            s.last_error = None;
        });
    }

    /// Load a zone whose published form is made from the file: signed, with ANAME, or both.
    /// The published serial moves on by itself, so a serial in the file that is behind it
    /// is no error.
    fn load_derived(&self, src: Zone) -> Result<bool, String> {
        // refresh keys from disk (rollover: keys added/removed)
        if let (Some(dir), Some(d)) = (&self.keys_dir, &self.config.dnssec) {
            let fresh = crate::signing::ZoneSigner::load(d, dir, &self.name)?;
            *lock(&self.signer) = Some(fresh);
        }
        let signer_guard = lock(&self.signer);
        let signer = signer_guard.as_ref();
        let t = now() as u32;
        let same = |a: &Zone, b: &Zone| {
            let (rm, add) = a.diff(b);
            rm.is_empty() && add.is_empty() && a.same_soa_fields(b)
        };
        let signatures_ok = |z: &Zone| signer.is_none_or(|s| s.keys_match(z, t) && !s.needs_resign(z, t));
        let previous = match self.snapshot_any() {
            Some(cur) => {
                let unchanged = lock(&self.source).as_ref().is_some_and(|s| same(s, &src));
                let ended = signer.is_none() && cur.is_signed() != src.is_signed();
                if unchanged && !ended && signatures_ok(&cur) && !dns_core::serial::is_newer(src.serial(), cur.serial()) {
                    return Ok(false);
                }
                Some(cur.serial())
            }
            // Startup: reuse the saved published zone if it matches the source and keys.
            None => {
                let file = if signer.is_some() { &self.signed_file } else { &self.alias_file };
                let saved = if file.is_file() { Zone::from_file(file, &self.name, usize::MAX, &|_| true).ok() } else { None };
                if let Some(saved) = saved {
                    let serial = saved.serial();
                    let expected =
                        if src.has_aname() { Some(crate::alias::expand(&src, &lock(&self.aliases)).map_err(|e| e.to_string())?) } else { None };
                    let expected = expected.as_ref().unwrap_or(&src);
                    let matches = match signer {
                        Some(_) => self.signed_cache_current() && saved.without_dnssec().is_ok_and(|z| same(&z, expected)),
                        None => same(&saved, expected),
                    };
                    if matches && signatures_ok(&saved) && !dns_core::serial::is_newer(src.serial(), serial) {
                        self.install(saved, Vec::new());
                        *lock(&self.source) = Some(Arc::new(Self::with_serial(&src, serial)?));
                        tracing::info!(zone = %self.name, serial, "loaded the saved published zone");
                        return Ok(true);
                    }
                    Some(serial)
                } else {
                    None
                }
            }
        };
        let serial = match previous {
            Some(p) if !dns_core::serial::is_newer(src.serial(), p) => p.wrapping_add(1),
            _ => src.serial(),
        };
        self.publish_derived(signer, src, serial)?;
        // An unsigned zone without ANAME whose file has caught up needs no published copy.
        let done = lock(&self.source).as_ref().is_some_and(|s| !s.has_aname()) && signer.is_none();
        if done && !previous.is_some_and(|p| serial == p.wrapping_add(1)) {
            self.drop_alias_files();
            *lock(&self.source) = None;
        }
        Ok(true)
    }

    /// Run the key rollover plan, then re-sign when signatures approach expiry or the key
    /// set changed. Returns `true` when re-signed.
    pub fn resign_if_needed(&self) -> Result<bool, String> {
        let _g = lock(&self.write_lock);
        let mut signer_guard = lock(&self.signer);
        let (Some(signer), Some(cur)) = (signer_guard.as_mut(), self.snapshot_any()) else { return Ok(false) };
        let Some(src) = lock(&self.source).clone() else { return Ok(false) };
        let t = now();
        let max_ttl = src.max_ttl();
        for line in signer.rollover_step(&self.name, src.soa().ttl, max_ttl, t)? {
            tracing::warn!(zone = %self.name, "DNSSEC rollover: {line}");
        }
        if signer.keys_match(&cur, t as u32) && !signer.needs_resign(&cur, t as u32) {
            return Ok(false);
        }
        let serial = dns_core::serial::next_serial(cur.serial(), self.config.serial_strategy, now());
        self.publish_derived(Some(signer), (*src).clone(), serial)?;
        tracing::info!(zone = %self.name, serial, "zone re-signed");
        Ok(true)
    }

    /// Apply a change to a primary zone (API / dynamic update): bump the serial, validate,
    /// persist the zone file atomically, publish and record the IXFR diff.
    /// Returns the new serial.
    pub fn modify(&self, removed: &[Record], added: &[Record]) -> Result<u32, String> {
        // DDNS uses unconditional modifications; REST must use modify_if_serial.
        self.modify_inner(None, removed, added).map(|s| s.expect("unconditional modification cannot conflict"))
    }

    /// REST compare-and-swap. Check the expected SOA serial while holding the
    /// same lock used for the zone file and snapshot update.
    /// `Ok(None)` means conflict (HTTP 412); neither disk nor memory changed.
    pub fn modify_if_serial(&self, expected_serial: u32, removed: &[Record], added: &[Record]) -> Result<Option<u32>, String> {
        self.modify_inner(Some(expected_serial), removed, added)
    }

    fn modify_inner(&self, expected_serial: Option<u32>, removed: &[Record], added: &[Record]) -> Result<Option<u32>, String> {
        if self.kind != ZoneKind::Primary {
            return Err("zone is not a primary zone".into());
        }
        let _g = lock(&self.write_lock);
        let cur = self.snapshot_any().ok_or("zone not loaded")?;
        if expected_serial.is_some_and(|s| s != cur.serial()) {
            return Ok(None);
        }
        if removed.iter().chain(added.iter()).any(|r| self.is_signed() && dns_core::dnssec::is_dnssec_type(r.record_type())) {
            return Err("DNSSEC records of a signed zone are managed automatically".into());
        }
        let old_src = lock(&self.source).clone();
        if self.is_signed() && old_src.is_none() {
            return Err("source not loaded".into());
        }
        let base = old_src.clone().unwrap_or_else(|| Arc::clone(&cur));
        let mut soa = base.soa().clone();
        let new_serial = dns_core::serial::next_serial(cur.serial(), self.config.serial_strategy, now());
        if let RData::SOA(s) = &mut soa.data {
            s.serial = new_serial;
        } else {
            return Err("invalid SOA".into());
        }
        let new_src = base.apply(removed, added, soa, usize::MAX).map_err(|e| e.to_string())?;
        let (rm, add) = base.diff(&new_src);
        if rm.is_empty() && add.is_empty() {
            return Ok(Some(cur.serial()));
        }
        // Produce the published form *before* touching the primary source file. If that or
        // writing it fails, reject the request with both source and live snapshot unchanged.
        let served = self.render(lock(&self.signer).as_ref(), &new_src)?;
        self.commit(&cur, old_src.as_deref(), new_src, served)?;
        Ok(Some(new_serial))
    }

    /// Send NOTIFY to all configured targets (fire-and-forget, with retries).
    pub fn send_notifies(self: &Arc<Self>) {
        let Some(zone) = self.current() else { return };
        for target in self.config.notify.clone() {
            let me = Arc::clone(self);
            let soa = zone.soa().clone();
            tokio::spawn(async move {
                let mut ok = false;
                for attempt in 0..3u32 {
                    match dns_core::client::notify(target, &me.name, Some(&soa), me.notify_key.as_ref(), Duration::from_secs(2)).await {
                        Ok(rc) => {
                            tracing::info!(zone = %me.name, %target, rcode = %rc, "NOTIFY acknowledged");
                            ok = true;
                            break;
                        }
                        Err(e) => {
                            tracing::warn!(zone = %me.name, %target, attempt, error = %e, "NOTIFY failed");
                            tokio::time::sleep(Duration::from_secs(1 << attempt)).await;
                        }
                    }
                }
                me.notify_count.fetch_add(1, Ordering::Relaxed);
                me.update_status(|s| if ok { s.notifies_sent += 1 } else { s.notifies_failed += 1 });
            });
        }
    }
}

/// All zones served by the node.
#[derive(Debug, Default)]
pub struct ZoneStore {
    zones: Vec<Arc<ZoneEntry>>,
    /// Positions in `zones` by name (one name can have a zone per view).
    by_name: HashMap<Box<[u8]>, Vec<usize>, foldhash::fast::RandomState>,
    /// One generation per running server, preserved across configuration reloads.
    generation: Arc<AtomicU64>,
}

impl ZoneStore {
    /// Build the store from configuration, reusing unchanged entries from `previous`
    /// (so running secondary tasks and loaded data survive a reload).
    pub fn build(cfg: &Config, ring: &KeyRing, previous: Option<&ZoneStore>) -> Result<(Self, Vec<Arc<ZoneEntry>>, Vec<String>), String> {
        let generation = previous.map_or_else(|| Arc::new(AtomicU64::new(1)), |p| Arc::clone(&p.generation));
        let mut zones = Vec::new();
        let mut fresh = Vec::new();
        let mut reload_errors = Vec::new();
        for zc in &cfg.zones {
            let reuse =
                previous.and_then(|p| p.zones.iter().find(|e| serde_json::to_string(&e.config).ok() == serde_json::to_string(zc).ok()));
            // a key that was replaced under the same name needs a new entry too
            match reuse.filter(|e| e.keys_unchanged(ring)) {
                Some(e) => {
                    if e.kind == ZoneKind::Primary {
                        match e.load_primary_file() {
                            Ok(true) => e.send_notifies(),
                            Ok(false) => {}
                            Err(err) => {
                                tracing::error!(zone = %e.name, error = %err, "reload failed; keeping previous version");
                                reload_errors.push(format!("{}: {err}", e.name));
                                e.update_status(|s| s.last_error = Some(err));
                            }
                        }
                    }
                    zones.push(Arc::clone(e));
                }
                None => {
                    let mut e = ZoneEntry::new(cfg, zc, ring, Arc::clone(&generation))?;
                    if let Some(old) = previous.and_then(|p| p.zones.iter().find(|z| z.lname == e.lname && z.views == e.views)) {
                        e.queries = Arc::clone(&old.queries);
                        e.continue_from(old);
                    }
                    let e = Arc::new(e);
                    match e.kind {
                        ZoneKind::Primary => {
                            e.load_primary_file().map_err(|err| format!("zone {}: {err}", e.name))?;
                        }
                        ZoneKind::Secondary => crate::secondary::load_snapshot(&e),
                    }
                    fresh.push(Arc::clone(&e));
                    zones.push(e);
                }
            }
        }
        if let Some(p) = previous {
            for old in &p.zones {
                if !zones.iter().any(|z| Arc::ptr_eq(z, old)) {
                    old.shutdown.store(true, Ordering::Release);
                    old.refresh_trigger.notify_one();
                }
            }
        }
        let mut by_name: HashMap<Box<[u8]>, Vec<usize>, _> = HashMap::default();
        for (i, z) in zones.iter().enumerate() {
            by_name.entry(Suffixes::new(&z.lname).full().into()).or_default().push(i);
        }
        Ok((Self { zones, by_name, generation }, fresh, reload_errors))
    }

    /// Generation counter of this server's zones, suitable for an encoded-answer cache.
    /// Changes to zones owned by another server never invalidate this one.
    pub fn generation_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.generation)
    }

    /// Longest-match zone for `qname` visible in `view`.
    pub fn find(&self, qname: &LowerName, view: Option<&str>) -> Option<Arc<ZoneEntry>> {
        self.find_wire(&Suffixes::new(qname), 0, view).cloned()
    }

    /// The same for `qname` without its first `skip` labels.
    fn find_wire(&self, qname: &Suffixes, skip: usize, view: Option<&str>) -> Option<&Arc<ZoneEntry>> {
        (skip..=qname.labels()).find_map(|i| self.by_name.get(qname.suffix(i))?.iter().rev().map(|&z| &self.zones[z]).find(|z| z.visible_in(view)))
    }

    /// [`ZoneStore::find_for`] without copies of names and handles.
    pub fn find_for_wire(&self, qname: &Suffixes, qtype: dns_core::proto::rr::RecordType, view: Option<&str>) -> Option<&Arc<ZoneEntry>> {
        let z = self.find_wire(qname, 0, view)?;
        if qtype == dns_core::proto::rr::RecordType::DS && qname.labels() > 0 && usize::from(z.lname.num_labels()) == qname.labels() {
            return self.find_wire(qname, 1, view).or(Some(z));
        }
        Some(z)
    }

    /// The zone that answers `qname`/`qtype`: DS records belong to the parent side of a
    /// zone cut, so with both zones here the parent answers (RFC 4035 section 3.1.4.1).
    pub fn find_for(&self, qname: &LowerName, qtype: dns_core::proto::rr::RecordType, view: Option<&str>) -> Option<Arc<ZoneEntry>> {
        let z = self.find(qname, view)?;
        if qtype == dns_core::proto::rr::RecordType::DS && z.lname == *qname && !qname.is_root() {
            return self.find(&qname.base_name(), view).or(Some(z));
        }
        Some(z)
    }

    /// Exact zone by name (any view).
    pub fn get(&self, name: &Name) -> Option<Arc<ZoneEntry>> {
        let l = LowerName::new(name);
        self.zones.iter().find(|z| z.lname == l).cloned()
    }

    pub fn all(&self) -> &[Arc<ZoneEntry>] {
        &self.zones
    }
}

pub(crate) fn status_lock(e: &ZoneEntry) -> std::sync::MutexGuard<'_, ZoneStatus> {
    lock(&e.status)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod migration_tests {
    use super::*;

    #[test]
    fn old_secondary_copy_is_moved_to_new_location() {
        let d = std::env::temp_dir().join(format!("edns-sec-mig-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("secondary")).unwrap();
        std::fs::write(d.join("secondary/example.com.zone"), "zone").unwrap();
        std::fs::write(d.join("secondary/example.com.zone.meta.json"), "{}").unwrap();
        let p = default_secondary_file(&d, "example.com.");
        assert_eq!(p, d.join("zones/secondary/example.com.zone"));
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "zone");
        assert!(d.join("zones/secondary/example.com.zone.meta.json").is_file());
        assert!(!d.join("secondary/example.com.zone").exists());
        // second call: nothing to move, same path
        assert_eq!(default_secondary_file(&d, "example.com."), p);
        // no old copy at all: new path
        assert_eq!(default_secondary_file(&d, "example.net."), d.join("zones/secondary/example.net.zone"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn old_signed_zone_is_moved_to_new_location() {
        let d = std::env::temp_dir().join(format!("edns-sig-mig-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("signed")).unwrap();
        std::fs::write(d.join("signed/example.com.zone"), "signed").unwrap();
        let p = default_signed_file(&d, "example.com.");
        assert_eq!(p, d.join("zones/signed/example.com.zone"));
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "signed");
        assert!(!d.join("signed/example.com.zone").exists());
        assert_eq!(default_signed_file(&d, "example.net."), d.join("zones/signed/example.net.zone"));
        let _ = std::fs::remove_dir_all(&d);
    }
}
