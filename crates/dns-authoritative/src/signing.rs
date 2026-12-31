//! Online DNSSEC signing of primary zones (RFC 4033-4035) with NSEC or NSEC3 (RFC 5155,
//! parameters per RFC 9276) denial of existence.
//!
//! Keys live in `keys_dir` as `<zone>.<tag>.<ksk|zsk|csk>.key` (PKCS#8). A KSK (flag 257)
//! signs the DNSKEY RRset, ZSKs sign everything else, a CSK does both. Which keys are
//! published and which sign follows each key's timeline ([`crate::keymgr`]); keys without
//! a state file are always published and active (manual rollover: add the new key file,
//! reload, remove the old file after the DNSKEY TTL, + DS TTL for KSKs).
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};

use dns_config::DnssecZoneConfig;
use dns_core::dnssec::{KeyAlgorithm, ZoneKey, is_dnssec_type, key_file_contents, nsec_record, parse_key_file, rrsig_info};
use dns_core::proto::rr::{LowerName, Name, RData, Record, RecordType};

use crate::keymgr::{Role, Timing};
use crate::zone::Zone;
use dns_core::proto::dnssec::Verifier as _;

pub struct ZoneSigner {
    pub keys: Vec<ZoneKey>,
    /// Role, timeline and key file of each key (same order as `keys`).
    pub meta: Vec<KeyMeta>,
    pub cfg: DnssecZoneConfig,
    pub validity: u32,
    pub resign_before: u32,
    pub keys_dir: PathBuf,
    pub nsec3: Option<Nsec3Params>,
}

/// Rollover metadata of a key.
#[derive(Debug, Clone)]
pub struct KeyMeta {
    pub role: Role,
    pub timing: Timing,
    pub path: PathBuf,
    /// The timeline comes from a state file (else: manual key, always active).
    pub managed: bool,
}

fn now_unix() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[cfg(unix)]
fn private(p: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("cannot restrict DNSSEC key permissions on {}: {e}", p.display()))
}
#[cfg(not(unix))]
fn private(_: &Path) -> Result<(), String> { Ok(()) }

/// NSEC3 chain parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nsec3Params {
    pub iterations: u16,
    pub salt: Vec<u8>,
    pub opt_out: bool,
}

impl Nsec3Params {
    pub fn from_config(cfg: &DnssecZoneConfig) -> Result<Option<Self>, String> {
        if cfg.denial != dns_config::DenialMethod::Nsec3 {
            return Ok(None);
        }
        let s = cfg.nsec3_salt.trim();
        let salt = if s.is_empty() || s == "-" {
            Vec::new()
        } else {
            data_encoding::HEXLOWER_PERMISSIVE.decode(s.as_bytes()).map_err(|e| format!("nsec3_salt: {e}"))?
        };
        if salt.len() > 255 {
            return Err("nsec3_salt: at most 255 bytes".into());
        }
        Ok(Some(Self { iterations: cfg.nsec3_iterations, salt, opt_out: cfg.nsec3_opt_out }))
    }
}

impl std::fmt::Debug for ZoneSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZoneSigner").field("keys", &self.keys).finish()
    }
}

fn zone_prefix(zone: &Name) -> String {
    let s = zone.to_ascii().to_ascii_lowercase();
    if s == "." { "root.".into() } else { s }
}

impl ZoneSigner {
    /// Load keys for `zone`, generating a CSK (or KSK + ZSK with `split_keys`) when allowed
    /// and none exist.
    pub fn load(cfg: &DnssecZoneConfig, keys_dir: &Path, zone: &Name) -> Result<Self, String> {
        let prefix = zone_prefix(zone);
        let mut keys = Vec::new();
        let mut meta = Vec::new();
        let dir_entries = match std::fs::read_dir(keys_dir) {
            Ok(rd) => Some(rd),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && cfg.auto_generate => None,
            Err(e) => return Err(format!("cannot read DNSSEC key directory {}: {e}", keys_dir.display())),
        };
        if let Some(rd) = dir_entries {
            let mut files = Vec::new();
            for entry in rd {
                let entry = entry.map_err(|e| format!("cannot list DNSSEC key directory {}: {e}", keys_dir.display()))?;
                let p = entry.path();
                let fname = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if !fname.starts_with(&prefix) || !fname.ends_with(".key") {
                    continue;
                }
                let metadata = std::fs::metadata(&p).map_err(|e| format!("cannot inspect DNSSEC key entry {}: {e}", p.display()))?;
                if metadata.is_file() {
                    files.push(p);
                }
            }
            files.sort();
            for f in files {
                let fname = f.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
                if !fname.starts_with(&prefix) || !fname.ends_with(".key") {
                    continue;
                }
                let text = std::fs::read_to_string(&f).map_err(|e| format!("{}: {e}", f.display()))?;
                let key = parse_key_file(&text).map_err(|e| format!("{}: {e}", f.display()))?;
                let role = Role::from_file_name(&fname).unwrap_or(if key.ksk { Role::Csk } else { Role::Zsk });
                let (timing, managed) = crate::keymgr::load_timing(&f)?;
                keys.push(key);
                meta.push(KeyMeta { role, timing, path: f, managed });
            }
        }
        if keys.is_empty() {
            if !cfg.auto_generate {
                return Err(format!("no DNSSEC keys for {zone} in {}", keys_dir.display()));
            }
            std::fs::create_dir_all(keys_dir).map_err(|e| format!("{}: {e}", keys_dir.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(keys_dir, std::fs::Permissions::from_mode(0o700))
                    .map_err(|e| format!("cannot restrict DNSSEC key directory permissions on {}: {e}", keys_dir.display()))?;
            }
            let roles: &[Role] = if cfg.split_keys { &[Role::Ksk, Role::Zsk] } else { &[Role::Csk] };
            let now = now_unix();
            for role in roles {
                let t = Timing { created: now, published: now, active: Some(now), ..Default::default() };
                let (key, m) = Self::new_key(cfg.algorithm, keys_dir, &prefix, *role, t)?;
                if role.is_ksk() {
                    if let Ok(ds) = key.ds_record(zone, 3600) {
                        tracing::warn!(zone = %zone, key_tag = key.tag, ds = %ds.data, "generated new DNSSEC key: publish this DS record in the parent zone");
                    }
                }
                keys.push(key);
                meta.push(m);
            }
        }
        if !keys.iter().any(|k| k.ksk) {
            return Err(format!("{zone}: at least one KSK/CSK (flags 257) is required"));
        }
        Ok(Self {
            keys,
            meta,
            cfg: cfg.clone(),
            validity: cfg.signature_validity.as_secs() as u32,
            resign_before: cfg.resign_before.as_secs() as u32,
            keys_dir: keys_dir.to_path_buf(),
            nsec3: Nsec3Params::from_config(cfg)?,
        })
    }

    /// Generate and store a key with a timeline (state file written).
    fn new_key(algorithm: KeyAlgorithm, keys_dir: &Path, prefix: &str, role: Role, t: Timing) -> Result<(ZoneKey, KeyMeta), String> {
        let (pk, key) = ZoneKey::generate(algorithm, role.is_ksk()).map_err(|e| e.to_string())?;
        let path = keys_dir.join(format!("{prefix}{}.{}.key", key.tag, role.as_str()));
        if path.exists() {
            return Err(format!("{}: key tag collision, try again", path.display()));
        }
        dns_core::zonefile::atomic_write(&path, key_file_contents(algorithm, role.is_ksk(), &pk).as_bytes())
            .map_err(|e| e.to_string())?;
        private(&path)?;
        crate::keymgr::save_timing(&path, &t)?;
        Ok((key, KeyMeta { role, timing: t, path, managed: true }))
    }

    /// Keys in the DNSKEY RRset at `now`.
    fn published(&self, now: u64) -> impl Iterator<Item = &ZoneKey> {
        self.keys.iter().zip(&self.meta).filter(move |(_, m)| m.timing.is_published(now)).map(|(k, _)| k)
    }

    /// KSKs/CSKs signing the DNSKEY RRset at `now`.
    fn dnskey_signers(&self, now: u64) -> Vec<&ZoneKey> {
        self.keys.iter().zip(&self.meta).filter(|(k, m)| k.ksk && m.timing.is_active(now) && m.timing.is_published(now)).map(|(k, _)| k).collect()
    }

    /// Keys signing zone data at `now`, for each algorithm (RFC 6840 section 5.11 wants a
    /// signature by every algorithm in the DNSKEY RRset): active ZSKs, else the newest
    /// active CSK(s).
    fn data_signers(&self, now: u64) -> Vec<&ZoneKey> {
        let active: Vec<(&ZoneKey, &KeyMeta)> = self.keys.iter().zip(&self.meta).filter(|(_, m)| m.timing.is_active(now)).collect();
        let mut out: Vec<&ZoneKey> = Vec::new();
        for (first, _) in &active {
            let algorithm = first.dnskey.algorithm();
            if out.iter().any(|k| k.dnskey.algorithm() == algorithm) {
                continue;
            }
            let same = || active.iter().filter(|(k, _)| k.dnskey.algorithm() == algorithm);
            if same().any(|(k, _)| !k.ksk) {
                out.extend(same().filter(|(k, _)| !k.ksk).map(|(k, _)| *k));
            } else {
                let newest = same().filter_map(|(_, m)| m.timing.active).max();
                out.extend(same().filter(|(_, m)| m.timing.active == newest).map(|(k, _)| *k));
            }
        }
        out
    }

    /// KSKs the parent should have a DS for at `now`: the newest active one(s).
    fn parent_keys(&self, now: u64) -> Vec<&ZoneKey> {
        let ksks: Vec<(&ZoneKey, &KeyMeta)> = self.keys.iter().zip(&self.meta).filter(|(k, m)| k.ksk && m.timing.wants_ds(now)).collect();
        let newest = ksks.iter().filter_map(|(_, m)| m.timing.active).max();
        ksks.iter().filter(|(_, m)| m.timing.active == newest).map(|(k, _)| *k).collect()
    }

    /// Run the rollover planner; returns log lines for what changed. Keys created or
    /// removed take effect at the next signing (see [`ZoneSigner::keys_match`]).
    pub fn rollover_step(&mut self, zone: &Name, dnskey_ttl: u32, max_zone_ttl: u32, now: u64) -> Result<Vec<String>, String> {
        let c = &self.cfg;
        if c.zsk_lifetime.is_zero() && c.ksk_lifetime.is_zero() && !c.algorithm_rollover {
            return Ok(Vec::new());
        }
        // ds_seen may have been written by `easydns dnssec ds-seen` meanwhile
        for m in &mut self.meta {
            let (t, managed) = crate::keymgr::load_timing(&m.path)?;
            if managed {
                m.timing = t;
                m.managed = true;
            } else if !m.managed {
                // adopt a manual key: active since its file was written
                m.timing = Timing { created: t.created, published: t.created, active: Some(t.created), ..Default::default() };
                crate::keymgr::save_timing(&m.path, &m.timing)?;
                m.managed = true;
            }
        }
        let mut policy = crate::keymgr::Policy {
            zsk_lifetime: c.zsk_lifetime.as_secs(),
            ksk_lifetime: c.ksk_lifetime.as_secs(),
            propagation: c.propagation_delay.as_secs(),
            ds_ttl: c.parent_ds_ttl.as_secs(),
            dnskey_ttl: u64::from(dnskey_ttl),
            max_zone_ttl: u64::from(max_zone_ttl),
        };
        let mut log = Vec::new();
        let prefix = zone_prefix(zone);
        self.algorithm_step(&policy, &prefix, now, &mut log)?;
        if crate::keymgr::algorithm_change_active(&self.key_plan()) {
            // one change at a time: no new keys of either algorithm now
            (policy.zsk_lifetime, policy.ksk_lifetime) = (0, 0);
        }
        let triples: Vec<(u16, Role, Timing)> = self.keys.iter().zip(&self.meta).map(|(k, m)| (k.tag, m.role, m.timing.clone())).collect();
        let actions = crate::keymgr::plan_with_tags(&triples, &policy, now);
        let mut removals = Vec::new();
        for a in actions {
            match a {
                crate::keymgr::Action::Successor { of, role, timing } => {
                    // never another algorithm than the key it replaces: that is a different procedure
                    let algorithm = self.keys[of].algorithm();
                    let (key, meta) = Self::new_key(algorithm, &self.keys_dir, &prefix, role, timing)?;
                    log.push(format!(
                        "{} {} published as successor of {}, active from {}",
                        role.as_str(),
                        key.tag,
                        self.keys[of].tag,
                        meta.timing.active.unwrap_or(0)
                    ));
                    self.meta[of].timing.successor = Some(key.tag);
                    crate::keymgr::save_timing(&self.meta[of].path, &self.meta[of].timing)?;
                    self.keys.push(key);
                    self.meta.push(meta);
                }
                crate::keymgr::Action::Update { index, timing } => {
                    let succ = self.meta[index].timing.successor;
                    self.meta[index].timing = Timing { successor: succ.or(timing.successor), ..timing };
                    crate::keymgr::save_timing(&self.meta[index].path, &self.meta[index].timing)?;
                    log.push(format!(
                        "{} {} retires at {:?}, removed at {:?}",
                        self.meta[index].role.as_str(),
                        self.keys[index].tag,
                        self.meta[index].timing.retired,
                        self.meta[index].timing.removed
                    ));
                }
                crate::keymgr::Action::Remove { index } => removals.push(index),
            }
        }
        removals.sort_unstable();
        for i in removals.into_iter().rev() {
            let path = self.meta[i].path.clone();
            let state_path = crate::keymgr::state_path(&path);
            let dir = self.keys_dir.join("removed");
            std::fs::create_dir_all(&dir).map_err(|e| format!("cannot create DNSSEC key archive {}: {e}", dir.display()))?;
            // Move optional timing state first; the private key is moved last.
            for p in [&state_path, &path] {
                let file_name = p.file_name().ok_or_else(|| format!("invalid DNSSEC key path {}", p.display()))?;
                if let Err(e) = std::fs::rename(p, dir.join(file_name)) {
                    if e.kind() != std::io::ErrorKind::NotFound || p != &state_path {
                        return Err(format!("cannot archive DNSSEC key file {} to {}: {e}", p.display(), dir.display()));
                    }
                }
            }
            let m = self.meta.remove(i);
            let k = self.keys.remove(i);
            log.push(format!("{} {} removed", m.role.as_str(), k.tag));
        }
        Ok(log)
    }

    fn key_plan(&self) -> Vec<(u16, u8, Role, Timing)> {
        self.keys.iter().zip(&self.meta).map(|(k, m)| (k.tag, u8::from(k.dnskey.algorithm()), m.role, m.timing.clone())).collect()
    }

    /// Start or finish a change of the algorithm (`algorithm_rollover`).
    fn algorithm_step(&mut self, p: &crate::keymgr::Policy, prefix: &str, now: u64, log: &mut Vec<String>) -> Result<(), String> {
        use crate::keymgr::AlgorithmStep;
        // one that was started is finished even if the option is switched off
        if !self.cfg.algorithm_rollover && !crate::keymgr::algorithm_change_active(&self.key_plan()) {
            return Ok(());
        }
        let target = if self.cfg.algorithm_rollover { Some(self.cfg.algorithm) } else { None };
        let number = match target {
            Some(a) => u8::from(a.dnssec()),
            None => 0,
        };
        match (crate::keymgr::plan_algorithm(&self.key_plan(), number, p, now), target) {
            (AlgorithmStep::Start(new), Some(algorithm)) => {
                let old = self.keys.len();
                let mut created = Vec::new();
                for (role, timing) in new {
                    match Self::new_key(algorithm, &self.keys_dir, prefix, role, timing) {
                        Ok(k) => created.push(k),
                        Err(e) => {
                            // half a set of keys must not be taken for a manual change
                            for (_, m) in created {
                                for f in [crate::keymgr::state_path(&m.path), m.path] {
                                    if let Err(e) = std::fs::remove_file(&f) {
                                        tracing::error!(file = %f.display(), error = %e, "cannot remove an unused DNSSEC key");
                                    }
                                }
                            }
                            return Err(e);
                        }
                    }
                }
                for (key, meta) in created {
                    log.push(format!(
                        "{} {} created to change the algorithm to {:?}: signs now, published at {}",
                        meta.role.as_str(),
                        key.tag,
                        algorithm,
                        meta.timing.published
                    ));
                    for i in 0..old {
                        if self.meta[i].role == meta.role {
                            self.meta[i].timing.successor = Some(key.tag);
                            crate::keymgr::save_timing(&self.meta[i].path, &self.meta[i].timing)?;
                        }
                    }
                    self.keys.push(key);
                    self.meta.push(meta);
                }
            }
            (AlgorithmStep::Finish(old), _) => {
                for (i, timing) in old {
                    crate::keymgr::save_timing(&self.meta[i].path, &timing)?;
                    log.push(format!(
                        "{} {} leaves the DNSKEY RRset at {:?} and stops signing at {:?} (algorithm change)",
                        self.meta[i].role.as_str(),
                        self.keys[i].tag,
                        timing.withdrawn,
                        timing.retired
                    ));
                    self.meta[i].timing = timing;
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// KSK/CSK successors waiting for their DS at the parent: (tag, expected DS record).
    pub fn pending_ds(&self, zone: &Name, now: u64) -> Vec<(u16, Record)> {
        self.keys
            .iter()
            .zip(&self.meta)
            .filter(|(k, m)| k.ksk && m.managed && m.timing.ds_seen.is_none() && m.timing.wants_ds(now))
            .filter(|(k, _)| self.meta.iter().any(|o| o.timing.successor == Some(k.tag)))
            .filter_map(|(k, _)| k.ds_record(zone, 3600).ok().map(|r| (k.tag, r)))
            .collect()
    }

    /// Record that the parent publishes the DS of key `tag`.
    pub fn mark_ds_seen(&mut self, tag: u16, now: u64) -> Result<bool, String> {
        let Some(i) = self.keys.iter().position(|k| k.tag == tag && k.ksk) else { return Ok(false) };
        if self.meta[i].timing.ds_seen.is_some() {
            return Ok(false);
        }
        self.meta[i].timing.ds_seen = Some(now);
        crate::keymgr::save_timing(&self.meta[i].path, &self.meta[i].timing)?;
        self.meta[i].managed = true;
        Ok(true)
    }

    /// Key states for status displays.
    pub fn key_status(&self, now: u64) -> Vec<serde_json::Value> {
        self.keys
            .iter()
            .zip(&self.meta)
            .map(|(k, m)| {
                let state = if !m.timing.is_published(now) {
                    match m.timing.is_active(now) {
                        true => "signing", // not in the DNSKEY RRset (yet, or any more)
                        false if m.timing.published > now => "pending",
                        false => "removed",
                    }
                } else if m.timing.is_active(now) {
                    "active"
                } else if m.timing.active.is_some_and(|a| a > now) {
                    "published"
                } else {
                    "retired"
                };
                serde_json::json!({ "tag": k.tag, "role": m.role, "algorithm": format!("{:?}", k.dnskey.algorithm()), "state": state,
                    "managed": m.managed, "timing": m.timing, "next_event": m.timing.next_event(now) })
            })
            .collect()
    }

    /// DS records for the parent.
    pub fn ds_records(&self, zone: &Name) -> Vec<Record> {
        self.parent_keys(now_unix()).into_iter().filter_map(|k| k.ds_record(zone, 3600).ok()).collect()
    }

    /// Sign the unsigned `source` zone, producing a new zone with DNSKEY, NSEC and RRSIG records.
    pub fn sign(&self, source: &Zone, now: u32) -> Result<Zone, String> {
        let origin = source.origin().clone();
        let (_, _, _, minimum) = source.soa_timers();
        let neg_ttl = source.soa().ttl.min(minimum);
        let inception = now.saturating_sub(3600);
        let expiration = now.saturating_add(self.validity);
        let mut records: Vec<Record> = source.all_records().into_iter().filter(|r| !is_dnssec_type(r.record_type())).collect();
        let dnskey_ttl = source.soa().ttl;
        let at = u64::from(now);
        for k in self.published(at) {
            records.push(k.dnskey_record(&origin, dnskey_ttl));
        }
        if self.cfg.publish_cds {
            records.extend(self.cds_records(&origin, dnskey_ttl, at)?);
        }
        let (ksk_signers, zsk_signers) = (self.dnskey_signers(at), self.data_signers(at));
        if ksk_signers.is_empty() || zsk_signers.is_empty() {
            return Err(format!("{origin}: no active signing key at this time"));
        }
        // group RRsets: indexes into `records`, not copies (a copy of every record would
        // double the memory needed while a large zone is signed)
        let mut sets: BTreeMap<(Name, u16), Vec<usize>> = BTreeMap::new();
        for (i, r) in records.iter().enumerate() {
            sets.entry((r.name.to_lowercase(), u16::from(r.record_type()))).or_default().push(i);
        }
        let olabels = origin.num_labels();
        let cuts: HashSet<LowerName> = sets
            .keys()
            .filter(|(n, t)| *t == u16::from(RecordType::NS) && n.num_labels() > olabels)
            .map(|(n, _)| LowerName::new(n))
            .collect();
        // Do not use label counts here: Hickory's num_labels() excludes '*',
        // so an owner such as *.sub.example. would otherwise escape a cut at
        // sub.example. Walk real parent names instead.
        let below_cut = |n: &Name| -> bool {
            let mut parent = n.base_name();
            while origin.zone_of(&parent) && parent != origin {
                if cuts.contains(&LowerName::new(&parent)) {
                    return true;
                }
                parent = parent.base_name();
            }
            false
        };
        if let Some(p) = &self.nsec3 {
            self.nsec3_chain(&origin, p, &mut sets, &mut records, &cuts, &below_cut, neg_ttl)?;
        } else {
            // NSEC chain over authoritative names + delegation points (canonical order)
            let mut names: BTreeMap<Name, BTreeSet<u16>> = BTreeMap::new();
            for (n, t) in sets.keys() {
                if below_cut(n) {
                    continue;
                }
                // At a delegation only parent-side NS and DS may be advertised
                // by NSEC; child-side A/AAAA/MX/TXT are not authoritative here.
                if cuts.contains(&LowerName::new(n)) && !matches!(RecordType::from(*t), RecordType::NS | RecordType::DS) {
                    continue;
                }
                names.entry(n.clone()).or_default().insert(*t);
            }
            let ordered: Vec<Name> = names.keys().cloned().collect();
            for (i, n) in ordered.iter().enumerate() {
                let next = &ordered[(i + 1) % ordered.len()];
                let mut types: Vec<RecordType> = names[n].iter().map(|t| RecordType::from(*t)).collect();
                types.push(RecordType::NSEC);
                types.push(RecordType::RRSIG);
                let nsec = nsec_record(n, next, types, neg_ttl);
                sets.insert((n.clone(), u16::from(RecordType::NSEC)), vec![records.len()]);
                records.push(nsec);
            }
        }
        // signatures: one per RRset and signing key; reserve exactly
        let per_set = zsk_signers.len().max(ksk_signers.len()) + ksk_signers.len();
        let mut out: Vec<Record> = Vec::with_capacity(records.len() + sets.len() * per_set);
        // signatures
        for ((n, t), idx) in &sets {
            let rtype = RecordType::from(*t);
            if below_cut(n) {
                continue; // glue / occluded data is not signed
            }
            let at_cut = cuts.contains(&LowerName::new(n));
            if at_cut && !matches!(rtype, RecordType::DS | RecordType::NSEC) {
                continue; // delegation NS is not signed
            }
            let mut signers: Vec<&ZoneKey> = if rtype == RecordType::DNSKEY { ksk_signers.clone() } else { zsk_signers.clone() };
            if matches!(rtype, RecordType::CDS | RecordType::CDNSKEY) {
                // some parents require CDS/CDNSKEY signed by a key in the current DS set
                for k in &ksk_signers {
                    if !signers.iter().any(|s| s.tag == k.tag) {
                        signers.push(k);
                    }
                }
            }
            let set: Vec<Record> = idx.iter().map(|&i| records[i].clone()).collect();
            for k in signers {
                out.push(k.sign(&origin, &set, inception, expiration).map_err(|e| format!("signing {n} {rtype}: {e}"))?);
            }
        }
        drop(sets);
        out.append(&mut records);
        drop(records);
        Zone::from_records(&origin, out).map_err(|e| e.to_string())
    }

    /// Build the NSEC3 chain (RFC 5155 section 7.1): one NSEC3 per authoritative name, empty
    /// non-terminal and delegation point (insecure delegations skipped with opt-out),
    /// ordered by hash, plus NSEC3PARAM at the apex.
    #[allow(clippy::too_many_arguments)]
    fn nsec3_chain(
        &self,
        origin: &Name,
        p: &Nsec3Params,
        sets: &mut BTreeMap<(Name, u16), Vec<usize>>,
        records: &mut Vec<Record>,
        cuts: &HashSet<LowerName>,
        below_cut: &dyn Fn(&Name) -> bool,
        neg_ttl: u32,
    ) -> Result<(), String> {
        use dns_core::proto::dnssec::Nsec3HashAlgorithm;
        use dns_core::proto::dnssec::rdata::{DNSSECRData, NSEC3, NSEC3PARAM};
        let param = Record::from_rdata(
            origin.clone(),
            0,
            RData::DNSSEC(DNSSECRData::NSEC3PARAM(NSEC3PARAM::new(Nsec3HashAlgorithm::SHA1, false, p.iterations, p.salt.clone()))),
        );
        sets.insert((origin.to_lowercase(), u16::from(RecordType::NSEC3PARAM)), vec![records.len()]);
        records.push(param);
        let olabels = origin.num_labels();
        let mut names: BTreeMap<Name, BTreeSet<u16>> = BTreeMap::new();
        for (n, t) in sets.keys() {
            if below_cut(n) {
                continue;
            }
            if cuts.contains(&LowerName::new(n)) && !matches!(RecordType::from(*t), RecordType::NS | RecordType::DS) {
                continue;
            }
            names.entry(n.clone()).or_default().insert(*t);
        }
        if p.opt_out {
            names.retain(|n, types| !(cuts.contains(&LowerName::new(n)) && !types.contains(&u16::from(RecordType::DS))));
        }
        // empty non-terminals between every name and the apex
        let mut ents = Vec::new();
        for n in names.keys() {
            // base_name() rather than label counts: hickory does not count a leading `*`
            let mut a = n.base_name();
            while a.num_labels() > olabels {
                if !names.contains_key(&a) {
                    ents.push(a.clone());
                }
                a = a.base_name();
            }
        }
        for e in ents {
            names.entry(e).or_default();
        }
        let mut chain: Vec<(Vec<u8>, Name, BTreeSet<u16>)> = Vec::with_capacity(names.len());
        for (n, types) in names {
            let h = Nsec3HashAlgorithm::SHA1.hash(&p.salt, &n, p.iterations).map_err(|e| format!("NSEC3 hash of {n}: {e}"))?;
            chain.push((h.as_ref().to_vec(), n, types));
        }
        chain.sort_by(|a, b| a.0.cmp(&b.0));
        chain.dedup_by(|a, b| a.0 == b.0);
        for i in 0..chain.len() {
            let (h, n, types) = &chain[i];
            let next = chain[(i + 1) % chain.len()].0.clone();
            let ent = types.is_empty();
            let insecure_cut = cuts.contains(&LowerName::new(n)) && !types.contains(&u16::from(RecordType::DS));
            let mut bitmap: Vec<RecordType> = types.iter().map(|t| RecordType::from(*t)).collect();
            if !ent && !insecure_cut {
                bitmap.push(RecordType::RRSIG);
            }
            let label = data_encoding::BASE32_DNSSEC.encode(h).to_ascii_lowercase();
            let owner = Name::from_ascii(&label).and_then(|l| l.append_domain(origin)).map_err(|e| e.to_string())?;
            let rec = Record::from_rdata(
                owner.clone(),
                neg_ttl,
                RData::DNSSEC(DNSSECRData::NSEC3(NSEC3::new(
                    Nsec3HashAlgorithm::SHA1,
                    p.opt_out,
                    p.iterations,
                    p.salt.clone(),
                    next,
                    bitmap,
                ))),
            );
            sets.insert((owner.to_lowercase(), u16::from(RecordType::NSEC3)), vec![records.len()]);
            records.push(rec);
        }
        Ok(())
    }

    /// Earliest RRSIG expiration in a signed zone.
    pub fn min_expiration(zone: &Zone) -> Option<u32> {
        let mut min: Option<u32> = None;
        zone.for_each_record(|r| {
            if let RData::DNSSEC(dns_core::proto::dnssec::rdata::DNSSECRData::RRSIG(s)) = &r.data {
                let e = s.input().sig_expiration.get();
                min = Some(min.map_or(e, |m| m.min(e)));
            }
        });
        min
    }

    /// Does the zone need re-signing at `now`?
    pub fn needs_resign(&self, zone: &Zone, now: u32) -> bool {
        match Self::min_expiration(zone) {
            Some(exp) => !dns_core::serial::is_newer(exp, now.saturating_add(self.resign_before)),
            None => true,
        }
    }

    /// CDS and CDNSKEY (RFC 7344) for the keys the parent should trust.
    fn cds_records(&self, origin: &Name, ttl: u32, now: u64) -> Result<Vec<Record>, String> {
        use dns_core::proto::dnssec::DigestType;
        use dns_core::proto::dnssec::PublicKey;
        use dns_core::proto::dnssec::rdata::{CDNSKEY, CDS, DNSSECRData};
        let mut out = Vec::new();
        for k in self.parent_keys(now) {
            let digest = k.dnskey.to_digest(origin, DigestType::SHA256).map_err(|e| e.to_string())?;
            let alg = k.dnskey.algorithm();
            out.push(Record::from_rdata(
                origin.clone(),
                ttl,
                RData::DNSSEC(DNSSECRData::CDS(CDS::new(k.tag, Some(alg), DigestType::SHA256, digest.as_ref().to_vec()))),
            ));
            out.push(Record::from_rdata(
                origin.clone(),
                ttl,
                RData::DNSSEC(DNSSECRData::CDNSKEY(CDNSKEY::new(
                    true,
                    true,
                    false,
                    Some(alg),
                    k.dnskey.public_key().public_bytes().to_vec(),
                ))),
            ));
        }
        Ok(out)
    }

    /// Does the signed zone reflect the key plan at `now` (published keys, signers, CDS)?
    pub fn keys_match(&self, zone: &Zone, now: u32) -> bool {
        use dns_core::proto::dnssec::rdata::DNSSECRData;
        let at = u64::from(now);
        let want_dnskey: BTreeSet<u16> = self.published(at).map(|k| k.tag).collect();
        let want_sig: BTreeSet<u16> = self.dnskey_signers(at).into_iter().chain(self.data_signers(at)).map(|k| k.tag).collect();
        let want_cds: BTreeSet<u16> =
            if self.cfg.publish_cds { self.parent_keys(at).into_iter().map(|k| k.tag).collect() } else { BTreeSet::new() };
        let (mut have_dnskey, mut have_sig, mut have_cds) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
        zone.for_each_record(|r| {
            if let Some(t) = dns_core::dnssec::dnskey_of(&r).and_then(|k| k.calculate_key_tag().ok()) {
                have_dnskey.insert(t);
            }
            if let Some((_, _, t)) = rrsig_info(&r) {
                have_sig.insert(t);
            }
            if let RData::DNSSEC(DNSSECRData::CDS(c)) = &r.data {
                have_cds.insert(c.key_tag());
            }
        });
        let nsec3_ok = self.nsec3.is_some() == zone.uses_nsec3();
        want_dnskey == have_dnskey && want_sig == have_sig && want_cds == have_cds && nsec3_ok
    }

    /// Earliest planned key event after `now` (re-sign then).
    pub fn next_key_event(&self, now: u64) -> Option<u64> {
        self.meta.iter().filter_map(|m| m.timing.next_event(now)).min()
    }
}

/// Strip DNSSEC records (to compare a signed zone with its unsigned source).
pub fn unsigned_view(z: &Zone) -> Vec<Record> {
    z.all_records().into_iter().filter(|r| !is_dnssec_type(r.record_type())).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use dns_core::zonefile::parse_str;

    #[test]
    fn unreadable_key_directory_is_not_mistaken_for_missing_keys() {
        let zone = Name::from_ascii("example.test.").unwrap();
        let path = std::env::temp_dir().join(format!("edns-key-dir-error-{}", rand::random::<u64>()));
        std::fs::write(&path, b"this is a file, not a directory").unwrap();
        let cfg = DnssecZoneConfig { auto_generate: false, ..Default::default() };
        let err = ZoneSigner::load(&cfg, &path, &zone).unwrap_err();
        assert!(err.contains("cannot read DNSSEC key directory"), "{err}");
        assert!(err.contains(&path.display().to_string()), "{err}");
        assert!(!err.contains("no DNSSEC keys"), "{err}");
        std::fs::remove_file(path).unwrap();
    }

    const DNSSEC_REGRESSION_ZONE: &str = r#"
$TTL 300
@ IN SOA ns.example.test. admin.example.test. 1 3600 600 86400 300
@ IN NS ns.example.test.
ns IN A 192.0.2.1
target IN A 192.0.2.10
*.example.test. IN CNAME target.example.test.
h IN A 192.0.2.20
*.h IN CNAME target.example.test.
*.apps IN A 192.0.2.30
txt IN TXT "only-txt"
a.deep.h IN TXT "nested"
cut IN NS ns.cut.example.test.
cut IN TXT "child-side-data"
ns.cut IN A 192.0.2.53
*.cut IN CNAME target.example.test.
secure IN NS ns.secure.example.test.
secure IN DS 12345 13 2 49FD46E6C4B45C55D4AC69CBD3CD34AC1AFE51DE1A6D5C4C9F2A4DFA2D5E7F3A
ns.secure IN A 192.0.2.54
"#;

    #[test]
    fn nsec_wildcard_regression_and_delegation_bitmaps() {
        use crate::zone::Lookup;
        use dns_core::proto::dnssec::rdata::DNSSECRData;

        let origin = Name::from_ascii("example.test.").unwrap();
        let src = Zone::from_records(&origin, parse_str(DNSSEC_REGRESSION_ZONE, &origin, None).unwrap()).unwrap();
        let dir = std::env::temp_dir().join(format!("edns-nsec-regression-{}", rand::random::<u64>()));
        let cfg = DnssecZoneConfig { algorithm: dns_core::dnssec::KeyAlgorithm::Ecdsap256, ..Default::default() };
        let signer = ZoneSigner::load(&cfg, &dir, &origin).unwrap();
        let now = 1_800_000_000;
        let signed = signer.sign(&src, now).unwrap();
        let all = signed.all_records();
        let keys: Vec<_> = signer.keys.iter().map(|k| k.dnskey.clone()).collect();
        let signatures: Vec<_> = all.iter().filter(|r| r.record_type() == RecordType::RRSIG).cloned().collect();
        for r in all.iter().filter(|r| r.record_type() == RecordType::NSEC) {
            // Verify every NSEC, including the wildcard owner's NSEC, using
            // algorithm 13 and the published DNSKEY.
            dns_core::dnssec::verify_rrset(&r.name, std::slice::from_ref(r), &signatures, &keys, &origin, now).unwrap();
        }
        for owner in ["*.example.test.", "*.h.example.test."] {
            let owner = Name::from_ascii(owner).unwrap();
            for r in signatures.iter().filter(|r| r.name == owner) {
                let RData::DNSSEC(DNSSECRData::RRSIG(s)) = &r.data else { unreachable!() };
                assert_eq!(s.input().num_labels, owner.num_labels());
                assert_eq!(u8::from(s.input().algorithm), 13);
                assert_eq!(s.input().key_tag, signer.keys[0].tag);
            }
        }
        // NSEC does not create an RR at the empty non-terminal deep.h.
        assert!(signed.rrset(&LowerName::new(&Name::from_ascii("deep.h.example.test.").unwrap()), RecordType::NSEC).is_none());
        // Only parent-side NS, DS, NSEC and RRSIG at delegation owners.
        for (cut, has_ds) in [("cut.example.test.", false), ("secure.example.test.", true)] {
            let name = Name::from_ascii(cut).unwrap();
            let nsec = signed.rrset(&LowerName::new(&name), RecordType::NSEC).unwrap();
            let RData::DNSSEC(DNSSECRData::NSEC(n)) = &nsec.records[0].data else { unreachable!() };
            let types: BTreeSet<_> = n.type_bit_maps().collect();
            assert!(types.contains(&RecordType::NS));
            assert_eq!(types.contains(&RecordType::DS), has_ds);
            assert!(!types.contains(&RecordType::TXT));
            assert!(!types.contains(&RecordType::A));
        }
        // A wildcard located *below* a delegation is not signed and has no NSEC.
        let hidden = Name::from_ascii("*.cut.example.test.").unwrap();
        assert!(signed.rrset(&LowerName::new(&hidden), RecordType::NSEC).is_none());
        assert!(!signatures.iter().any(|r| r.name == hidden));

        for (q, typ, should_wildcard) in [
            ("rp.h.example.test.", RecordType::A, true),
            ("rp.h.example.test.", RecordType::CNAME, true),
            ("test.h.example.test.", RecordType::A, true),
            ("unknown.example.test.", RecordType::A, true),
            ("www.apps.example.test.", RecordType::A, true),
            ("h.example.test.", RecordType::A, false),
        ] {
            let qname = Name::from_ascii(q).unwrap();
            let result = signed.lookup(&qname, typ, true);
            let Lookup::Answer { answers, wildcard, authority, .. } = result else { panic!("{q} {typ}: {result:?}") };
            assert_eq!(wildcard, should_wildcard, "{q}");
            assert!(!answers.is_empty(), "{q}");
            let ans_sigs: Vec<_> = answers.iter().filter(|r| r.record_type() == RecordType::RRSIG).cloned().collect();
            for rr in answers.iter().filter(|r| r.record_type() != RecordType::RRSIG) {
                dns_core::dnssec::verify_rrset(&rr.name, std::slice::from_ref(rr), &ans_sigs, &keys, &origin, now).unwrap();
            }
            let proof_sigs: Vec<_> = authority.iter().filter(|r| r.record_type() == RecordType::RRSIG).cloned().collect();
            for rr in authority.iter().filter(|r| r.record_type() == RecordType::NSEC) {
                dns_core::dnssec::verify_rrset(&rr.name, std::slice::from_ref(rr), &proof_sigs, &keys, &origin, now).unwrap();
            }
        }
        for (q, typ) in [("example.test.", RecordType::A), ("txt.example.test.", RecordType::A), ("deep.h.example.test.", RecordType::A)] {
            assert!(matches!(signed.lookup(&Name::from_ascii(q).unwrap(), typ, true), Lookup::NoData { .. }), "{q} {typ}");
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn nsec_chain_canonical_order_wraps_and_proves_nonexistence() {
        use crate::zone::Lookup;
        use dns_core::proto::dnssec::rdata::DNSSECRData;

        let origin = Name::from_ascii("example.test.").unwrap();
        let src = Zone::from_records(&origin, parse_str(DNSSEC_REGRESSION_ZONE, &origin, None).unwrap()).unwrap();
        let dir = std::env::temp_dir().join(format!("edns-nsec-chain-{}", rand::random::<u64>()));
        let signer = ZoneSigner::load(
            &DnssecZoneConfig { algorithm: dns_core::dnssec::KeyAlgorithm::Ecdsap256, ..Default::default() },
            &dir,
            &origin,
        )
        .unwrap();
        let now = 1_800_000_000;
        let signed = signer.sign(&src, now).unwrap();
        let mut chain: Vec<_> = signed.all_records().into_iter().filter(|r| r.record_type() == RecordType::NSEC).collect();
        chain.sort_by(|a, b| a.name.cmp(&b.name));
        assert!(!chain.is_empty());
        assert_eq!(chain[0].name, origin);
        for (i, rr) in chain.iter().enumerate() {
            let RData::DNSSEC(DNSSECRData::NSEC(nsec)) = &rr.data else { unreachable!() };
            assert_eq!(nsec.next_domain_name(), &chain[(i + 1) % chain.len()].name, "NSEC gap after {}", rr.name);
            let types: BTreeSet<_> = nsec.type_bit_maps().collect();
            assert!(types.contains(&RecordType::NSEC));
            assert!(types.contains(&RecordType::RRSIG));
        }
        // deep.h is an ENT. A query beneath it cannot be synthesized from *.h.
        for (q, expected_nx) in [("deep.h.example.test.", false), ("missing.deep.h.example.test.", true)] {
            let answer = signed.lookup(&Name::from_ascii(q).unwrap(), RecordType::A, true);
            let proof = match &answer {
                Lookup::NoData { proof, .. } if !expected_nx => proof,
                Lookup::NxDomain { proof, .. } if expected_nx => proof,
                _ => panic!("{q}: {answer:?}"),
            };
            assert!(proof.iter().any(|r| r.record_type() == RecordType::NSEC));
            let sigs: Vec<_> = proof.iter().filter(|r| r.record_type() == RecordType::RRSIG).cloned().collect();
            let keys: Vec<_> = signer.keys.iter().map(|k| k.dnskey.clone()).collect();
            for rr in proof.iter().filter(|r| r.record_type() == RecordType::NSEC) {
                dns_core::dnssec::verify_rrset(&rr.name, std::slice::from_ref(rr), &sigs, &keys, &origin, now).unwrap();
            }
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn nsec3_delegation_bitmaps_and_empty_non_terminals() {
        use dns_core::proto::dnssec::rdata::DNSSECRData;

        let origin = Name::from_ascii("example.test.").unwrap();
        let src = Zone::from_records(&origin, parse_str(DNSSEC_REGRESSION_ZONE, &origin, None).unwrap()).unwrap();
        let dir = std::env::temp_dir().join(format!("edns-nsec3-regression-{}", rand::random::<u64>()));
        let cfg = DnssecZoneConfig {
            algorithm: dns_core::dnssec::KeyAlgorithm::Ecdsap256,
            denial: dns_config::DenialMethod::Nsec3,
            nsec3_iterations: 0,
            nsec3_opt_out: false,
            ..Default::default()
        };
        let signer = ZoneSigner::load(&cfg, &dir, &origin).unwrap();
        let signed = signer.sign(&src, 1_800_000_000).unwrap();
        assert!(signed.uses_nsec3());
        for (name, expected_types) in [
            ("cut.example.test.", vec![RecordType::NS]),
            ("secure.example.test.", vec![RecordType::NS, RecordType::DS]),
            ("deep.h.example.test.", vec![]),
        ] {
            let name = Name::from_ascii(name).unwrap();
            let hash = dns_core::dnssec::nsec3_hash(&name, &[], 0).unwrap();
            let owner = Name::from_ascii(format!("{hash}.example.test.")).unwrap();
            let rrset = signed.rrset(&LowerName::new(&owner), RecordType::NSEC3).unwrap();
            let RData::DNSSEC(DNSSECRData::NSEC3(n)) = &rrset.records[0].data else { unreachable!() };
            let types: BTreeSet<_> = n.type_bit_maps().collect();
            for expected in expected_types {
                assert!(types.contains(&expected), "{name} missing {expected}");
            }
            assert!(!types.contains(&RecordType::TXT), "{name} unexpected TXT");
            assert!(!types.contains(&RecordType::A), "{name} unexpected A");
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn sign_zone_and_validate_every_rrset() {
        let origin = Name::from_ascii("example.").unwrap();
        let text = "$TTL 300\n@ IN SOA ns hm 1 3600 600 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\nwww IN A 192.0.2.2\n*.w IN TXT \"x\"\nsub IN NS ns.sub\nns.sub IN A 192.0.2.3\nsec IN NS ns.sub\nsec IN DS 1 8 2 49FD46E6C4B45C55D4AC69CBD3CD34AC1AFE51DE1A6D5C4C9F2A4DFA2D5E7F3A\n";
        let src = Zone::from_records(&origin, parse_str(text, &origin, None).unwrap()).unwrap();
        let dir = std::env::temp_dir().join(format!("edns-keys-{}", rand::random::<u32>()));
        let cfg = DnssecZoneConfig::default();
        let s = ZoneSigner::load(&cfg, &dir, &origin).unwrap();
        assert_eq!(s.keys.len(), 1);
        let now = 1_800_000_000;
        let signed = s.sign(&src, now).unwrap();
        let keys: Vec<_> = s.keys.iter().map(|k| k.dnskey.clone()).collect();
        let all = signed.all_records();
        let sigs: Vec<Record> = all.iter().filter(|r| r.record_type() == RecordType::RRSIG).cloned().collect();
        let mut sets: BTreeMap<(Name, RecordType), Vec<Record>> = BTreeMap::new();
        for r in all.iter().filter(|r| r.record_type() != RecordType::RRSIG) {
            sets.entry((r.name.clone(), r.record_type())).or_default().push(r.clone());
        }
        let mut signed_sets = 0;
        for ((n, t), set) in &sets {
            let unsigned_expected =
                (*t == RecordType::NS && n.num_labels() > 1) || n.to_string().ends_with("sub.example.") && *t == RecordType::A;
            let res = dns_core::dnssec::verify_rrset(n, set, &sigs, &keys, &origin, now);
            if unsigned_expected {
                assert!(res.is_err(), "{n} {t} must not be signed");
            } else {
                res.unwrap_or_else(|e| panic!("{n} {t}: {e}"));
                signed_sets += 1;
            }
        }
        assert!(signed_sets >= 8);
        // the NSEC chain is closed and excludes glue
        let nsecs = all.iter().filter(|r| r.record_type() == RecordType::NSEC).count();
        assert_eq!(nsecs, 6); // example, ns, sec, sub, www, *.w
        // reloading keys gives the same tag; needs_resign logic
        let s2 = ZoneSigner::load(&cfg, &dir, &origin).unwrap();
        assert_eq!(s2.keys[0].tag, s.keys[0].tag);
        assert!(!s.needs_resign(&signed, now));
        assert!(s.needs_resign(&signed, now + 8 * 86_400));
        assert_eq!(unsigned_view(&signed).len(), src.all_records().len());
        let _ = std::fs::remove_dir_all(dir);
    }

    fn nsec3_zone(opt_out: bool) -> (Name, Zone, Vec<dns_core::proto::dnssec::rdata::DNSKEY>, u32) {
        let origin = Name::from_ascii("example.").unwrap();
        let text = "$TTL 300\n@ IN SOA ns hm 1 3600 600 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\nwww IN A 192.0.2.2\n\
                    *.w IN TXT \"x\"\na.b.c IN A 192.0.2.4\nsub IN NS ns.sub\nns.sub IN A 192.0.2.3\n\
                    sec IN NS ns.sub\nsec IN DS 1 8 2 49FD46E6C4B45C55D4AC69CBD3CD34AC1AFE51DE1A6D5C4C9F2A4DFA2D5E7F3A\n";
        let src = Zone::from_records(&origin, parse_str(text, &origin, None).unwrap()).unwrap();
        let dir = std::env::temp_dir().join(format!("edns-keys3-{}", rand::random::<u32>()));
        let cfg = DnssecZoneConfig {
            denial: dns_config::DenialMethod::Nsec3,
            nsec3_salt: "aabbccdd".into(),
            nsec3_iterations: 1,
            nsec3_opt_out: opt_out,
            ..Default::default()
        };
        let s = ZoneSigner::load(&cfg, &dir, &origin).unwrap();
        let now = 1_800_000_000;
        let signed = s.sign(&src, now).unwrap();
        let _ = std::fs::remove_dir_all(dir);
        (origin, signed, s.keys.iter().map(|k| k.dnskey.clone()).collect(), now)
    }

    fn proof_of(l: &crate::zone::Lookup) -> Vec<Record> {
        use crate::zone::Lookup;
        match l {
            Lookup::NxDomain { proof, .. } | Lookup::NoData { proof, .. } => proof.clone(),
            Lookup::Answer { authority, .. } => authority.clone(),
            Lookup::Referral { ds, .. } => ds.clone(),
            Lookup::CnameOut { .. } | Lookup::YxDomain { .. } => Vec::new(),
        }
    }

    fn assert_signed(proof: &[Record], keys: &[dns_core::proto::dnssec::rdata::DNSKEY], origin: &Name, now: u32) {
        let sigs: Vec<Record> = proof.iter().filter(|r| r.record_type() == RecordType::RRSIG).cloned().collect();
        for r in proof.iter().filter(|r| r.record_type() == RecordType::NSEC3) {
            dns_core::dnssec::verify_rrset(&r.name, std::slice::from_ref(r), &sigs, keys, origin, now)
                .unwrap_or_else(|e| panic!("NSEC3 {} not validly signed: {e}", r.name));
        }
    }

    #[test]
    fn nsec3_proofs_validate() {
        use dns_core::dnssec::{Denial, check_nsec3};
        let (origin, z, keys, now) = nsec3_zone(false);
        let all = z.all_records();
        assert!(z.uses_nsec3() && z.is_signed());
        assert_eq!(all.iter().filter(|r| r.record_type() == RecordType::NSEC3PARAM).count(), 1);
        // apex, ns, www, *.w, w (ENT), a.b.c, b.c (ENT), c (ENT), sub, sec = 10 names
        assert_eq!(all.iter().filter(|r| r.record_type() == RecordType::NSEC3).count(), 10);
        let cases: &[(&str, RecordType, Denial)] = &[
            ("nope.example.", RecordType::A, Denial::NxDomain),
            ("x.y.www.example.", RecordType::A, Denial::NxDomain),
            ("www.example.", RecordType::MX, Denial::NoData),
            ("c.example.", RecordType::A, Denial::NoData), // empty non-terminal
            ("b.c.example.", RecordType::TXT, Denial::NoData),
            ("example.", RecordType::MX, Denial::NoData),
            ("sub.example.", RecordType::DS, Denial::InsecureDelegation),
        ];
        for (q, t, want) in cases {
            let qn = Name::from_ascii(q).unwrap();
            let l = z.lookup(&qn, *t, true);
            let proof = proof_of(&l);
            assert!(!proof.is_empty(), "{q} {t}: no proof ({l:?})");
            assert_signed(&proof, &keys, &origin, now);
            let got = check_nsec3(&proof, &qn, *t, &origin);
            assert_eq!(std::mem::discriminant(&got), std::mem::discriminant(want), "{q} {t}: {got:?}");
        }
        // referral to an unsigned child carries the NSEC3 proving "no DS"
        let l = z.lookup(&Name::from_ascii("host.sub.example.").unwrap(), RecordType::A, true);
        let proof = proof_of(&l);
        assert!(matches!(l, crate::zone::Lookup::Referral { .. }));
        assert!(matches!(
            check_nsec3(&proof, &Name::from_ascii("sub.example.").unwrap(), RecordType::DS, &origin),
            Denial::InsecureDelegation
        ));
        // wildcard answer: the next closer name is covered
        let l = z.lookup(&Name::from_ascii("q.w.example.").unwrap(), RecordType::TXT, true);
        let proof = proof_of(&l);
        assert_eq!(proof.iter().filter(|r| r.record_type() == RecordType::NSEC3).count(), 1);
        assert_signed(&proof, &keys, &origin, now);
        // without DO there are no proofs
        assert!(proof_of(&z.lookup(&Name::from_ascii("nope.example.").unwrap(), RecordType::A, false)).is_empty());
    }

    #[test]
    fn nsec3_opt_out_skips_insecure_delegations() {
        use dns_core::dnssec::{Denial, check_nsec3};
        let (origin, z, keys, now) = nsec3_zone(true);
        let all = z.all_records();
        // `sub` (no DS) has no NSEC3; `sec` (with DS) has one
        assert_eq!(all.iter().filter(|r| r.record_type() == RecordType::NSEC3).count(), 9);
        let qn = Name::from_ascii("sub.example.").unwrap();
        let l = z.lookup(&Name::from_ascii("www.sub.example.").unwrap(), RecordType::A, true);
        let proof = proof_of(&l);
        assert_signed(&proof, &keys, &origin, now);
        assert!(matches!(check_nsec3(&proof, &qn, RecordType::DS, &origin), Denial::InsecureDelegation), "{proof:?}");
    }

    /// Every RRset of a signed zone validates with its own DNSKEY RRset; returns the tags
    /// of keys that signed zone data and the DNSKEY RRset.
    fn validate_all(z: &Zone, origin: &Name, now: u32) -> (BTreeSet<u16>, BTreeSet<u16>, BTreeSet<u16>) {
        let all = z.all_records();
        let keys: Vec<_> = all.iter().filter_map(|r| dns_core::dnssec::dnskey_of(r).cloned()).collect();
        let sigs: Vec<Record> = all.iter().filter(|r| r.record_type() == RecordType::RRSIG).cloned().collect();
        let mut sets: BTreeMap<(Name, RecordType), Vec<Record>> = BTreeMap::new();
        for r in all.iter().filter(|r| r.record_type() != RecordType::RRSIG) {
            sets.entry((r.name.clone(), r.record_type())).or_default().push(r.clone());
        }
        let (mut data, mut dnskey) = (BTreeSet::new(), BTreeSet::new());
        for ((n, t), set) in &sets {
            if *t == RecordType::NS && n != origin {
                continue;
            }
            let tag = dns_core::dnssec::verify_rrset(n, set, &sigs, &keys, origin, now).unwrap_or_else(|e| panic!("{n} {t}: {e}"));
            if *t == RecordType::DNSKEY {
                for (_, ty, tg) in sigs.iter().filter_map(rrsig_info).filter(|(o, ty, _)| o == n && *ty == RecordType::DNSKEY) {
                    let _ = ty;
                    dnskey.insert(tg);
                }
            } else {
                data.insert(tag);
            }
        }
        let cds = all
            .iter()
            .filter_map(|r| match &r.data {
                RData::DNSSEC(dns_core::proto::dnssec::rdata::DNSSECRData::CDS(c)) => Some(c.key_tag()),
                _ => None,
            })
            .collect();
        (data, dnskey, cds)
    }

    #[test]
    fn automated_zsk_and_ksk_rollover() {
        const DAY: u64 = 86_400;
        let origin = Name::from_ascii("roll.example.").unwrap();
        let text = "$TTL 3600\n@ IN SOA ns hm 1 3600 600 86400 300\n@ IN NS ns\nns IN A 192.0.2.1\nwww 86400 IN A 192.0.2.2\n";
        let src = Zone::from_records(&origin, parse_str(text, &origin, None).unwrap()).unwrap();
        let dir = std::env::temp_dir().join(format!("edns-roll-{}", rand::random::<u32>()));
        let cfg = DnssecZoneConfig {
            split_keys: true,
            zsk_lifetime: std::time::Duration::from_secs(30 * DAY),
            ksk_lifetime: std::time::Duration::from_secs(365 * DAY),
            ..Default::default()
        };
        let mut s = ZoneSigner::load(&cfg, &dir, &origin).unwrap();
        let t0 = s.meta[0].timing.created;
        let ksk = s.keys.iter().find(|k| k.ksk).unwrap().tag;
        let zsk = s.keys.iter().find(|k| !k.ksk).unwrap().tag;
        let ipub = 3600 + 3600;
        let sign = |s: &ZoneSigner, t: u64| s.sign(&src, t as u32).unwrap();

        let z = sign(&s, t0 + 10);
        assert_eq!(validate_all(&z, &origin, (t0 + 10) as u32), (BTreeSet::from([zsk]), BTreeSet::from([ksk]), BTreeSet::from([ksk])));
        assert!(s.keys_match(&z, (t0 + 10) as u32));

        // ZSK: successor published Ipub before the end of the lifetime
        let t1 = t0 + 30 * DAY - ipub;
        let log = s.rollover_step(&origin, 3600, 86_400, t1).unwrap();
        assert_eq!(log.len(), 2, "{log:?}");
        let zsk2 = s.keys.iter().find(|k| !k.ksk && k.tag != zsk).unwrap().tag;
        assert!(!s.keys_match(&z, t1 as u32), "new DNSKEY must trigger re-signing");
        let z = sign(&s, t1);
        let (data, _, _) = validate_all(&z, &origin, t1 as u32);
        assert_eq!(data, BTreeSet::from([zsk]), "the new ZSK is published but does not sign yet");
        assert_eq!(z.all_records().iter().filter(|r| r.record_type() == RecordType::DNSKEY).count(), 3);
        // at activation the new ZSK takes over, the old one stays published
        let t2 = t0 + 30 * DAY;
        assert!(!s.keys_match(&z, t2 as u32));
        let z = sign(&s, t2);
        assert_eq!(validate_all(&z, &origin, t2 as u32).0, BTreeSet::from([zsk2]));
        assert_eq!(z.all_records().iter().filter(|r| r.record_type() == RecordType::DNSKEY).count(), 3);
        // after max TTL (1 day) + propagation the old ZSK is removed from disk and the zone
        let t3 = t2 + DAY + 3600;
        let log = s.rollover_step(&origin, 3600, 86_400, t3).unwrap();
        assert!(log.iter().any(|l| l.contains("removed")), "{log:?}");
        assert!(dir.join("removed").read_dir().unwrap().count() >= 2);
        let z = sign(&s, t3);
        assert_eq!(z.all_records().iter().filter(|r| r.record_type() == RecordType::DNSKEY).count(), 2);

        // KSK: double-KSK; CDS switches to the successor once it is active
        let t4 = t0 + 365 * DAY - ipub;
        s.rollover_step(&origin, 3600, 86_400, t4).unwrap();
        let ksk2 = s.keys.iter().find(|k| k.ksk && k.tag != ksk).unwrap().tag;
        let z = sign(&s, t4);
        let (_, dk, cds) = validate_all(&z, &origin, t4 as u32);
        assert_eq!((dk, cds), (BTreeSet::from([ksk]), BTreeSet::from([ksk])));
        let t5 = t0 + 365 * DAY + 60;
        let z = sign(&s, t5);
        let (_, dk, cds) = validate_all(&z, &origin, t5 as u32);
        assert_eq!(dk, BTreeSet::from([ksk, ksk2]), "both KSKs sign the DNSKEY RRset during the roll");
        assert_eq!(cds, BTreeSet::from([ksk2]));
        assert_eq!(s.pending_ds(&origin, t5).iter().map(|(t, _)| *t).collect::<Vec<_>>(), vec![ksk2]);
        // nothing happens to the old KSK until the DS is seen, however long it takes
        s.rollover_step(&origin, 3600, 86_400, t5 + 100 * DAY).unwrap();
        assert!(s.keys.iter().any(|k| k.tag == ksk));
        assert!(s.mark_ds_seen(ksk2, t5 + DAY).unwrap());
        assert!(s.pending_ds(&origin, t5 + DAY).is_empty());
        s.rollover_step(&origin, 3600, 86_400, t5 + DAY).unwrap();
        let t6 = t5 + 2 * DAY + 3600;
        s.rollover_step(&origin, 3600, 86_400, t6).unwrap();
        assert!(!s.keys.iter().any(|k| k.tag == ksk), "old KSK removed after DS TTL + propagation");
        let z = sign(&s, t6);
        let (_, dk, cds) = validate_all(&z, &origin, t6 as u32);
        assert_eq!((dk, cds), (BTreeSet::from([ksk2]), BTreeSet::from([ksk2])));
        // state survives a reload from disk
        let s2 = ZoneSigner::load(&cfg, &dir, &origin).unwrap();
        assert_eq!(s2.keys.len(), s.keys.len());
        assert!(s2.keys_match(&z, t6 as u32));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Every RRset must validate with the keys of each algorithm in the DNSKEY RRset alone.
    fn algorithms_of(z: &Zone, origin: &Name, now: u32) -> BTreeSet<u8> {
        let all = z.all_records();
        let keys: Vec<_> = all.iter().filter_map(|r| dns_core::dnssec::dnskey_of(r).cloned()).collect();
        let sigs: Vec<Record> = all.iter().filter(|r| r.record_type() == RecordType::RRSIG).cloned().collect();
        let mut sets: BTreeMap<(Name, RecordType), Vec<Record>> = BTreeMap::new();
        for r in all.iter().filter(|r| r.record_type() != RecordType::RRSIG) {
            sets.entry((r.name.clone(), r.record_type())).or_default().push(r.clone());
        }
        let algs: BTreeSet<u8> = keys.iter().map(|k| u8::from(k.algorithm())).collect();
        for a in &algs {
            let only: Vec<_> = keys.iter().filter(|k| u8::from(k.algorithm()) == *a).cloned().collect();
            for ((n, t), set) in &sets {
                dns_core::dnssec::verify_rrset(n, set, &sigs, &only, origin, now).unwrap_or_else(|e| panic!("algorithm {a}, {n} {t}: {e}"));
            }
        }
        algs
    }

    #[test]
    fn automated_algorithm_rollover() {
        const DAY: u64 = 86_400;
        let origin = Name::from_ascii("alg.example.").unwrap();
        let text = "$TTL 3600\n@ IN SOA ns hm 1 3600 600 86400 300\n@ IN NS ns\nns IN A 192.0.2.1\nwww 86400 IN A 192.0.2.2\n";
        let src = Zone::from_records(&origin, parse_str(text, &origin, None).unwrap()).unwrap();
        for split_keys in [false, true] {
            let dir = std::env::temp_dir().join(format!("edns-alg-{}", rand::random::<u32>()));
            let mut cfg = DnssecZoneConfig { split_keys, algorithm: KeyAlgorithm::Ecdsap256, ..Default::default() };
            let mut s = ZoneSigner::load(&cfg, &dir, &origin).unwrap();
            let per_algorithm = s.keys.len();
            let mut t = s.meta[0].timing.created + 10;
            // without the option a different `algorithm` changes nothing
            cfg.algorithm = KeyAlgorithm::Ed25519;
            s.cfg = cfg.clone();
            assert!(s.rollover_step(&origin, 3600, 86_400, t).unwrap().is_empty());
            cfg.algorithm_rollover = true;
            for (from, to) in [(13, KeyAlgorithm::Ed25519), (15, KeyAlgorithm::Ecdsap384)] {
                let to_number = u8::from(to.dnssec());
                cfg.algorithm = to;
                s.cfg = cfg.clone();
                assert_eq!(s.rollover_step(&origin, 3600, 86_400, t).unwrap().len(), per_algorithm);
                assert_eq!(s.keys.len(), 2 * per_algorithm);
                let sigs = |s: &ZoneSigner, t: u64| s.sign(&src, t as u32).unwrap();
                let signed_by = |z: &Zone| -> BTreeSet<u16> {
                    z.all_records().iter().filter(|r| r.name.to_string() == "www.alg.example.").filter_map(rrsig_info).map(|(_, _, t)| t).collect()
                };
                // 1. signatures first, the key itself is not shown and no DS is asked for
                let z = sigs(&s, t);
                assert_eq!(algorithms_of(&z, &origin, t as u32), BTreeSet::from([from]));
                assert_eq!(signed_by(&z).len(), 2);
                assert!(s.keys_match(&z, t as u32) && s.pending_ds(&origin, t).is_empty());
                // the plan survives a restart, and nothing new is started meanwhile
                s = ZoneSigner::load(&cfg, &dir, &origin).unwrap();
                assert!(s.rollover_step(&origin, 3600, 86_400, t + 60).unwrap().is_empty());
                // 2. both algorithms complete
                let t2 = t + DAY + 3600;
                assert!(!s.keys_match(&z, t2 as u32));
                let z = sigs(&s, t2);
                assert_eq!(algorithms_of(&z, &origin, t2 as u32), BTreeSet::from([from, to_number]));
                assert!(s.pending_ds(&origin, t2).is_empty(), "not everybody knows the new DNSKEY yet");
                // 3. now the parent may change the DS
                let t3 = t2 + 7200;
                assert!(!s.keys_match(&z, t3 as u32), "CDS has to change");
                let pending = s.pending_ds(&origin, t3);
                assert_eq!(pending.len(), 1);
                let new_tag = pending[0].0;
                assert_eq!(validate_all(&sigs(&s, t3), &origin, t3 as u32).2, BTreeSet::from([new_tag]));
                assert!(s.rollover_step(&origin, 3600, 86_400, t3 + 300 * DAY).unwrap().is_empty(), "waits for the DS");
                assert!(s.mark_ds_seen(new_tag, t3 + DAY).unwrap());
                assert_eq!(s.rollover_step(&origin, 3600, 86_400, t3 + DAY).unwrap().len(), per_algorithm);
                assert_eq!(algorithms_of(&sigs(&s, t3 + DAY), &origin, (t3 + DAY) as u32).len(), 2);
                // 4. the old key leaves, its signatures stay for those who still know it
                let t4 = t3 + 2 * DAY + 3600;
                let z = sigs(&s, t4);
                assert_eq!(algorithms_of(&z, &origin, t4 as u32), BTreeSet::from([to_number]));
                assert_eq!(signed_by(&z).len(), 2);
                // 5. done
                let t5 = t4 + 7200;
                assert_eq!(s.rollover_step(&origin, 3600, 86_400, t5).unwrap().len(), per_algorithm);
                let z = sigs(&s, t5);
                assert_eq!(algorithms_of(&z, &origin, t5 as u32), BTreeSet::from([to_number]));
                assert_eq!(signed_by(&z).len(), 1);
                assert_eq!(s.keys.len(), per_algorithm);
                assert!(s.rollover_step(&origin, 3600, 86_400, t5 + DAY).unwrap().is_empty());
                t = t5 + 2 * DAY;
            }
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn a_replacement_key_keeps_the_algorithm() {
        let origin = Name::from_ascii("keep.example.").unwrap();
        let dir = std::env::temp_dir().join(format!("edns-keep-{}", rand::random::<u32>()));
        let mut cfg = DnssecZoneConfig { algorithm: KeyAlgorithm::Ecdsap256, ..Default::default() };
        ZoneSigner::load(&cfg, &dir, &origin).unwrap();
        cfg.algorithm = KeyAlgorithm::Ed25519;
        cfg.ksk_lifetime = std::time::Duration::from_secs(86_400);
        let mut s = ZoneSigner::load(&cfg, &dir, &origin).unwrap();
        s.rollover_step(&origin, 3600, 3600, now_unix() + 86_400).unwrap();
        assert_eq!(s.keys.iter().map(|k| k.algorithm()).collect::<Vec<_>>(), [KeyAlgorithm::Ecdsap256; 2]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn ed448_zone_signs_and_validates() {
        let origin = Name::from_ascii("ed448.example.").unwrap();
        let text = "$TTL 300\n@ IN SOA ns hm 1 3600 600 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\n*.w IN TXT \"x\"\n";
        let src = Zone::from_records(&origin, parse_str(text, &origin, None).unwrap()).unwrap();
        let dir = std::env::temp_dir().join(format!("edns-ed448-{}", rand::random::<u32>()));
        let cfg = DnssecZoneConfig { algorithm: dns_core::dnssec::KeyAlgorithm::Ed448, ..Default::default() };
        let s = ZoneSigner::load(&cfg, &dir, &origin).unwrap();
        assert_eq!(u8::from(s.keys[0].dnskey.algorithm()), 16);
        let now = 1_800_000_000;
        let z = s.sign(&src, now).unwrap();
        validate_all(&z, &origin, now);
        // a wildcard expansion validates too (RRSIG labels < owner labels)
        let l = z.lookup(&Name::from_ascii("a.w.ed448.example.").unwrap(), RecordType::TXT, true);
        let crate::zone::Lookup::Answer { answers, .. } = l else { panic!("{l:?}") };
        let keys: Vec<_> = s.keys.iter().map(|k| k.dnskey.clone()).collect();
        let set: Vec<Record> = answers.iter().filter(|r| r.record_type() == RecordType::TXT).cloned().collect();
        dns_core::dnssec::verify_rrset(&set[0].name, &set, &answers, &keys, &origin, now).unwrap();
        // tampered data fails
        let mut bad = set.clone();
        bad[0].ttl = 1;
        bad[0].data = RData::TXT(dns_core::proto::rr::rdata::TXT::new(vec!["y".into()]));
        assert!(dns_core::dnssec::verify_rrset(&bad[0].name, &bad, &answers, &keys, &origin, now).is_err());
        // reload from the key file
        let s2 = ZoneSigner::load(&cfg, &dir, &origin).unwrap();
        assert_eq!(s2.keys[0].tag, s.keys[0].tag);
        let _ = std::fs::remove_dir_all(dir);
    }
}
