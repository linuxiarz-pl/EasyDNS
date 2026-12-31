//! Automated DNSSEC key rollover (RFC 6781 section 4.1, timing per RFC 7583).
//!
//! Every key file `<zone>.<tag>.<ksk|zsk|csk>.key` may have a state file
//! `<zone>.<tag>.<role>.state` (JSON) with the key's planned timeline. A key without a
//! state file is published and active since its file was written (manual operation, as
//! before). All times of a rollover are fixed when the successor is created; signing
//! only compares them with the clock, so a restart never changes the plan.
//!
//! * **ZSK - pre-publication.** `zsk_lifetime` before the old key expires, a successor
//!   is published; it becomes active after `Ipub` = DNSKEY TTL + propagation delay, when
//!   the old key stops signing. The old key stays published for the largest TTL in the
//!   zone + propagation delay (signatures made with it may still be cached), then it is
//!   removed.
//! * **KSK / CSK - double-KSK with CDS.** A successor is published; after `Ipub` it signs
//!   the DNSKEY RRset (a CSK successor also takes over the zone data) and CDS/CDNSKEY
//!   point to it, so a parent that scans CDS (RFC 7344/8078) replaces the DS. The old key
//!   is kept until the new DS is seen at the parent (`parental_agents` are queried, or
//!   `easydns dnssec ds-seen` is run) plus the parent's DS TTL and propagation delay.
//!
//! * **Algorithm change** (`algorithm_rollover: true`, RFC 6781 section 4.1.4, the
//!   conservative way that every validator accepts). Keys of the new algorithm first only
//!   sign; when no answer without their signatures can be cached any more, they enter the
//!   DNSKEY RRset; when that is known everywhere, CDS/CDNSKEY point to the new KSK. After
//!   its DS is seen at the parent (and the old DS has expired) the old keys leave the DNSKEY
//!   RRset, and only when that is known everywhere do they stop signing.
//!
//! Removed keys are moved to `<keys_dir>/removed/`.
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Role of a key file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Ksk,
    Zsk,
    Csk,
}

impl Role {
    pub fn from_file_name(name: &str) -> Option<Self> {
        let n = name.to_ascii_lowercase();
        if n.ends_with(".csk.key") {
            Some(Role::Csk)
        } else if n.ends_with(".ksk.key") {
            Some(Role::Ksk)
        } else if n.ends_with(".zsk.key") {
            Some(Role::Zsk)
        } else {
            None
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Ksk => "ksk",
            Role::Zsk => "zsk",
            Role::Csk => "csk",
        }
    }
    /// Signs the DNSKEY RRset (flag 257).
    pub fn is_ksk(self) -> bool {
        self != Role::Zsk
    }
}

/// Planned timeline of one key (unix seconds).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Timing {
    pub created: u64,
    /// In the DNSKEY RRset from this time.
    pub published: u64,
    /// Signs from this time (DNSKEY for KSK/CSK, zone data for ZSK/CSK).
    pub active: Option<u64>,
    /// Stops signing.
    pub retired: Option<u64>,
    /// Leaves the DNSKEY RRset.
    pub removed: Option<u64>,
    /// DS for this key observed at the parent (KSK/CSK).
    pub ds_seen: Option<u64>,
    /// Tag of the key that replaces this one.
    pub successor: Option<u16>,
    /// The key was created to change the algorithm of the zone.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub new_algorithm: bool,
    /// The parent should have a DS for this key only from this time (algorithm change).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ds_from: Option<u64>,
    /// Leaves the DNSKEY RRset at this time but goes on signing until `retired`
    /// (algorithm change).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub withdrawn: Option<u64>,
}

impl Timing {
    pub fn is_published(&self, now: u64) -> bool {
        self.published <= now && self.removed.is_none_or(|r| now < r) && self.withdrawn.is_none_or(|w| now < w)
    }
    /// The parent may be asked for a DS of this key.
    pub fn wants_ds(&self, now: u64) -> bool {
        self.is_active(now) && self.is_published(now) && self.ds_from.is_none_or(|d| d <= now)
    }
    pub fn is_active(&self, now: u64) -> bool {
        self.active.is_some_and(|a| a <= now) && self.retired.is_none_or(|r| now < r) && self.removed.is_none_or(|r| now < r)
    }
    /// Next planned change after `now`.
    pub fn next_event(&self, now: u64) -> Option<u64> {
        [Some(self.published), self.active, self.retired, self.removed, self.ds_from, self.withdrawn].into_iter().flatten().filter(|t| *t > now).min()
    }
}

/// Path of the state file of a key file.
pub fn state_path(key_file: &Path) -> PathBuf {
    key_file.with_extension("state")
}

/// Read key timing. A missing state file denotes a manual key; corrupt or unreadable
/// state is an error, never a request to reactivate an old key.
pub fn load_timing(key_file: &Path) -> Result<(Timing, bool), String> {
    let path = state_path(key_file);
    match std::fs::read(&path) {
        Ok(bytes) => {
            let timing = serde_json::from_slice::<Timing>(&bytes)
                .map_err(|e| format!("invalid DNSSEC key timing {}: {e}", path.display()))?;
            return Ok((timing, true));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("cannot read DNSSEC key timing {}: {e}", path.display())),
    }
    let modified = std::fs::metadata(key_file)
        .and_then(|m| m.modified())
        .map_err(|e| format!("cannot inspect DNSSEC key {}: {e}", key_file.display()))?;
    let mtime = modified.duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    Ok((Timing { created: mtime, published: 0, active: Some(0), ..Default::default() }, false))
}

pub fn save_timing(key_file: &Path, t: &Timing) -> Result<(), String> {
    let p = state_path(key_file);
    let b = serde_json::to_vec_pretty(t).map_err(|e| e.to_string())?;
    dns_core::zonefile::atomic_write(&p, &b).map_err(|e| format!("{}: {e}", p.display()))
}

/// Inputs of one planning step.
#[derive(Debug, Clone, Copy)]
pub struct Policy {
    pub zsk_lifetime: u64,
    pub ksk_lifetime: u64,
    pub propagation: u64,
    pub ds_ttl: u64,
    pub dnskey_ttl: u64,
    pub max_zone_ttl: u64,
}

impl Policy {
    fn ipub(&self) -> u64 {
        self.dnskey_ttl + self.propagation
    }
}

/// What a planning step decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Create a successor for key `index` with this timeline.
    Successor { of: usize, role: Role, timing: Timing },
    /// Update the timing of key `index`.
    Update { index: usize, timing: Timing },
    /// Move key `index` out of the key directory.
    Remove { index: usize },
}

/// Decide ZSK/KSK successor creation and removals for the keys (role, timing) at `now`.
/// Pure; the caller executes the actions.
fn plan(keys: &[(Role, Timing)], p: &Policy, now: u64) -> Vec<Action> {
    let mut out = Vec::new();
    for (i, (role, t)) in keys.iter().enumerate() {
        if t.removed.is_some_and(|r| r <= now) {
            out.push(Action::Remove { index: i });
            continue;
        }
        let lifetime = if *role == Role::Zsk { p.zsk_lifetime } else { p.ksk_lifetime };
        let Some(active) = t.active else { continue };
        if lifetime == 0 || t.successor.is_some() || t.retired.is_some() || !t.is_active(now) {
            continue;
        }
        if now + p.ipub() >= active.saturating_add(lifetime) {
            let start = now + p.ipub();
            out.push(Action::Successor {
                of: i,
                role: *role,
                timing: Timing { created: now, published: now, active: Some(start), ..Default::default() },
            });
            if *role == Role::Zsk {
                let mut old = t.clone();
                old.retired = Some(start);
                old.removed = Some(start + p.max_zone_ttl + p.propagation);
                out.push(Action::Update { index: i, timing: old });
            }
        }
    }
    out
}

/// Like [`plan`], with key tags: also retires old KSKs/CSKs whose successor's DS was seen.
pub fn plan_with_tags(keys: &[(u16, Role, Timing)], p: &Policy, now: u64) -> Vec<Action> {
    let plain: Vec<(Role, Timing)> = keys.iter().map(|(_, r, t)| (*r, t.clone())).collect();
    let mut out = plan(&plain, p, now);
    for (i, (_, role, t)) in keys.iter().enumerate() {
        if !role.is_ksk() || t.removed.is_some() {
            continue;
        }
        let Some(succ) = t.successor else { continue };
        let Some((_, _, next)) = keys.iter().find(|(tag, _, _)| *tag == succ) else { continue };
        if next.new_algorithm {
            continue; // see `plan_algorithm`
        }
        let Some(seen) = next.ds_seen else { continue };
        let mut old = t.clone();
        let end = seen + p.ds_ttl + p.propagation;
        old.retired = Some(end);
        old.removed = Some(end);
        out.push(Action::Update { index: i, timing: old });
    }
    out
}

/// What to do next to bring the zone to `target`, a DNSSEC algorithm number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlgorithmStep {
    /// Every key has the wanted algorithm, or a rollover is waiting for time or for the DS.
    Nothing,
    /// Create these keys (role, timeline) with the wanted algorithm.
    Start(Vec<(Role, Timing)>),
    /// The new DS is in place: new timelines for the old keys.
    Finish(Vec<(usize, Timing)>),
}

/// Plan a change of the algorithm. `keys`: (tag, algorithm, role, timing).
pub fn plan_algorithm(keys: &[(u16, u8, Role, Timing)], target: u8, p: &Policy, now: u64) -> AlgorithmStep {
    let live: Vec<usize> = (0..keys.len()).filter(|&i| keys[i].3.removed.is_none()).collect();
    let incoming = live.iter().find(|&&i| {
        let (_, alg, role, t) = &keys[i];
        role.is_ksk() && t.new_algorithm && t.successor.is_none() && live.iter().any(|&o| keys[o].1 != *alg)
    });
    if let Some(&new) = incoming {
        // finish what was started, also when the target was changed meanwhile
        let (_, alg, _, t) = &keys[new];
        let Some(seen) = t.ds_seen else { return AlgorithmStep::Nothing };
        let withdrawn = seen + p.ds_ttl + p.propagation;
        let end = withdrawn + p.ipub();
        let old = live.iter().filter(|&&i| keys[i].1 != *alg).map(|&i| {
            let t = Timing { withdrawn: Some(withdrawn), retired: Some(end), removed: Some(end), ..keys[i].3.clone() };
            (i, t)
        });
        return AlgorithmStep::Finish(old.collect());
    }
    let same = live.iter().all(|&i| keys[i].1 == keys[live[0]].1);
    let settled = live.iter().all(|&i| keys[i].3.is_active(now) && keys[i].3.is_published(now) && keys[i].3.successor.is_none());
    // different algorithms without a plan of ours: somebody is changing it by hand
    if live.is_empty() || !same || keys[live[0]].1 == target || !settled || live.len() != keys.len() {
        return AlgorithmStep::Nothing;
    }
    let published = now + p.max_zone_ttl.max(p.dnskey_ttl) + p.propagation;
    let timing = Timing {
        created: now,
        published,
        active: Some(now),
        new_algorithm: true,
        ds_from: Some(published + p.ipub()),
        ..Default::default()
    };
    let mut roles: Vec<Role> = Vec::new();
    for &i in &live {
        if !roles.contains(&keys[i].2) {
            roles.push(keys[i].2);
        }
    }
    AlgorithmStep::Start(roles.into_iter().map(|r| (r, timing.clone())).collect())
}

/// Is a change of the algorithm under way?
pub fn algorithm_change_active(keys: &[(u16, u8, Role, Timing)]) -> bool {
    keys.iter().any(|(_, alg, _, t)| t.new_algorithm && keys.iter().any(|(_, other, _, _)| other != alg))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: u64 = 86_400;
    fn pol() -> Policy {
        Policy { zsk_lifetime: 30 * DAY, ksk_lifetime: 365 * DAY, propagation: 3600, ds_ttl: DAY, dnskey_ttl: 3600, max_zone_ttl: 86_400 }
    }
    fn active(since: u64) -> Timing {
        Timing { created: since, published: since, active: Some(since), ..Default::default() }
    }

    #[test]
    fn malformed_key_timing_must_not_reactivate_a_managed_key() {
        let dir = std::env::temp_dir().join(format!("edns-key-state-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let key = dir.join("test.example.1234.csk.key");
        std::fs::write(&key, "dummy private key").unwrap();
        assert!(!load_timing(&key).unwrap().1);
        let timing_file = state_path(&key);
        std::fs::write(&timing_file, "invalid JSON").unwrap();
        assert!(load_timing(&key).unwrap_err().contains("invalid DNSSEC key timing"));
        let timing = Timing { created: 100, published: 101, active: Some(200), ..Default::default() };
        save_timing(&key, &timing).unwrap();
        assert_eq!(load_timing(&key).unwrap(), (timing, true));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn zsk_prepublication_timeline() {
        let p = pol();
        let keys = vec![(1u16, Role::Ksk, active(0)), (2, Role::Zsk, active(0))];
        assert!(plan_with_tags(&keys, &p, 10 * DAY).is_empty());
        let now = 30 * DAY - p.ipub();
        let a = plan_with_tags(&keys, &p, now);
        assert_eq!(a.len(), 2, "{a:?}");
        let Action::Successor { of: 1, role: Role::Zsk, timing } = &a[0] else { panic!("{a:?}") };
        assert_eq!(timing.published, now);
        assert_eq!(timing.active, Some(30 * DAY));
        let Action::Update { index: 1, timing: old } = &a[1] else { panic!("{a:?}") };
        assert_eq!(old.retired, Some(30 * DAY));
        assert_eq!(old.removed, Some(30 * DAY + DAY + 3600));
        // the old key signs until the new one is active, then is only published, then goes
        assert!(old.is_active(30 * DAY - 1) && !old.is_active(30 * DAY));
        assert!(old.is_published(30 * DAY + DAY) && !old.is_published(30 * DAY + DAY + 3600));
        // removal is planned once due
        let mut k2 = keys.clone();
        k2[1].2 = Timing { successor: Some(3), ..old.clone() };
        assert!(plan_with_tags(&k2, &p, 32 * DAY).contains(&Action::Remove { index: 1 }));
    }

    #[test]
    fn ksk_waits_for_ds() {
        let p = pol();
        let now = 365 * DAY - p.ipub();
        let keys = vec![(1u16, Role::Ksk, active(0)), (2, Role::Zsk, active(now))];
        let a = plan_with_tags(&keys, &p, now);
        let Action::Successor { of: 0, role: Role::Ksk, timing } = &a[0] else { panic!("{a:?}") };
        assert_eq!(a.len(), 1, "KSK is not retired before the DS is seen");
        // successor published; the DS has not been seen: nothing happens, whatever the time
        let mut k = keys.clone();
        k[0].2.successor = Some(9);
        k.push((9, Role::Ksk, timing.clone()));
        assert!(plan_with_tags(&k, &p, 400 * DAY).iter().all(|a| !matches!(a, Action::Update { index: 0, .. })));
        // DS seen: the old KSK leaves after the DS TTL + propagation
        k[2].2.ds_seen = Some(370 * DAY);
        let a = plan_with_tags(&k, &p, 370 * DAY);
        let Some(Action::Update { timing: old, .. }) = a.iter().find(|x| matches!(x, Action::Update { index: 0, .. })) else {
            panic!("{a:?}")
        };
        assert_eq!(old.removed, Some(370 * DAY + DAY + 3600));
        assert!(old.is_active(370 * DAY + DAY) && !old.is_published(370 * DAY + DAY + 3600));
    }

    #[test]
    fn manual_keys_are_left_alone() {
        let p = Policy { zsk_lifetime: 0, ksk_lifetime: 0, ..pol() };
        let keys = vec![(1u16, Role::Csk, active(0))];
        assert!(plan_with_tags(&keys, &p, 10_000 * DAY).is_empty());
    }
}
