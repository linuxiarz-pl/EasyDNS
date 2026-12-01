//! RFC 5011 trust anchor maintenance for the resolver (`recursion.rfc5011`).
use std::path::{Path, PathBuf};
use std::time::Duration;

use dns_core::proto::rr::RecordType;
use dns_recursive::rfc5011::ManagedKeys;
use dns_recursive::validator::{Anchor, Validator};

use crate::runtime::Shared;

/// Checked this often; a zone is refreshed when half its DNSKEY TTL has passed
/// (between 1 hour and 15 days, RFC 5011 section 2.3).
pub const TICK: Duration = Duration::from_secs(3600);

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn state_path(cfg: &dns_config::Config) -> PathBuf {
    cfg.data_dir().join("managed-keys.json")
}

fn load_path(path: &Path) -> Result<ManagedKeys, String> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(ManagedKeys::default()),
        Err(e) => return Err(format!("cannot read RFC 5011 trust-anchor state {}: {e}", path.display())),
    };
    serde_json::from_slice(&bytes).map_err(|e| format!("invalid RFC 5011 trust-anchor state {}: {e}", path.display()))
}

pub fn load(cfg: &dns_config::Config) -> Result<ManagedKeys, String> {
    load_path(&state_path(cfg))
}

fn save(cfg: &dns_config::Config, m: &ManagedKeys) {
    let path = state_path(cfg);
    match serde_json::to_vec_pretty(m) {
        Ok(bytes) => {
            if let Err(e) = dns_core::zonefile::atomic_write(&path, &bytes) {
                tracing::error!(path = %path.display(), error = %e, "cannot save RFC 5011 trust-anchor state");
            }
        }
        Err(e) => tracing::error!(path = %path.display(), error = %e, "cannot serialize RFC 5011 trust-anchor state"),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod persistence_tests {
    use super::*;

    #[test]
    fn missing_state_is_initial_install_but_corrupt_state_is_an_error() {
        let dir = std::env::temp_dir().join(format!("edns-anchors-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("managed-keys.json");
        let _ = std::fs::remove_file(&path);
        assert_eq!(load_path(&path).unwrap(), ManagedKeys::default());
        std::fs::write(&path, b"not json").unwrap();
        assert!(load_path(&path).unwrap_err().contains("invalid RFC 5011"));
        std::fs::write(&path, serde_json::to_vec(&ManagedKeys::default()).unwrap()).unwrap();
        assert_eq!(load_path(&path).unwrap(), ManagedKeys::default());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

/// Seed untracked anchor zones from the validator's DNSKEY anchors, then put the managed
/// trusted keys into the validator. Called when a runtime is built.
pub fn apply(m: &mut ManagedKeys, v: &Validator) {
    let t = now();
    let anchors = v.anchor_list();
    let mut zones: Vec<_> = anchors.iter().map(|(n, _)| n.clone()).collect();
    zones.dedup();
    for z in zones {
        let keys: Vec<_> = anchors
            .iter()
            .filter(|(n, a)| n.eq_ignore_root_case(&z) && matches!(a, Anchor::Key(_)))
            .filter_map(|(_, a)| match a {
                Anchor::Key(k) => Some(k.clone()),
                Anchor::Ds(_) => None,
            })
            .collect();
        m.seed(&z, &keys, t);
    }
    for z in m.zones() {
        let trusted = m.trusted(&z);
        let current: Vec<_> = anchors
            .iter()
            .filter(|(n, _)| n.eq_ignore_root_case(&z))
            .filter_map(|(_, a)| match a {
                Anchor::Key(k) => Some(k.clone()),
                Anchor::Ds(_) => None,
            })
            .collect();
        if !trusted.is_empty() && trusted != current {
            v.set_zone_keys(&z, trusted);
        }
    }
}

/// One maintenance pass: refresh due zones, update the validator, persist.
pub async fn tick(shared: &Shared) {
    let rt = shared.rt();
    if !(rt.cfg.recursion.dnssec_validation && rt.cfg.recursion.rfc5011) {
        return;
    }
    let Some(res) = rt.resolver.clone() else { return };
    let Some(v) = res.validator() else { return };
    let mut m = match load(&rt.cfg) {
        Ok(m) => m,
        Err(e) => {
            tracing::error!(error = %e, "RFC 5011 maintenance skipped; existing trust anchors kept");
            return;
        }
    };
    apply(&mut m, v);
    let t = now();
    for z in m.zones() {
        let last = m.refreshed.get(&z.to_lowercase().to_ascii()).copied().unwrap_or(0);
        let ans = res.fetch_dnskey(&z).await;
        let ttl = ans.answers.iter().filter(|r| r.record_type() == RecordType::DNSKEY).map(|r| u64::from(r.ttl)).min().unwrap_or(86_400);
        let every = (ttl / 2).clamp(3600, 15 * 86_400);
        if last != 0 && t < last + every {
            continue;
        }
        match m.refresh(&z, &ans.answers, t) {
            Ok(log) => {
                for l in log {
                    tracing::warn!(zone = %z, "trust anchor: {l}");
                }
            }
            Err(e) => tracing::warn!(zone = %z, error = %e, "trust anchor refresh failed; anchors unchanged"),
        }
    }
    apply(&mut m, v);
    save(&rt.cfg, &m);
}
