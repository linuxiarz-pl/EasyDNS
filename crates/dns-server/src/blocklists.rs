//! Remote block list downloads, used by the built-in scheduler (`policy.update_interval`)
//! and by `easydns blocklists update`.
//!
//! * Conditional requests (`If-None-Match` / `If-Modified-Since`): unchanged lists cost
//!   one small response.
//! * A failed or implausible download (HTTP error, empty body, an HTML page) keeps the
//!   previous copy; the server keeps blocking with it.
//! * The state of every list (last attempt, last success, ETag, rule bytes, error) is in
//!   `<data_dir>/blocklists/<name>.state.json` and is shown by the API.
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dns_config::{BlocklistConfig, Config};
use serde::{Deserialize, Serialize};

use crate::runtime::{Runtime, Shared};

/// Largest list accepted.
pub const MAX_LIST_BYTES: usize = 64 * 1024 * 1024;
const TIMEOUT: Duration = Duration::from_secs(60);

/// Persistent per-list state.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ListState {
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    /// Unix seconds.
    pub last_attempt: u64,
    pub last_success: u64,
    pub bytes: u64,
    pub ok: bool,
    pub message: String,
    #[serde(default)]
    pub parsed: usize,
    #[serde(default)]
    pub rejected: usize,
    #[serde(default)]
    pub unsupported: usize,
    #[serde(default)]
    pub duplicates: usize,
}

/// Outcome of one list download.
#[derive(Debug, Clone, Serialize)]
pub struct Outcome {
    pub name: String,
    pub changed: bool,
    pub ok: bool,
    pub message: String,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn list_path(cfg: &Config, name: &str) -> PathBuf {
    cfg.data_dir().join("blocklists").join(format!("{name}.txt"))
}

fn state_path(cfg: &Config, name: &str) -> PathBuf {
    cfg.data_dir().join("blocklists").join(format!("{name}.state.json"))
}

pub fn load_state(cfg: &Config, name: &str) -> ListState {
    let path = state_path(cfg, name);
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return ListState::default(),
        Err(e) => {
            tracing::warn!(list = %name, path = %path.display(), error = %e, "cannot load block list state; using defaults");
            return ListState::default();
        }
    };
    serde_json::from_slice(&bytes).unwrap_or_else(|e| {
        tracing::warn!(list = %name, path = %path.display(), error = %e, "invalid block list state; using defaults");
        ListState::default()
    })
}

fn save_state(cfg: &Config, name: &str, s: &ListState) {
    let path = state_path(cfg, name);
    match serde_json::to_vec_pretty(s) {
        Ok(bytes) => {
            if let Err(e) = dns_core::zonefile::atomic_write(&path, &bytes) {
                tracing::error!(list = %name, path = %path.display(), error = %e, "cannot save block list state");
            }
        }
        Err(e) => tracing::error!(list = %name, path = %path.display(), error = %e, "cannot serialize block list state"),
    }
}

/// The interval that applies to a list, if it is scheduled at all.
pub fn interval_of(cfg: &Config, l: &BlocklistConfig) -> Option<Duration> {
    if !l.enabled || l.url.is_none() {
        return None;
    }
    let d = l.update_interval.unwrap_or(cfg.policy.update_interval);
    (!d.is_zero()).then_some(d.max(Duration::from_secs(60)))
}

/// Reject bodies that cannot be a block list (empty, binary, an HTML error page).
fn plausible(body: &[u8]) -> Result<(), String> {
    let head = String::from_utf8_lossy(&body[..body.len().min(512)]).to_ascii_lowercase();
    let t = head.trim_start();
    if body.iter().all(|b| b.is_ascii_whitespace()) {
        return Err("empty list".into());
    }
    if t.starts_with("<!doctype") || t.starts_with("<html") {
        return Err("received an HTML page, not a list".into());
    }
    if body[..body.len().min(4096)].contains(&0) {
        return Err("binary data, not a list".into());
    }
    Ok(())
}

/// Download one list. `force` ignores the stored validators (full download).
pub async fn update_list(cfg: &Config, l: &BlocklistConfig, force: bool) -> Outcome {
    let Some(url) = &l.url else {
        return Outcome { name: l.name.clone(), changed: false, ok: true, message: "local file".into() };
    };
    let mut st = load_state(cfg, l.key());
    st.last_attempt = now();
    let have_copy = list_path(cfg, l.key()).is_file();
    let mut hdrs: Vec<(&str, String)> = Vec::new();
    if !force && have_copy {
        if let Some(e) = &st.etag {
            hdrs.push(("If-None-Match", e.clone()));
        }
        if let Some(m) = &st.last_modified {
            hdrs.push(("If-Modified-Since", m.clone()));
        }
    }
    let hdr_refs: Vec<(&str, &str)> = hdrs.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let ca = match &cfg.policy.update_ca_file {
        Some(p) => {
            let path = cfg.resolve_path(p);
            match std::fs::read(&path) {
                Ok(bytes) => Some(bytes),
                Err(e) => {
                    tracing::error!(list = %l.name, path = %path.display(), error = %e, "cannot read configured update CA file");
                    let message = format!("cannot read configured update CA file {}: {e}; previous copy kept", path.display());
                    st.ok = false;
                    st.message = message.clone();
                    save_state(cfg, l.key(), &st);
                    return Outcome { name: l.name.clone(), changed: false, ok: false, message };
                }
            }
        }
        None => None,
    };
    let r = dns_core::tls::https_get_with(url, TIMEOUT, MAX_LIST_BYTES, &hdr_refs, ca.as_deref()).await;
    let (changed, ok, message) = match r {
        Ok(resp) if resp.status == 304 => (false, true, "not modified".to_string()),
        Ok(resp) if resp.status == 200 => match plausible(&resp.body) {
            Err(e) => (false, false, format!("{e}; previous copy kept")),
            Ok(()) => {
                let content = match std::str::from_utf8(&resp.body) {
                    Ok(t) => t,
                    Err(_) => {
                        st.ok = false;
                        st.message = "list is not UTF-8; previous copy kept".into();
                        save_state(cfg, l.key(), &st);
                        return Outcome { name: l.name.clone(), changed: false, ok: false, message: st.message };
                    },
                };
                match dns_policy::parse_source(content, l.format) {
                    Err(e) => (false, false, format!("{e}; previous copy kept")),
                    Ok(parsed) => match dns_core::zonefile::atomic_write(&list_path(cfg, l.key()), &resp.body) {
                        Ok(()) => {
                            st.etag = resp.header("etag").map(str::to_string);
                            st.last_modified = resp.header("last-modified").map(str::to_string);
                            st.bytes = resp.body.len() as u64;
                            st.parsed = parsed.parsed;
                            st.rejected = parsed.rejected;
                            st.unsupported = parsed.unsupported;
                            st.duplicates = parsed.duplicates;
                            (true, true, format!("updated, {} DNS rules ({} bytes)", parsed.parsed, resp.body.len()))
                        }
                        Err(e) => (false, false, format!("cannot write the list: {e}")),
                    },
                }
            },
        },
        Ok(resp) => (false, false, format!("HTTP {}; previous copy kept", resp.status)),
        Err(e) => (false, false, format!("{e}; previous copy kept")),
    };
    if ok {
        st.last_success = st.last_attempt;
    }
    st.ok = ok;
    st.message = message.clone();
    save_state(cfg, l.key(), &st);
    Outcome { name: l.name.clone(), changed, ok, message }
}

/// Rebuild the runtime from its own configuration (re-reads the list files).
pub fn rebuild(shared: &Shared) -> Result<(), String> {
    let old = shared.rt();
    let (rt, _fresh) = Runtime::build((*old.cfg).clone(), Arc::clone(&shared.cache), Some(&old))?;
    // a configuration reload that happened meanwhile has already re-read the lists
    shared.swap_if_current(&old, rt);
    Ok(())
}

/// When a list is due: interval after its last attempt (first run: immediately when the
/// list was never downloaded, else after one interval). A small per-list offset spreads
/// downloads.
fn due(cfg: &Config, l: &BlocklistConfig, every: Duration, now: u64, dir: &Path) -> bool {
    let st = load_state(cfg, l.key());
    if st.last_attempt == 0 {
        return !dir.join(format!("{}.txt", l.key())).is_file() || now >= file_age_base(dir, l.key()) + every.as_secs();
    }
    // after a failure retry sooner (1/4 of the interval, at least 5 min)
    let wait = if st.ok { every.as_secs() } else { (every.as_secs() / 4).max(300).min(every.as_secs()) };
    let jitter = l.key().bytes().fold(0u64, |v, b| v.wrapping_mul(31).wrapping_add(b as u64)) % 31;
    now >= st.last_attempt.saturating_add(wait).saturating_add(jitter)
}

fn file_age_base(dir: &Path, name: &str) -> u64 {
    std::fs::metadata(dir.join(format!("{name}.txt")))
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// One scheduler pass: download every due list; rebuild the policy when something changed.
pub async fn tick(shared: &Shared) -> Vec<Outcome> {
    let cfg = shared.rt().cfg.clone();
    let dir = cfg.data_dir().join("blocklists");
    let t = now();
    let mut out = Vec::new();
    for l in &cfg.policy.blocklists {
        let Some(every) = interval_of(&cfg, l) else { continue };
        if due(&cfg, l, every, t, &dir) {
            let o = update_list(&cfg, l, false).await;
            if o.ok {
                tracing::info!(list = %o.name, result = %o.message, "block list checked");
            } else {
                tracing::warn!(list = %o.name, error = %o.message, "block list update failed");
            }
            out.push(o);
        }
    }
    if out.iter().any(|o| o.changed) {
        match rebuild(shared) {
            Ok(()) => tracing::info!("block lists reloaded"),
            Err(e) => tracing::error!(error = %e, "reloading block lists failed; previous lists stay active"),
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn corrupt_state_is_detected_and_reset_without_panic() {
        let dir = std::env::temp_dir().join(format!("edns-blockstate-{}", std::process::id()));
        let mut cfg = Config::default();
        cfg.server.data_dir = dir.clone();
        let path = state_path(&cfg, "bad-list");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        assert_eq!(load_state(&cfg, "bad-list"), ListState::default());
        std::fs::write(&path, "corrupted json").unwrap();
        assert_eq!(load_state(&cfg, "bad-list"), ListState::default());
        let expected = ListState { last_attempt: 123, ..Default::default() };
        save_state(&cfg, "bad-list", &expected);
        assert_eq!(load_state(&cfg, "bad-list"), expected);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn plausibility() {
        assert!(plausible(b"ads.example\n").is_ok());
        assert!(plausible(b"0.0.0.0 ads.example\n").is_ok());
        assert!(plausible(b"   \n").is_err());
        assert!(plausible(b"<!DOCTYPE html><html>").is_err());
        assert!(plausible(b"\n<html>error").is_err());
        assert!(plausible(b"a\0b").is_err());
    }
}
