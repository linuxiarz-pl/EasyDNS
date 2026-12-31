//! Secondary zone synchronisation driven by SOA timers (RFC 1034 section 4.3.5, RFC 1996).
//!
//! * startup: load the last persisted snapshot (if still within EXPIRE),
//! * refresh: SOA query to the primaries; IXFR (fallback AXFR) when the serial is newer,
//! * NOTIFY / manual sync wakes the task immediately,
//! * failure: retry after RETRY; after EXPIRE without success the zone stops being served
//!   (queries get SERVFAIL) until a refresh succeeds.
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use dns_config::TransferPreference;
use dns_core::client::{QueryOptions, TlsTarget, TransferKind, TransferLimits, query, query_tls, transfer_via};
use dns_core::proto::rr::{RData, RecordType};
use dns_core::tsig::now;
use serde::{Deserialize, Serialize};

use crate::store::{TransferEvent, ZoneEntry};
use crate::xfr::{Applied, apply_transfer};

#[derive(Debug, Serialize, Deserialize)]
struct Meta {
    last_success_unix: u64,
    serial: u32,
    primary: String,
}

fn meta_path(e: &ZoneEntry) -> std::path::PathBuf {
    let mut p = e.file.clone().into_os_string();
    p.push(".meta.json");
    p.into()
}

fn read_metadata(path: &std::path::Path) -> Result<Option<Meta>, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read secondary freshness metadata {}: {e}", path.display())),
    };
    serde_json::from_str(&text)
        .map(Some)
        .map_err(|e| format!("invalid secondary freshness metadata {}: {e}", path.display()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod persistence_tests {
    use super::*;

    #[test]
    fn secondary_metadata_differentiates_absence_and_corruption() {
        let dir = std::env::temp_dir().join(format!("edns-meta-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("example.zone.meta.json");
        let _ = std::fs::remove_file(&path);
        assert!(read_metadata(&path).unwrap().is_none());
        std::fs::write(&path, "bad json").unwrap();
        assert!(read_metadata(&path).unwrap_err().contains("invalid secondary freshness metadata"));
        std::fs::write(&path, r#"{"last_success_unix":123,"serial":100,"primary":"127.0.0.1:53"}"#).unwrap();
        assert_eq!(read_metadata(&path).unwrap().unwrap().serial, 100);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

/// Load the persisted snapshot at startup.
pub fn load_snapshot(e: &ZoneEntry) {
    match std::fs::metadata(&e.file) {
        Ok(m) if m.is_file() => {}
        Ok(_) => {
            tracing::error!(zone = %e.name, path = %e.file.display(), "secondary snapshot path is not a regular file");
            return;
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
        Err(err) => {
            tracing::error!(zone = %e.name, path = %e.file.display(), error = %err, "cannot inspect secondary snapshot");
            return;
        }
    }
    let zone = match crate::zone::Zone::from_file(&e.file, &e.name, usize::MAX, &|_| true) {
        Ok(z) => z,
        Err(err) => {
            tracing::error!(zone = %e.name, error = %err, "invalid secondary snapshot");
            return;
        }
    };
    let (_, _, expire, _) = zone.soa_timers();
    let meta = match read_metadata(&meta_path(e)) {
        Ok(meta) => meta,
        Err(err) => {
            tracing::warn!(zone = %e.name, error = %err, "secondary freshness metadata unavailable; snapshot will be treated as expired");
            None
        }
    };
    // Never trust freshness metadata from a partially completed disk commit.
    let meta = meta.filter(|m| m.serial == zone.serial());
    let last = meta.as_ref().map(|m| m.last_success_unix).unwrap_or(0);
    let expired = now().saturating_sub(last) > u64::from(expire);
    tracing::info!(zone = %e.name, serial = zone.serial(), expired, "loaded secondary snapshot");
    e.install(zone, Vec::new());
    e.set_expired(expired);
    e.update_status(|s| {
        s.last_success_unix = (last > 0).then_some(last);
        s.expires_at_unix = (last > 0).then_some(last + u64::from(expire));
        s.source = meta.map(|m| m.primary);
    });
}

/// Persist the candidate *before* publishing it. A failed disk write must
/// never be reported as a successful transfer or acknowledged as a new SOA.
fn persist_snapshot(e: &ZoneEntry, zone: &crate::zone::Zone, primary: SocketAddr) -> Result<(), String> {
    let text = dns_core::zonefile::emit(&e.name, &zone.all_records());
    dns_core::zonefile::atomic_write(&e.file, text.as_bytes()).map_err(|err| format!("secondary snapshot {}: {err}", e.file.display()))?;
    persist_metadata(e, zone.serial(), primary)
}

fn persist_metadata(e: &ZoneEntry, serial: u32, primary: SocketAddr) -> Result<(), String> {
    let meta = Meta { last_success_unix: now(), serial, primary: primary.to_string() };
    let text = serde_json::to_string(&meta).map_err(|err| format!("secondary metadata serialize: {err}"))?;
    dns_core::zonefile::atomic_write(&meta_path(e), text.as_bytes())
        .map_err(|err| format!("secondary metadata {}: {err}", meta_path(e).display()))
}

/// Repair a missing or stale snapshot when the remote and in-memory SOA match.
fn persist_meta_only(e: &ZoneEntry, primary: SocketAddr) -> Result<(), String> {
    let Some(zone) = e.snapshot_any() else { return Err("secondary snapshot not loaded".into()) };
    let meta_serial = match read_metadata(&meta_path(e)) {
        Ok(meta) => meta.map(|m| m.serial),
        Err(err) => {
            tracing::warn!(zone = %e.name, error = %err, "secondary freshness metadata needs repair");
            None
        }
    };
    if !e.file.is_file() || meta_serial != Some(zone.serial()) {
        return persist_snapshot(e, &zone, primary);
    }
    persist_metadata(e, zone.serial(), primary)
}

/// Outcome of one refresh attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefreshOutcome {
    UpToDate(u32),
    Updated { serial: u32, kind: &'static str },
}

async fn primary_serial(e: &ZoneEntry, tls: Option<&TlsTarget>, primary: SocketAddr) -> Result<u32, String> {
    let opts = QueryOptions {
        timeout: Duration::from_secs(3),
        retries: 1,
        recursion_desired: false,
        tsig: e.client_key.clone(),
        ..Default::default()
    };
    let message = match tls {
        Some(t) => query_tls(primary, t, &e.name, RecordType::SOA, &opts).await,
        None => query(primary, &e.name, RecordType::SOA, &opts).await.map(|ex| ex.message),
    }
    .map_err(|err| format!("{primary}: {err}"))?;
    if !message.metadata.authoritative {
        return Err(format!("{primary} is not authoritative for {}", e.name));
    }
    message
        .answers
        .iter()
        .find_map(|r| match &r.data {
            RData::SOA(s) if r.name.eq_ignore_root(&e.name) => Some(s.serial),
            _ => None,
        })
        .ok_or_else(|| format!("{primary}: no SOA in answer ({})", message.metadata.response_code))
}

async fn do_transfer(e: &ZoneEntry, tls: Option<&TlsTarget>, primary: SocketAddr, ixfr: bool) -> Result<RefreshOutcome, String> {
    let current = e.snapshot_any();
    let kind = match (&current, ixfr) {
        (Some(z), true) => TransferKind::Ixfr { current_soa: Box::new(z.soa().clone()) },
        _ => TransferKind::Axfr,
    };
    let label = if matches!(kind, TransferKind::Axfr) { "AXFR" } else { "IXFR" };
    let limits = TransferLimits { timeout: e.config.transfer.timeout, max_records: e.max_records, ..Default::default() };
    let started = Instant::now();
    let res = transfer_via(primary, tls, &e.name, &kind, e.client_key.as_ref(), limits).await;
    let mut ev = TransferEvent {
        time_unix: now(),
        direction: "in",
        kind: label.to_string(),
        peer: if tls.is_some() { format!("{primary} (TLS)") } else { primary.to_string() },
        serial: None,
        records: 0,
        ok: false,
        error: None,
        duration_ms: 0,
    };
    let outcome = match res {
        Err(err) => Err(err.to_string()),
        Ok(stream) => {
            ev.records = stream.records.len();
            match apply_transfer(&e.name, current.as_deref(), &stream.records, e.max_records) {
                Ok(Applied::UpToDate) => {
                    persist_meta_only(e, primary).map(|()| RefreshOutcome::UpToDate(current.as_ref().map(|z| z.serial()).unwrap_or(0)))
                }
                Ok(Applied::Full(z)) => {
                    let serial = z.serial();
                    let diffs = match &current {
                        Some(old) if dns_core::serial::is_newer(serial, old.serial()) => {
                            let (rm, add) = old.diff(&z);
                            vec![crate::journal::Diff::new(old.soa().clone(), z.soa().clone(), rm, add)]
                        }
                        _ => Vec::new(),
                    };
                    match persist_snapshot(e, &z, primary) {
                        Ok(()) => {
                            e.install(z, diffs);
                            let kind = if label == "IXFR" { "IXFR(AXFR-style)" } else { "AXFR" };
                            ev.kind = kind.into();
                            Ok(RefreshOutcome::Updated { serial, kind })
                        }
                        Err(err) => Err(err),
                    }
                }
                Ok(Applied::Incremental(z, diffs)) => {
                    let serial = z.serial();
                    match persist_snapshot(e, &z, primary) {
                        Ok(()) => {
                            e.install(z, diffs);
                            Ok(RefreshOutcome::Updated { serial, kind: "IXFR" })
                        }
                        Err(err) => Err(err),
                    }
                }
                Err(err) => Err(format!("transfer rejected: {err}")),
            }
        }
    };
    ev.duration_ms = started.elapsed().as_millis() as u64;
    match &outcome {
        Ok(RefreshOutcome::Updated { serial, .. }) | Ok(RefreshOutcome::UpToDate(serial)) => {
            ev.ok = true;
            ev.serial = Some(*serial);
        }
        Err(err) => ev.error = Some(err.clone()),
    }
    e.record_transfer(ev);
    outcome
}

/// One refresh cycle against the configured primaries (in order).
pub async fn refresh_once(e: &ZoneEntry) -> Result<RefreshOutcome, String> {
    let _refresh_guard = e.refresh_lock.lock().await;
    let mut errors = Vec::new();
    let tls = e.transfer_tls.as_ref().map(crate::store::TransferTls::target).transpose()?;
    let tls = tls.as_ref();
    for &primary in &e.config.primaries {
        let remote = match primary_serial(e, tls, primary).await {
            Ok(s) => s,
            Err(err) => {
                errors.push(err);
                continue;
            }
        };
        let current = e.snapshot_any();
        if let Some(z) = &current
            && !dns_core::serial::is_newer(remote, z.serial())
        {
            if remote != z.serial() {
                tracing::warn!(zone = %e.name, local = z.serial(), remote, %primary, "primary serial is older than ours; not transferring");
                errors.push(format!("{primary}: primary serial {remote} older than local {}", z.serial()));
                continue;
            }
            match persist_meta_only(e, primary) {
                Ok(()) => return Ok(RefreshOutcome::UpToDate(z.serial())),
                Err(err) => {
                    errors.push(format!("{primary}: {err}"));
                    continue;
                }
            }
        }
        let want_ixfr = e.config.transfer.prefer == TransferPreference::Ixfr && current.is_some();
        let res = match do_transfer(e, tls, primary, want_ixfr).await {
            Err(err) if want_ixfr && e.config.transfer.fallback_axfr => {
                tracing::warn!(zone = %e.name, %primary, error = %err, "IXFR failed; falling back to AXFR");
                do_transfer(e, tls, primary, false).await
            }
            r => r,
        };
        match res {
            Ok(o) => {
                e.update_status(|s| s.source = Some(primary.to_string()));
                return Ok(o);
            }
            Err(err) => errors.push(format!("{primary}: {err}")),
        }
    }
    Err(if errors.is_empty() { "no primaries configured".into() } else { errors.join("; ") })
}

/// Long-running refresh task for one secondary zone.
pub async fn run(e: Arc<ZoneEntry>, on_update: impl Fn(&Arc<ZoneEntry>) + Send + 'static) {
    let mut next = Duration::ZERO;
    loop {
        if e.shutdown.load(Ordering::Acquire) {
            tracing::info!(zone = %e.name, "secondary task stopped");
            return;
        }
        e.update_status(|s| s.next_refresh_unix = Some(now() + next.as_secs()));
        tokio::select! {
            _ = tokio::time::sleep(next) => {}
            _ = e.refresh_trigger.notified() => {}
        }
        if e.shutdown.load(Ordering::Acquire) {
            return;
        }
        let result = refresh_once(&e).await;
        let t = now();
        let (refresh, retry, expire, _) = e.snapshot_any().map(|z| z.soa_timers()).unwrap_or((3600, 60, 604_800, 300));
        // Never hammer primaries: clamp timers to sane minimums.
        let (refresh, retry) = (refresh.max(5), retry.max(5));
        match result {
            Ok(outcome) => {
                tracing::info!(zone = %e.name, ?outcome, "refresh ok");
                e.set_expired(false);
                e.update_status(|s| {
                    s.last_refresh_unix = Some(t);
                    s.last_success_unix = Some(t);
                    s.expires_at_unix = Some(t + u64::from(expire));
                    s.last_error = None;
                });
                if matches!(outcome, RefreshOutcome::Updated { .. }) {
                    on_update(&e);
                }
                next = Duration::from_secs(u64::from(refresh));
            }
            Err(err) => {
                tracing::warn!(zone = %e.name, error = %err, "refresh failed");
                let st = e.status();
                let expired = match st.last_success_unix {
                    Some(last) => t.saturating_sub(last) > u64::from(expire),
                    None => e.snapshot_any().is_none(),
                };
                if expired && !e.is_expired() && e.snapshot_any().is_some() {
                    tracing::error!(zone = %e.name, "zone EXPIRED: no successful refresh within SOA expire; answering SERVFAIL");
                }
                e.set_expired(expired);
                e.update_status(|s| {
                    s.last_refresh_unix = Some(t);
                    s.last_error = Some(err);
                });
                next = Duration::from_secs(u64::from(retry));
            }
        }
    }
}

/// Re-exported so the server can record outbound transfers without depending on internals.
pub fn status_snapshot(e: &ZoneEntry) -> crate::store::ZoneStatus {
    crate::store::status_lock(e).clone()
}
