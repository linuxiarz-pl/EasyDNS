//! Endpoint implementations.
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::Mutex;

use axum::Json;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use dns_authoritative::{ZoneEntry, ZoneKind};
use dns_config::{ApiOverlay, BlocklistConfig, ClientPolicyConfig, Config, QueryLoggingConfig, ZoneConfig, ZoneType};
use dns_core::proto::rr::{Name, RData, Record, RecordType};
use dns_server::Runtime;
use dns_server::query_log::TailFilter;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::ApiState;
use crate::auth::{Caller, error};

pub(crate) type St = State<Arc<ApiState>>;

pub(crate) fn ok(v: Value) -> Response {
    Json(v).into_response()
}

pub(crate) fn zone_entry(st: &ApiState, zone: &str) -> Result<Arc<ZoneEntry>, Response> {
    let name = dns_core::names::parse_name(zone).map_err(|e| error(StatusCode::BAD_REQUEST, &e.to_string()))?;
    st.server.shared.rt().zones.get(&name).ok_or_else(|| error(StatusCode::NOT_FOUND, "zone not found"))
}

pub(crate) fn audit(st: &ApiState, c: &Caller, action: &str, target: &str, result: &str, detail: &str) {
    st.server.shared.audit.record(&format!("api:{}@{}", c.name, c.ip), action, target, result, detail);
}

pub(crate) fn record_id(r: &Record) -> String {
    let s = format!("{}|{}|{}", r.name.to_lowercase(), r.record_type(), dns_core::zonefile::rdata_text(r));
    crate::hash_token(&s)[..16].to_string()
}

pub(crate) fn record_json(r: &Record) -> Value {
    json!({ "id": record_id(r), "name": r.name.to_string(), "type": r.record_type().to_string(), "ttl": r.ttl, "data": dns_core::zonefile::rdata_text(r) })
}

pub(crate) fn etag(serial: u32) -> String {
    format!("\"{serial}\"")
}

/// Settings ETag is independent of the zone serial; changing only ACL/TSIG
/// must still invalidate another administrator's open editor.
fn settings_etag(z: &ZoneConfig) -> String {
    let encoded = serde_json::to_string(z).expect("ZoneConfig must serialize");
    format!("\"cfg-{}\"", &crate::hash_token(&encoded)[..32])
}

/// `If-Match` guard against lost updates.
pub(crate) fn check_if_match(h: &HeaderMap, serial: u32) -> Result<(), Response> {
    match h.get(header::IF_MATCH).and_then(|v| v.to_str().ok()) {
        Some(v) if v.trim() != "*" && v.trim() != etag(serial) => {
            Err(error(StatusCode::PRECONDITION_FAILED, &format!("zone changed (current ETag {})", etag(serial))))
        }
        _ => Ok(()),
    }
}

fn zone_summary(e: &ZoneEntry) -> Value {
    let st = e.status();
    json!({
        "name": e.name.to_string(),
        "kind": e.kind,
        "views": e.views,
        "serial": st.serial,
        "loaded": st.loaded,
        "expired": st.expired,
        "records": st.records,
        "queries": e.queries.load(std::sync::atomic::Ordering::Relaxed),
        "signed": e.config.dnssec.is_some(),
        "status": st,
    })
}

pub async fn health(State(st): St) -> Response {
    let rt = st.server.shared.rt();
    let expired: Vec<String> = rt.zones.all().iter().filter(|z| z.is_expired()).map(|z| z.name.to_string()).collect();
    ok(json!({ "status": if expired.is_empty() { "ok" } else { "degraded" }, "expired_zones": expired }))
}

pub async fn ready(State(st): St) -> Response {
    let rt = st.server.shared.rt();
    let not_loaded = rt.zones.all().iter().filter(|z| z.kind == ZoneKind::Primary && z.current().is_none()).count();
    if not_loaded == 0 {
        (StatusCode::OK, "ready\n").into_response()
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "zones not loaded\n").into_response()
    }
}

/// Are block lists applied, and if they are paused, until when (Unix time).
fn blocking(s: &dns_server::Shared) -> Value {
    json!({ "enabled": s.rt().cfg.policy.enabled, "paused_until": s.blocking_paused_until() })
}

pub async fn status(State(st): St) -> Response {
    let s = &st.server.shared;
    let rt = s.rt();
    let roles = json!({
        "primary": rt.zones.all().iter().filter(|z| z.kind == ZoneKind::Primary).count(),
        "secondary": rt.zones.all().iter().filter(|z| z.kind == ZoneKind::Secondary).count(),
        "recursive": rt.resolver.is_some(),
        "forwarder": rt.router.default_pool.is_some() || !rt.router.rules.is_empty(),
        "forward_zones": rt.router.rules.len(),
        "default_resolution": rt.cfg.resolution.default,
    });
    ok(json!({
        "version": s.version,
        "mode": rt.cfg.server.mode,
        "uptime_seconds": s.started.elapsed().as_secs(),
        "listeners": st.server.bound,
        "roles": roles,
        "zones": rt.zones.all().iter().map(|z| zone_summary(z)).collect::<Vec<_>>(),
        "dnssec_validation": rt.cfg.recursion.dnssec_validation,
        "blocking": blocking(s),
    }))
}

pub async fn stats(State(st): St) -> Response {
    use std::sync::atomic::Ordering::Relaxed;
    let s = &st.server.shared;
    let rt = s.rt();
    let m = &s.metrics;
    let c = s.cache.stats();
    let total = c.hits + c.misses;
    let pc = &s.packet_cache;
    let map = |v: Vec<(&'static str, u64)>| v.into_iter().map(|(k, n)| (k.to_ascii_lowercase(), n)).collect::<BTreeMap<_, _>>();
    ok(json!({
        "queries_total": m.total_queries(),
        "responses": map(m.by_rcode()),
        "sources": dns_metrics::SOURCES.iter().map(|x| (x.to_string(), m.source(x))).collect::<BTreeMap<_, _>>(),
        "types": m.by_type().into_iter().collect::<BTreeMap<_, _>>(),
        "transports": map(m.by_transport()),
        "latency_p50_s": m.latency.quantile(0.5), "latency_p95_s": m.latency.quantile(0.95), "latency_p99_s": m.latency.quantile(0.99),
        "cache": c,
        "cache_hit_rate": if total > 0 { c_hits(total, &s.cache) } else { 0.0 },
        "answer_cache": { "enabled": pc.enabled(), "entries": pc.len(), "hits": pc.stats.hits.load(Relaxed), "misses": pc.stats.misses.load(Relaxed) },
        "blocked": m.blocked.load(Relaxed),
        "rate_limited": m.rate_limited.load(Relaxed),
        "response_rate_limit": { "enabled": rt.rrl.enabled(), "dropped": rt.rrl.dropped.load(Relaxed), "truncated": rt.rrl.slipped.load(Relaxed) },
        "dnssec": { "secure": m.dnssec_secure.load(Relaxed), "insecure": m.dnssec_insecure.load(Relaxed), "bogus": m.dnssec_bogus.load(Relaxed) },
        "upstream": {
            "errors": m.upstream_errors.load(Relaxed),
            "latency_p50_s": m.upstream_latency.quantile(0.5), "latency_p95_s": m.upstream_latency.quantile(0.95),
            "recursion_queries": rt.resolver.as_ref().map_or(0, |r| r.queries_sent.load(Relaxed)),
            "synthesised_answers": rt.resolver.as_ref().map_or(0, |r| r.aggressive.answers.load(Relaxed)),
        },
        "transfers": { "served": m.xfr_out_ok.load(Relaxed), "refused": m.xfr_out_refused.load(Relaxed) },
        "notify": { "received": m.notify_received.load(Relaxed), "refused": m.notify_refused.load(Relaxed) },
        "updates": { "applied": m.updates_ok.load(Relaxed), "refused": m.updates_refused.load(Relaxed) },
        "cookies": { "enabled": rt.cookies.is_some(), "valid": m.cookies_valid.load(Relaxed), "unverified": m.cookies_unverified.load(Relaxed), "malformed": m.cookies_malformed.load(Relaxed) },
        "tsig_failures": m.tsig_failures.load(Relaxed),
        "malformed": m.malformed.load(Relaxed),
        "tcp_connections": m.tcp_connections.load(Relaxed),
        "queries_in_progress": m.inflight.load(Relaxed),
        "memory_bytes": dns_metrics::rss_bytes(),
        "uptime_seconds": s.started.elapsed().as_secs(),
    }))
}

fn c_hits(total: u64, c: &dns_cache::Cache) -> f64 {
    c.stats().hits as f64 / total as f64
}

#[derive(Deserialize, Default)]
pub struct Page {
    page: Option<usize>,
    per_page: Option<usize>,
    name: Option<String>,
    #[serde(rename = "type")]
    rtype: Option<String>,
    kind: Option<String>,
}

fn paginate<T: Clone>(items: &[T], p: &Page) -> (Vec<T>, Value) {
    let per = p.per_page.unwrap_or(100).clamp(1, 1000);
    let page = p.page.unwrap_or(1).max(1);
    let start = (page - 1).saturating_mul(per);
    let slice = items.iter().skip(start).take(per).cloned().collect();
    (slice, json!({ "page": page, "per_page": per, "total": items.len() }))
}

pub async fn zones_list(State(st): St, Query(p): Query<Page>) -> Response {
    let rt = st.server.shared.rt();
    let all: Vec<Value> = rt
        .zones
        .all()
        .iter()
        .filter(|z| p.kind.as_deref().is_none_or(|k| format!("{:?}", z.kind).eq_ignore_ascii_case(k)))
        .filter(|z| p.name.as_deref().is_none_or(|n| z.name.to_string().contains(&n.to_ascii_lowercase())))
        .map(|z| zone_summary(z))
        .collect();
    let (items, meta) = paginate(&all, &p);
    ok(json!({ "items": items, "pagination": meta }))
}

pub async fn zone_show(State(st): St, Path(zone): Path<String>) -> Response {
    let e = match zone_entry(&st, &zone) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let serial = e.current().map(|z| z.serial()).unwrap_or(0);
    let mut v = zone_summary(&e);
    let cfg = st.server.shared.rt().cfg.clone();
    let overlay = match cfg.load_overlay() {
        Ok(overlay) => overlay,
        Err(err) => {
            tracing::error!(path = %cfg.overlay_path().display(), error = %err, "cannot inspect API zone: overlay unreadable");
            return error(StatusCode::INTERNAL_SERVER_ERROR, "cannot load API overlay; check server logs");
        }
    };
    v["api_managed"] = json!(
        e.config.source.is_none()
            && overlay.zones.iter().any(|z| dns_core::names::parse_name(&z.name).ok().as_ref() == Some(&e.name))
    );
    v["config"] = serde_json::to_value(&e.config).unwrap_or(Value::Null);
    v["settings_etag"] = json!(settings_etag(&e.config));
    v["journal_entries"] = json!(e.journal.lock().map(|j| j.len()).unwrap_or(0));
    if let Some(d) = e.dnssec_status() {
        v["dnssec"] = d;
    }
    v["aliases"] = json!(e.alias_status());
    ([(header::ETAG, etag(serial))], Json(v)).into_response()
}

#[derive(Deserialize)]
pub struct NewZone {
    name: String,
    #[serde(default)]
    kind: Option<ZoneType>,
    #[serde(default)]
    primaries: Vec<SocketAddr>,
    #[serde(default)]
    allow_notify: Vec<String>,
    /// Full zone file text; alternatively give `ns` + `hostmaster` to generate a minimal zone.
    zone_file: Option<String>,
    #[serde(default)]
    ns: Vec<String>,
    hostmaster: Option<String>,
    #[serde(default)]
    transfer_acl: Vec<String>,
    #[serde(default)]
    notify: Vec<SocketAddr>,
    #[serde(default)]
    transfer: Option<dns_config::TransferClientConfig>,
}

// Mutations are serialized to prevent a lost update when several administrators
// concurrently change different API-overlay resources.
static OVERLAY_WRITE_LOCK: Mutex<()> = Mutex::new(());

pub(crate) fn overlay_guard() -> std::sync::MutexGuard<'static, ()> {
    OVERLAY_WRITE_LOCK.lock().unwrap_or_else(|p| p.into_inner())
}

/// Atomically write the overlay and attempt a hot reload. A rejected config is
/// reverted on disk as well as in memory (the latter is guaranteed by reload).
pub(crate) fn commit_overlay(st: &ApiState, cfg: &Config, old: &ApiOverlay, new: &ApiOverlay) -> Result<(), Response> {
    persist_overlay(cfg, new)?;
    if let Err(r) = reload(st) {
        if persist_overlay(cfg, old).is_err() {
            tracing::error!(path = %cfg.overlay_path().display(), "API overlay rollback failed; disk and running configuration may differ");
            return Err(error(StatusCode::INTERNAL_SERVER_ERROR, "reload rejected configuration and restoring the previous overlay failed; check server logs"));
        }
        return Err(r);
    }
    Ok(())
}

fn api_zone<'a>(overlay: &'a mut ApiOverlay, name: &Name) -> Option<&'a mut ZoneConfig> {
    overlay.zones.iter_mut().find(|z| dns_core::names::parse_name(&z.name).ok().as_ref() == Some(name))
}

fn persist_overlay(cfg: &Config, o: &ApiOverlay) -> Result<(), Response> {
    let path = cfg.overlay_path();
    let text = serde_norway::to_string(o).map_err(|e| {
        tracing::error!(path = %path.display(), error = %e, "cannot serialize API configuration overlay");
        error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string())
    })?;
    dns_core::zonefile::atomic_write(&path, text.as_bytes()).map_err(|e| {
        tracing::error!(path = %path.display(), error = %e, "cannot persist API configuration overlay");
        error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string())
    })
}

fn reload(st: &ApiState) -> Result<dns_server::server::ReloadReport, Response> {
    st.server.reload().map_err(|e| {
        tracing::warn!(error = %e, "API configuration reload rejected; previous running configuration kept");
        error(StatusCode::UNPROCESSABLE_ENTITY, &format!("reload failed, previous configuration kept: {e}"))
    })
}

/// Create a primary or secondary zone. Both are API-overlay resources; a
/// secondary has no initial zone file and is populated by the transfer worker.
pub async fn zone_create(State(st): St, Extension(c): Extension<Caller>, Json(b): Json<NewZone>) -> Response {
    let _guard = overlay_guard();
    let rt = st.server.shared.rt();
    let name = match dns_core::names::parse_name(&b.name) {
        Ok(n) => n,
        Err(e) => return error(StatusCode::BAD_REQUEST, &e.to_string()),
    };
    if rt.zones.get(&name).is_some() {
        return error(StatusCode::CONFLICT, "zone already exists");
    }
    let kind = b.kind.unwrap_or(ZoneType::Primary);
    if let Some(t) = &b.transfer {
        if kind != ZoneType::Secondary {
            return error(StatusCode::BAD_REQUEST, "outgoing transfer client settings apply only to secondary zones");
        }
        if t.timeout.is_zero() || t.max_records == 0 || t.max_records > 10_000_000 {
            return error(StatusCode::BAD_REQUEST, "transfer timeout/max_records out of permitted range");
        }
    }
    let text = if kind == ZoneType::Secondary {
        if b.primaries.is_empty() || b.zone_file.is_some() || !b.ns.is_empty() {
            return error(StatusCode::BAD_REQUEST, "secondary requires primaries and cannot supply ns or zone_file");
        }
        None
    } else {
        if !b.primaries.is_empty() || !b.allow_notify.is_empty() {
            return error(StatusCode::BAD_REQUEST, "primaries and allow_notify are secondary-only fields");
        }
        let text = match (&b.zone_file, b.ns.first()) {
            (Some(t), _) => t.clone(),
            (None, Some(_)) => {
                let hm = b.hostmaster.clone().unwrap_or_else(|| format!("hostmaster.{name}"));
                let mut t = format!("$TTL 3600\n@ IN SOA {} {} 1 3600 900 1209600 300\n", b.ns[0], hm);
                for ns in &b.ns {
                    t.push_str(&format!("@ IN NS {ns}\n"));
                }
                t
            }
            _ => return error(StatusCode::BAD_REQUEST, "provide zone_file or ns"),
        };
        let records = match dns_core::zonefile::parse_str(&text, &name, None) {
            Ok(r) => r,
            Err(e) => return error(StatusCode::UNPROCESSABLE_ENTITY, &e.to_string()),
        };
        if let Err(e) = dns_authoritative::Zone::from_records(&name, records).and_then(|z| dns_authoritative::alias::records(&z).map(drop)) {
            return error(StatusCode::UNPROCESSABLE_ENTITY, &e.to_string());
        }
        Some(text)
    };
    // Reject malformed overlays before writing a generated Primary zone file;
    // otherwise a failed request could leave an orphan that blocks retry.
    let mut o = match rt.cfg.load_overlay() {
        Ok(o) => o,
        Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };
    let old = o.clone();
    let file = if let Some(text) = &text {
        let file = rt.cfg.data_dir().join("zones").join("primary").join(format!("{}zone", name.to_ascii()));
        if file.exists() {
            return error(StatusCode::CONFLICT, "an unmanaged zone file already exists at the generated path");
        }
        if let Err(e) = dns_core::zonefile::atomic_write(&file, text.as_bytes()) {
            return error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string());
        }
        Some(file)
    } else {
        None // EasyDNS chooses its standard secondary snapshot path.
    };
    o.zones.push(ZoneConfig {
        source: None,
        name: name.to_string(),
        zone_type: kind,
        file: file.clone(),
        transfer_acl: b.transfer_acl,
        transfer_tsig_key: None,
        transfer_require_tls: false,
        notify: b.notify,
        notify_tsig_key: None,
        primaries: b.primaries,
        transfer: b.transfer.unwrap_or_default(),
        allow_notify: b.allow_notify,
        update_keys: Vec::new(),
        update_acl: Vec::new(),
        update_policy: Vec::new(),
        allow_update_forwarding: Vec::new(),
        serial_strategy: Default::default(),
        views: Vec::new(),
        journal_size: 100,
        dnssec: None,
        catalog: None,
        catalog_member: None,
        api_dnssec: false,
        api_update_rules: 0,
    });
    match commit_overlay(&st, &rt.cfg, &old, &o) {
        Ok(_) => {
            audit(&st, &c, "zone-create", &name.to_string(), "ok", &format!("{kind:?}"));
            (StatusCode::CREATED, Json(json!({ "name": name.to_string(), "kind": kind }))).into_response()
        }
        Err(r) => {
            // The overlay is rolled back; remove only the file created by this request.
            if let Some(path) = &file {
                if let Err(e) = std::fs::remove_file(path) {
                    if e.kind() != std::io::ErrorKind::NotFound {
                        tracing::warn!(zone = %name, path = %path.display(), error = %e, "cannot clean up rejected zone file");
                    }
                }
            }
            audit(&st, &c, "zone-create", &name.to_string(), "failed", "reload rejected configuration");
            r
        }
    }
}

#[derive(Deserialize)]
pub struct ZoneSettings {
    transfer_acl: Option<Vec<String>>,
    notify: Option<Vec<SocketAddr>>,
    primaries: Option<Vec<SocketAddr>>,
    allow_notify: Option<Vec<String>>,
    views: Option<Vec<String>>,
    transfer_tsig_key: Option<String>,
    notify_tsig_key: Option<String>,
    // Hand the zone out only over TLS or QUIC.
    transfer_require_tls: Option<bool>,
    // Secondary fetch settings (including the outgoing transfer TSIG key).
    transfer: Option<Value>,
    // Primary IXFR history depth and authenticated RFC 2136 updates.
    journal_size: Option<usize>,
    update_keys: Option<Vec<String>>,
    update_acl: Option<Vec<String>>,
}

/// Update an API-created zone's configuration without exposing arbitrary files
/// or allowing the panel to silently overwrite config-file-owned zones.
pub async fn zone_settings(
    State(st): St,
    Extension(c): Extension<Caller>,
    Path(zone): Path<String>,
    h: HeaderMap,
    Json(b): Json<ZoneSettings>,
) -> Response {
    let _guard = overlay_guard();
    let e = match zone_entry(&st, &zone) {
        Ok(e) => e,
        Err(r) => return r,
    };
    if e.config.source.is_some() {
        return error(StatusCode::CONFLICT, "zone is configuration-file-owned; edit its source file");
    }
    let rt = st.server.shared.rt();
    let mut o = match rt.cfg.load_overlay() {
        Ok(o) => o,
        Err(err) => return error(StatusCode::INTERNAL_SERVER_ERROR, &err.to_string()),
    };
    let old = o.clone();
    let Some(z) = api_zone(&mut o, &e.name) else {
        return error(StatusCode::CONFLICT, "zone is configuration-file-owned; edit its source file");
    };
    // Older clients may omit If-Match, but the web editor always sends it.
    if let Some(candidate) = h.get(header::IF_MATCH) {
        let requested = match candidate.to_str() {
            Ok(s) => s.trim(),
            Err(_) => return error(StatusCode::BAD_REQUEST, "invalid If-Match header"),
        };
        if requested != settings_etag(z) {
            return error(StatusCode::PRECONDITION_FAILED, "zone settings changed; reload settings before editing");
        }
    }
    if let Some(v) = b.transfer_acl {
        z.transfer_acl = v;
    }
    if let Some(v) = b.notify {
        if z.zone_type != ZoneType::Primary {
            return error(StatusCode::BAD_REQUEST, "NOTIFY targets require a primary zone");
        }
        z.notify = v;
    }
    if let Some(v) = b.primaries {
        if z.zone_type != ZoneType::Secondary || v.is_empty() {
            return error(StatusCode::BAD_REQUEST, "secondary must have at least one primary");
        }
        z.primaries = v;
    }
    if let Some(v) = b.allow_notify {
        z.allow_notify = v;
    }
    if let Some(v) = b.views {
        z.views = v;
    }
    if let Some(v) = b.transfer_tsig_key {
        z.transfer_tsig_key = if v.is_empty() { None } else { Some(v) };
    }
    if let Some(v) = b.notify_tsig_key {
        z.notify_tsig_key = if v.is_empty() { None } else { Some(v) };
    }
    if let Some(v) = b.transfer_require_tls {
        z.transfer_require_tls = v;
    }
    if let Some(v) = b.transfer {
        if z.zone_type != ZoneType::Secondary {
            return error(StatusCode::BAD_REQUEST, "outgoing transfer client settings require a secondary zone");
        }
        // a client that does not know about TLS must not turn it off without saying so
        let mentions_tls = v.get("tls").is_some();
        let mut v: dns_config::TransferClientConfig = match serde_json::from_value(v) {
            Ok(v) => v,
            Err(e) => return error(StatusCode::BAD_REQUEST, &format!("transfer: {e}")),
        };
        if !mentions_tls {
            v.tls = z.transfer.tls.take();
        }
        if v.timeout.is_zero() || v.max_records == 0 || v.max_records > 10_000_000 {
            return error(StatusCode::BAD_REQUEST, "transfer timeout and max_records must be positive (max_records <= 10000000)");
        }
        z.transfer = v;
    }
    if let Some(v) = b.journal_size {
        if z.zone_type != ZoneType::Primary || v > 100_000 {
            return error(StatusCode::BAD_REQUEST, "journal_size requires a primary zone and must be <= 100000");
        }
        z.journal_size = v;
    }
    if let Some(v) = b.update_keys {
        if z.zone_type != ZoneType::Primary {
            return error(StatusCode::BAD_REQUEST, "RFC 2136 update keys require a primary zone");
        }
        z.update_keys = v;
    }
    if let Some(v) = b.update_acl {
        if z.zone_type != ZoneType::Primary {
            return error(StatusCode::BAD_REQUEST, "RFC 2136 update ACL requires a primary zone");
        }
        z.update_acl = v;
    }
    // Do not accidentally enable unsigned RFC 2136 through this REST surface.
    // Config-file users can still intentionally configure that advanced model.
    if !z.update_acl.is_empty() && z.update_keys.is_empty() && z.update_policy.is_empty() {
        return error(
            StatusCode::BAD_REQUEST,
            "update_acl requires update_keys or update_policy; unsigned dynamic updates are not enabled by API",
        );
    }
    match commit_overlay(&st, &rt.cfg, &old, &o) {
        Ok(()) => {
            audit(&st, &c, "zone-settings", &e.name.to_string(), "ok", "");
            ok(json!({ "name": e.name.to_string(), "updated": true }))
        }
        Err(r) => r,
    }
}

/// Export the current validated zone snapshot, not an arbitrary filesystem path
/// or the original source file (which may contain private comments/includes).
pub async fn zone_file(State(st): St, Path(zone): Path<String>) -> Response {
    let e = match zone_entry(&st, &zone) {
        Ok(e) => e,
        Err(r) => return r,
    };
    // Signed primaries must export their *unsigned source*. Exporting the
    // published DNSSEC signatures makes the replace form unsafe/unusable.
    let (editable, serial) = if e.kind == ZoneKind::Primary {
        match e.editable_primary_snapshot() {
            Some(snapshot) => snapshot,
            None => return error(StatusCode::SERVICE_UNAVAILABLE, "editable zone source not loaded"),
        }
    } else {
        let Some(cur) = e.current() else { return error(StatusCode::SERVICE_UNAVAILABLE, "zone not loaded or expired") };
        ((*cur).clone(), cur.serial())
    };
    let zone_file = dns_core::zonefile::emit(&e.name, &editable.all_records());
    ([(header::ETAG, etag(serial))], Json(json!({ "zone_file": zone_file, "serial": serial, "editable": e.kind == ZoneKind::Primary })))
        .into_response()
}

#[derive(Deserialize)]
pub struct ReplaceZone {
    zone_file: String,
}

/// Replace the complete primary source (SOA changes included; serial auto-bumped
/// unless an explicitly RFC 1982-newer serial is requested).
pub async fn zone_replace(
    State(st): St,
    Extension(c): Extension<Caller>,
    Path(zone): Path<String>,
    h: HeaderMap,
    Json(b): Json<ReplaceZone>,
) -> Response {
    if b.zone_file.len() > 8 << 20 {
        return error(StatusCode::PAYLOAD_TOO_LARGE, "zone-file text exceeds the 8 MiB limit");
    }
    let e = match zone_entry(&st, &zone) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let Some(cur) = e.current() else { return error(StatusCode::SERVICE_UNAVAILABLE, "zone not loaded") };
    if let Err(r) = check_if_match(&h, cur.serial()) {
        return r;
    }
    let recs = match dns_core::zonefile::parse_str(&b.zone_file, &e.name, None) {
        Ok(r) => r,
        Err(err) => return error(StatusCode::UNPROCESSABLE_ENTITY, &err.to_string()),
    };
    let new = match dns_authoritative::Zone::from_records(&e.name, recs) {
        Ok(z) => z,
        Err(err) => return error(StatusCode::UNPROCESSABLE_ENTITY, &err.to_string()),
    };
    dns_server::aliases::prepare(&st.server.shared, &e, &new.records_of_type(RecordType::ANAME)).await;
    match e.replace_primary(new, cur.serial()) {
        Ok(Some(result)) => {
            if !result.unchanged {
                e.send_notifies();
            }
            audit(
                &st,
                &c,
                "zone-replace",
                &e.name.to_string(),
                "ok",
                &format!("+{} -{} serial {} unchanged {}", result.added, result.removed, result.serial, result.unchanged),
            );
            (
                [(header::ETAG, etag(result.serial))],
                Json(json!({ "serial": result.serial, "added": result.added, "removed": result.removed, "unchanged": result.unchanged })),
            )
                .into_response()
        }
        Ok(None) => {
            audit(&st, &c, "zone-replace", &e.name.to_string(), "conflict", "zone serial changed during replacement");
            error(StatusCode::PRECONDITION_FAILED, "zone changed while editing; reload the current snapshot before saving")
        }
        Err(dns_authoritative::store::ReplaceError::Invalid(err)) => {
            audit(&st, &c, "zone-replace", &e.name.to_string(), "rejected", &err);
            error(StatusCode::UNPROCESSABLE_ENTITY, &err)
        }
        Err(dns_authoritative::store::ReplaceError::Storage(err)) => {
            audit(&st, &c, "zone-replace", &e.name.to_string(), "failed", &err);
            error(StatusCode::INTERNAL_SERVER_ERROR, &err)
        }
    }
}

pub async fn zone_delete(State(st): St, Extension(c): Extension<Caller>, Path(zone): Path<String>) -> Response {
    let _guard = overlay_guard();
    let e = match zone_entry(&st, &zone) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let rt = st.server.shared.rt();
    let mut o = match rt.cfg.load_overlay() {
        Ok(o) => o,
        Err(err) => return error(StatusCode::INTERNAL_SERVER_ERROR, &err.to_string()),
    };
    let old = o.clone();
    let primary_file =
        old.zones.iter().find(|z| dns_core::names::parse_name(&z.name).ok().as_ref() == Some(&e.name)).and_then(|z| z.file.clone());
    let before = o.zones.len();
    o.zones.retain(|z| dns_core::names::parse_name(&z.name).ok().as_ref() != Some(&e.name));
    if o.zones.len() == before {
        return error(StatusCode::CONFLICT, "zone is defined in the configuration file; remove it there");
    }
    // a zone made later under this name must not inherit them
    o.zone_additions.remove(&crate::resources::addition_key(&e.name));
    match commit_overlay(&st, &rt.cfg, &old, &o) {
        Ok(()) => {
            // Archive generated content only after the overlay has been removed
            // successfully. A fresh API create with this name can now succeed
            // without overwriting an unmanaged or previously deleted zone file.
            let expected = rt.cfg.data_dir().join("zones").join("primary").join(format!("{}zone", e.name.to_ascii()));
            if primary_file.as_ref() == Some(&expected) && expected.is_file() {
                let backup_dir = rt.cfg.data_dir().join("zones").join("deleted");
                let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos();
                let backup = backup_dir.join(format!("{}{}.zone", e.name.to_ascii(), nonce));
                if let Err(err) = std::fs::create_dir_all(&backup_dir).and_then(|_| std::fs::rename(&expected, &backup)) {
                    tracing::error!(zone = %e.name, source = %expected.display(), destination = %backup.display(), error = %err,
                        "deleted zone file could not be archived");
                    audit(&st, &c, "zone-delete", &e.name.to_string(), "warning", "zone removed; generated file could not be archived");
                    return ok(
                        json!({"deleted": true, "warning": "generated file could not be archived; remove the orphan file before recreating the zone"}),
                    );
                }
            }
            audit(&st, &c, "zone-delete", &e.name.to_string(), "ok", "");
            StatusCode::NO_CONTENT.into_response()
        }
        Err(r) => r,
    }
}

pub async fn records_list(State(st): St, Path(zone): Path<String>, Query(p): Query<Page>) -> Response {
    let e = match zone_entry(&st, &zone) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let Some(z) = e.editing_view() else { return error(StatusCode::SERVICE_UNAVAILABLE, "zone not loaded or expired") };
    let want_type = p.rtype.as_deref().map(|t| t.to_ascii_uppercase()).map(|t| if t == "ALIAS" { "ANAME".into() } else { t });
    let all: Vec<Value> = z
        .all_records()
        .iter()
        .filter(|r| p.name.as_deref().is_none_or(|n| r.name.to_string().to_ascii_lowercase().starts_with(&n.to_ascii_lowercase())))
        .filter(|r| want_type.as_deref().is_none_or(|t| r.record_type().to_string() == t))
        .map(record_json)
        .collect();
    let (items, meta) = paginate(&all, &p);
    ([(header::ETAG, etag(z.serial()))], Json(json!({ "items": items, "pagination": meta, "serial": z.serial() }))).into_response()
}

#[derive(Deserialize)]
pub struct RecordBody {
    name: String,
    #[serde(rename = "type")]
    rtype: String,
    #[serde(default = "default_ttl")]
    ttl: u32,
    data: String,
}

fn default_ttl() -> u32 {
    3600
}

/// TXT data as in a zone file. Text without any quotes is one string, spaces included:
/// `v=spf1 mx -all` must not become `v=spf1mx-all`, which is how three strings are read.
fn txt_data(text: &str) -> Result<RData, String> {
    if text.contains(['\n', '\r']) {
        return Err("invalid TXT data: write a line break as \\010".into());
    }
    if !text.contains('"') {
        let mut strings = vec![String::new()];
        for c in text.trim().chars() {
            if strings.last().is_some_and(|s| s.len() + c.len_utf8() > 255) {
                strings.push(String::new());
            }
            if let Some(s) = strings.last_mut() {
                s.push(c);
            }
        }
        return Ok(RData::TXT(dns_core::proto::rr::rdata::TXT::new(strings)));
    }
    let origin = Name::root();
    let parsed =
        dns_core::zonefile::parse_str(&format!("x. 0 IN TXT {text}\n"), &origin, None).map_err(|e| format!("invalid TXT data: {e}"))?;
    match &parsed[..] {
        [r] if r.record_type() == RecordType::TXT => Ok(r.data.clone()),
        _ => Err("invalid TXT data".into()),
    }
}

pub(crate) fn build_record(zone: &Name, b: &RecordBody) -> Result<Record, String> {
    let name = if b.name == "@" {
        zone.clone()
    } else if b.name.ends_with('.') {
        dns_core::names::parse_name(&b.name).map_err(|e| e.to_string())?
    } else {
        dns_core::names::parse_name(&format!("{}.{}", b.name, zone)).map_err(|e| e.to_string())?
    };
    if !zone.zone_of(&name) {
        return Err("record name outside zone".into());
    }
    let rtype: RecordType = dns_core::names::parse_rtype(&b.rtype).ok_or("unknown record type")?;
    if matches!(rtype, RecordType::SOA) {
        return Err("SOA is managed automatically; use PUT /zones/{zone}".into());
    }
    let mut data = match rtype {
        RecordType::TXT => txt_data(&b.data)?,
        _ => RData::try_from_str(rtype, &b.data).map_err(|e| format!("invalid {rtype} data: {e}"))?,
    };
    // Relative names in RDATA belong to the zone, as in a zone file. Left relative they
    // would be served as they are and change their meaning at the next restart.
    let target = match &mut data {
        RData::CNAME(c) => Some(&mut c.0),
        RData::NS(n) => Some(&mut n.0),
        RData::PTR(p) => Some(&mut p.0),
        RData::ANAME(a) => Some(&mut a.0),
        RData::MX(m) => Some(&mut m.exchange),
        RData::SRV(s) => Some(&mut s.target),
        RData::NAPTR(n) => Some(&mut n.replacement),
        RData::SVCB(s) => Some(&mut s.target_name),
        RData::HTTPS(h) => Some(&mut h.0.target_name),
        _ => None,
    };
    if let Some(t) = target.filter(|t| !t.is_fqdn()) {
        *t = std::mem::take(t).append_domain(zone).map_err(|e| e.to_string())?;
    }
    Ok(Record::from_rdata(name, b.ttl, data))
}

fn find_record(z: &dns_authoritative::Zone, id: &str) -> Option<Record> {
    z.all_records().into_iter().find(|r| record_id(r) == id && r.record_type() != RecordType::SOA)
}

/// Read a single non-SOA record and its current serial guard.
pub async fn record_show(State(st): St, Path((zone, id)): Path<(String, String)>) -> Response {
    let e = match zone_entry(&st, &zone) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let Some(cur) = e.editing_view() else { return error(StatusCode::SERVICE_UNAVAILABLE, "zone not loaded or expired") };
    match cur.all_records().into_iter().find(|r| record_id(r) == id) {
        Some(rec) => ([(header::ETAG, etag(cur.serial()))], Json(record_json(&rec))).into_response(),
        None => error(StatusCode::NOT_FOUND, "record not found"),
    }
}

/// Apply a change worked out from the snapshot `cur`; refused if the zone moved on.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn change(
    st: &ApiState,
    c: &Caller,
    e: &Arc<ZoneEntry>,
    cur: &dns_authoritative::Zone,
    h: &HeaderMap,
    removed: Vec<Record>,
    added: Vec<Record>,
    action: &str,
) -> Response {
    if e.kind != ZoneKind::Primary {
        return error(StatusCode::CONFLICT, "records can only be changed on primary zones");
    }
    if let Err(r) = check_if_match(h, cur.serial()) {
        return r;
    }
    dns_server::aliases::prepare(&st.server.shared, e, &added).await;
    match e.modify_if_serial(cur.serial(), &removed, &added) {
        Ok(None) => error(StatusCode::PRECONDITION_FAILED, "zone changed during edit; reload records and retry with a fresh ETag"),
        Ok(Some(serial)) => {
            e.send_notifies();
            audit(st, c, action, &e.name.to_string(), "ok", &format!("+{} -{} serial {serial}", added.len(), removed.len()));
            let body = json!({ "serial": serial, "records": added.iter().map(record_json).collect::<Vec<_>>() });
            let status = if action == "record-add" { StatusCode::CREATED } else { StatusCode::OK };
            (status, [(header::ETAG, etag(serial))], Json(body)).into_response()
        }
        Err(err) => {
            audit(st, c, action, &e.name.to_string(), "rejected", &err);
            error(StatusCode::UNPROCESSABLE_ENTITY, &err)
        }
    }
}

pub async fn record_add(
    State(st): St,
    Extension(c): Extension<Caller>,
    Path(zone): Path<String>,
    h: HeaderMap,
    Json(b): Json<RecordBody>,
) -> Response {
    let e = match zone_entry(&st, &zone) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let Some(cur) = e.editing_view() else { return error(StatusCode::SERVICE_UNAVAILABLE, "zone not loaded or expired") };
    let rec = match build_record(&e.name, &b) {
        Ok(r) => r,
        Err(m) => return error(StatusCode::BAD_REQUEST, &m),
    };
    change(&st, &c, &e, &cur, &h, vec![], vec![rec], "record-add").await
}

pub async fn record_update(
    State(st): St,
    Extension(c): Extension<Caller>,
    Path((zone, id)): Path<(String, String)>,
    h: HeaderMap,
    Json(b): Json<RecordBody>,
) -> Response {
    let e = match zone_entry(&st, &zone) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let Some(cur) = e.editing_view() else { return error(StatusCode::SERVICE_UNAVAILABLE, "zone not loaded or expired") };
    let Some(old) = find_record(&cur, &id) else { return error(StatusCode::NOT_FOUND, "record not found") };
    let rec = match build_record(&e.name, &b) {
        Ok(r) => r,
        Err(m) => return error(StatusCode::BAD_REQUEST, &m),
    };
    change(&st, &c, &e, &cur, &h, vec![old], vec![rec], "record-update").await
}

pub async fn record_delete(
    State(st): St,
    Extension(c): Extension<Caller>,
    Path((zone, id)): Path<(String, String)>,
    h: HeaderMap,
) -> Response {
    let e = match zone_entry(&st, &zone) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let Some(cur) = e.editing_view() else { return error(StatusCode::SERVICE_UNAVAILABLE, "zone not loaded or expired") };
    let Some(old) = find_record(&cur, &id) else { return error(StatusCode::NOT_FOUND, "record not found") };
    change(&st, &c, &e, &cur, &h, vec![old], vec![], "record-delete").await
}

pub async fn zone_notify(State(st): St, Extension(c): Extension<Caller>, Path(zone): Path<String>) -> Response {
    let e = match zone_entry(&st, &zone) {
        Ok(e) => e,
        Err(r) => return r,
    };
    if e.config.notify.is_empty() {
        return error(StatusCode::CONFLICT, "zone has no notify targets");
    }
    e.send_notifies();
    audit(&st, &c, "zone-notify", &e.name.to_string(), "ok", "");
    (StatusCode::ACCEPTED, Json(json!({ "targets": e.config.notify }))).into_response()
}

pub async fn zone_sync(State(st): St, Extension(c): Extension<Caller>, Path(zone): Path<String>) -> Response {
    let e = match zone_entry(&st, &zone) {
        Ok(e) => e,
        Err(r) => return r,
    };
    if e.kind != ZoneKind::Secondary {
        return error(StatusCode::CONFLICT, "sync is only valid for secondary zones");
    }
    let res = dns_authoritative::secondary::refresh_once(&e).await;
    if res.is_ok() {
        e.set_expired(false);
        e.update_status(|s| {
            s.last_success_unix = Some(dns_core::tsig::now());
            s.last_error = None;
        });
    }
    audit(&st, &c, "zone-sync", &e.name.to_string(), if res.is_ok() { "ok" } else { "failed" }, "");
    match res {
        Ok(o) => ok(json!({ "result": format!("{o:?}"), "serial": e.current().map(|z| z.serial()) })),
        Err(err) => error(StatusCode::BAD_GATEWAY, &err),
    }
}

pub async fn zone_transfers(State(st): St, Path(zone): Path<String>) -> Response {
    match zone_entry(&st, &zone) {
        Ok(e) => ok(json!({ "items": e.transfers() })),
        Err(r) => r,
    }
}

pub async fn cache_stats(State(st): St) -> Response {
    ok(serde_json::to_value(st.server.shared.cache.stats()).unwrap_or(Value::Null))
}

#[derive(Deserialize)]
pub struct CacheClear {
    domain: Option<String>,
}

pub async fn cache_clear(State(st): St, Extension(c): Extension<Caller>, Query(q): Query<CacheClear>) -> Response {
    let cache = &st.server.shared.cache;
    let removed = match &q.domain {
        Some(d) => match dns_core::names::parse_name(d) {
            Ok(n) => cache.clear_domain(&n),
            Err(e) => return error(StatusCode::BAD_REQUEST, &e.to_string()),
        },
        None => cache.clear(),
    };
    // encoded answers may contain the flushed data
    st.server.shared.packet_cache.invalidate();
    audit(&st, &c, "cache-clear", q.domain.as_deref().unwrap_or("*"), "ok", &format!("{removed} entries"));
    ok(json!({ "removed": removed }))
}

fn upstream_id(address: &str) -> String {
    crate::hash_token(address)[..16].to_string()
}

pub async fn upstreams_list(State(st): St) -> Response {
    let rt = st.server.shared.rt();
    let overlay = match rt.cfg.load_overlay() {
        Ok(overlay) => overlay,
        Err(e) => {
            tracing::error!(path = %rt.cfg.overlay_path().display(), error = %e, "cannot list API upstreams: overlay unreadable");
            return error(StatusCode::INTERNAL_SERVER_ERROR, "cannot load API overlay; check server logs");
        }
    };
    let mut groups = Vec::new();
    if let Some(p) = &rt.router.default_pool {
        groups.push(json!({ "group": "default", "strategy": p.strategy,
            "servers": p.stats().into_iter().map(|(a, s)| {
                let editable = overlay.upstreams.contains(&a);
                json!({"id": upstream_id(&a), "address": a, "stats": s, "editable": editable})
            }).collect::<Vec<_>>() }));
    }
    for r in &rt.router.rules {
        // Forward-zone and view-specific upstreams are not API-owned.
        groups.push(json!({ "group": r.suffix.to_string(), "strategy": r.pool.strategy, "servers": r.pool.stats().into_iter().map(|(a,s)|
            json!({"id": upstream_id(&a), "address": a, "stats": s, "editable": false})).collect::<Vec<_>>() }));
    }
    // If resolution.default is not a forwarding mode there is no active
    // default pool. Overlay-owned entries must still be discoverable and
    // editable through the panel rather than disappearing from GET /upstreams.
    let in_pool: std::collections::BTreeSet<String> =
        rt.router.default_pool.as_ref().map(|p| p.stats().into_iter().map(|(a, _)| a).collect()).unwrap_or_default();
    let dormant: Vec<Value> = overlay
        .upstreams
        .iter()
        .filter(|a| !in_pool.contains(*a))
        .map(|a| {
            json!({"id": upstream_id(a), "address": a, "editable": true,
            "stats": {"healthy": false, "queries": 0, "failures": 0}})
        })
        .collect();
    if !dormant.is_empty() {
        groups.push(json!({"group": "API overlay (not in active default pool)", "strategy": "inactive", "servers": dormant}));
    }
    ok(json!({ "items": groups, "api_managed": overlay.upstreams }))
}

#[derive(Deserialize)]
pub struct NewUpstream {
    address: String,
}

pub async fn upstreams_add(State(st): St, Extension(c): Extension<Caller>, Json(b): Json<NewUpstream>) -> Response {
    if let Err(e) = dns_config::upstream::UpstreamAddr::parse(&b.address) {
        return error(StatusCode::BAD_REQUEST, &e);
    }
    let _guard = overlay_guard();
    let rt = st.server.shared.rt();
    let mut o = match rt.cfg.load_overlay() {
        Ok(o) => o,
        Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };
    if rt.cfg.upstreams.servers.contains(&b.address) {
        return error(StatusCode::CONFLICT, "upstream already exists");
    }
    let old = o.clone();
    o.upstreams.push(b.address.clone());
    match commit_overlay(&st, &rt.cfg, &old, &o) {
        Ok(()) => {
            audit(&st, &c, "upstream-add", &b.address, "ok", "");
            (StatusCode::CREATED, Json(json!({ "address": b.address, "id": upstream_id(&b.address) }))).into_response()
        }
        Err(r) => r,
    }
}

/// The resource ID is a hash, not the transport URI: HTTPS upstream URLs can
/// contain slashes and are unsafe to use as an HTTP route segment.
pub async fn upstreams_update(
    State(st): St,
    Extension(c): Extension<Caller>,
    Path(id): Path<String>,
    Json(b): Json<NewUpstream>,
) -> Response {
    if let Err(e) = dns_config::upstream::UpstreamAddr::parse(&b.address) {
        return error(StatusCode::BAD_REQUEST, &e);
    }
    let _guard = overlay_guard();
    let rt = st.server.shared.rt();
    let mut o = match rt.cfg.load_overlay() {
        Ok(o) => o,
        Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };
    let Some(index) = o.upstreams.iter().position(|u| upstream_id(u) == id) else {
        return error(StatusCode::NOT_FOUND, "API-managed upstream not found");
    };
    if rt.cfg.upstreams.servers.contains(&b.address) && o.upstreams[index] != b.address {
        return error(StatusCode::CONFLICT, "upstream address already exists");
    }
    let old = o.clone();
    let previous = std::mem::replace(&mut o.upstreams[index], b.address.clone());
    match commit_overlay(&st, &rt.cfg, &old, &o) {
        Ok(()) => {
            audit(&st, &c, "upstream-update", &previous, "ok", &b.address);
            ok(json!({ "address": b.address, "id": upstream_id(&b.address) }))
        }
        Err(r) => r,
    }
}

pub async fn upstreams_delete(State(st): St, Extension(c): Extension<Caller>, Path(id): Path<String>) -> Response {
    let _guard = overlay_guard();
    let rt = st.server.shared.rt();
    let mut o = match rt.cfg.load_overlay() {
        Ok(o) => o,
        Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };
    let Some(index) = o.upstreams.iter().position(|u| upstream_id(u) == id) else {
        return error(StatusCode::NOT_FOUND, "API-managed upstream not found");
    };
    let old = o.clone();
    let address = o.upstreams.remove(index);
    match commit_overlay(&st, &rt.cfg, &old, &o) {
        Ok(()) => {
            audit(&st, &c, "upstream-delete", &address, "ok", "");
            StatusCode::NO_CONTENT.into_response()
        }
        Err(r) => r,
    }
}

pub async fn policies_get(State(st): St) -> Response {
    let cfg = st.server.shared.rt().cfg.clone();
    let overlay = match cfg.load_overlay() {
        Ok(o) => o,
        Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };
    ok(json!({
        // An overlay entry shadowed by a file is not effectively API-managed.
        "api_managed_acls": overlay.acls.keys().filter(|n| !cfg.file_acls.contains(*n)).collect::<Vec<_>>(),
        "api_managed_views": overlay.views.iter().filter(|v| !cfg.file_views.contains(&v.name)).map(|v| &v.name).collect::<Vec<_>>(),
        "shadowed_api_acls": overlay.acls.keys().filter(|n| cfg.file_acls.contains(*n)).collect::<Vec<_>>(),
        "shadowed_api_views": overlay.views.iter().filter(|v| cfg.file_views.contains(&v.name)).map(|v| &v.name).collect::<Vec<_>>(),
        "rate_limit_overridden": overlay.rate_limit.is_some(),
        "recursion_allowed_clients": cfg.recursion.allowed_clients,
        "acls": cfg.acls,
        "views": cfg.resolution.views,
        "rate_limit": cfg.rate_limit,
        "policy": cfg.policy,
        "blocking": blocking(&st.server.shared),
        "api_allowed_clients": cfg.api.allowed_clients,
    }))
}

#[derive(Deserialize)]
pub struct PolicyPut {
    allowlist: Option<Vec<String>>,
    block_action: Option<dns_config::BlockAction>,
    enabled: Option<bool>,
    client_policies: Option<Vec<ClientPolicyConfig>>,
    /// A duration such as `1h` or `24h`.
    update_interval: Option<String>,
}

pub async fn policies_put(State(st): St, Extension(c): Extension<Caller>, Json(b): Json<PolicyPut>) -> Response {
    // Guard is dropped before awaiting the read response.
    let committed = {
        let _guard = overlay_guard();
        let rt = st.server.shared.rt();
        let mut o = match rt.cfg.load_overlay() {
            Ok(o) => o,
            Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
        };
        let old = o.clone();
        if b.allowlist.is_some() {
            o.allowlist = b.allowlist;
        }
        if b.block_action.is_some() {
            o.block_action = b.block_action;
        }
        if b.enabled.is_some() { o.policy_enabled = b.enabled; }
        if b.client_policies.is_some() { o.client_policies = b.client_policies; }
        if let Some(duration) = &b.update_interval {
            let parsed = match dns_config::duration::parse(duration) {
                Ok(v) => v,
                Err(e) => return error(StatusCode::BAD_REQUEST, &format!("invalid update_interval: {e}")),
            };
            o.policy_update_interval = Some(parsed);
        }
        commit_overlay(&st, &rt.cfg, &old, &o)
    };
    match committed {
        Ok(()) => {
            audit(&st, &c, "policy-update", "policy", "ok", "");
            policies_get(State(st)).await
        }
        Err(r) => r,
    }
}


// Policy control-plane: all writes persist in the existing overlay and hot reload.
#[derive(Deserialize)]
pub struct PolicyTest {
    pub name: String,
    #[serde(rename = "type", default = "default_a")]
    pub qtype: String,
    pub client: IpAddr,
}
fn default_a() -> String { "A".into() }

fn policy_decision(st: &ApiState, q: &PolicyTest) -> Response {
    let name = match dns_core::names::parse_name(&q.name) {
        Ok(n) => n,
        Err(e) => return error(StatusCode::BAD_REQUEST, &format!("invalid qname: {e}")),
    };
    let typ = match q.qtype.parse::<RecordType>() {
        Ok(t) => t,
        Err(_) => return error(StatusCode::BAD_REQUEST, "invalid DNS record type"),
    };
    let rt = st.server.shared.rt();
    let match_ = rt.policy.check(&name, typ, q.client);
    let index = rt.policy.client_group(q.client);
    let matched = index.and_then(|i| rt.cfg.policy.client_policies.get(i));
    let mut result = json!({
        "name": name.to_string(), "type": q.qtype, "client": q.client,
        "protection_enabled": rt.cfg.policy.enabled,
        "paused_until": st.server.shared.blocking_paused_until(),
        "client_policy": matched,
        "decision": if match_.is_some() { "blocked" } else { "allowed" },
    });
    if let Some(m) = match_ {
        result["match"] = json!({"list":m.list,"rule":m.rule,"category":m.category,"action":m.action});
    }
    ok(result)
}

pub async fn policy_test(State(st): St, Json(q): Json<PolicyTest>) -> Response { policy_decision(&st, &q) }
pub async fn policy_effective(State(st): St, Query(q): Query<PolicyTest>) -> Response { policy_decision(&st, &q) }
pub async fn policy_validate(State(st): St) -> Response {
    let cfg = st.server.shared.rt().cfg.clone();
    let issues: Vec<_> = cfg.validate().into_iter().map(|i| i.to_string()).collect();
    ok(json!({"valid": issues.is_empty(), "issues": issues, "source_count": cfg.policy.blocklists.len(),
        "client_policy_count":cfg.policy.client_policies.len()}))
}

pub async fn policy_clients_list(State(st): St) -> Response {
    ok(json!({"items": st.server.shared.rt().cfg.policy.client_policies}))
}
pub async fn policy_client_show(State(st): St, Path(name): Path<String>) -> Response {
    match st.server.shared.rt().cfg.policy.client_policies.iter().find(|c| c.name == name) {
        Some(v) => ok(json!(v)),
        None => error(StatusCode::NOT_FOUND, "client policy not found"),
    }
}
async fn save_client(st: Arc<ApiState>, caller: Caller, name: String, data: ClientPolicyConfig, create: bool) -> Response {
    if !valid_resource_name(&name) || data.name != name || data.clients.is_empty() {
        return error(StatusCode::BAD_REQUEST, "client policy requires a matching valid name and client selectors");
    }
    let _guard = overlay_guard();
    let rt = st.server.shared.rt();
    let mut o = match rt.cfg.load_overlay() { Ok(v) => v, Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()) };
    let old = o.clone();
    let policies = o.client_policies.get_or_insert_with(|| rt.cfg.policy.client_policies.clone());
    let existing = policies.iter().position(|v| v.name == name);
    if create && existing.is_some() { return error(StatusCode::CONFLICT, "client policy already exists"); }
    if !create && existing.is_none() { return error(StatusCode::NOT_FOUND, "client policy not found"); }
    if let Some(i) = existing { policies[i] = data; } else { policies.push(data); }
    match commit_overlay(&st, &rt.cfg, &old, &o) {
        Ok(()) => { audit(&st, &caller, "client-policy-save", &name, "ok", "");
            (if create {StatusCode::CREATED} else {StatusCode::OK}, Json(json!({"name":name}))).into_response() },
        Err(e) => e,
    }
}
pub async fn policy_client_add(State(st): St, Extension(c): Extension<Caller>, Json(data): Json<ClientPolicyConfig>) -> Response {
    let name = data.name.clone(); save_client(st, c, name, data, true).await
}
pub async fn policy_client_update(State(st): St, Extension(c): Extension<Caller>, Path(name): Path<String>, Json(data): Json<ClientPolicyConfig>) -> Response {
    save_client(st, c, name, data, false).await
}
pub async fn policy_client_delete(State(st): St, Extension(c): Extension<Caller>, Path(name): Path<String>) -> Response {
    let _guard = overlay_guard();
    let rt = st.server.shared.rt();
    let mut o = match rt.cfg.load_overlay() { Ok(v) => v, Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()) };
    let old = o.clone();
    let policies = o.client_policies.get_or_insert_with(|| rt.cfg.policy.client_policies.clone());
    let before = policies.len(); policies.retain(|v| v.name != name);
    if policies.len() == before { return error(StatusCode::NOT_FOUND, "client policy not found"); }
    match commit_overlay(&st, &rt.cfg, &old, &o) {
        Ok(()) => { audit(&st, &c, "client-policy-delete", &name, "ok", ""); StatusCode::NO_CONTENT.into_response() },
        Err(e) => e,
    }
}

#[derive(Deserialize)]
pub struct AllowlistBody { pub domain: String }
pub async fn policy_allowlist(State(st): St) -> Response {
    ok(json!({"items": st.server.shared.rt().cfg.policy.allowlist}))
}
async fn change_allowlist(st: Arc<ApiState>, c: Caller, domain: String, add: bool) -> Response {
    if domain.len() > 253 || !(domain.starts_with("*.") || domain.starts_with('=') || domain.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())) {
        return error(StatusCode::BAD_REQUEST, "invalid allowlist domain syntax");
    }
    let target = domain.trim_start_matches("*.").trim_start_matches('=').trim_end_matches('.');
    if dns_core::names::parse_name(target).is_err() { return error(StatusCode::BAD_REQUEST, "invalid domain name"); }
    let _guard = overlay_guard();
    let rt = st.server.shared.rt();
    let mut o = match rt.cfg.load_overlay() { Ok(v) => v, Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()) };
    let old = o.clone();
    let list = o.allowlist.get_or_insert_with(|| rt.cfg.policy.allowlist.clone());
    if add { if list.iter().any(|s| s.eq_ignore_ascii_case(&domain)) { return error(StatusCode::CONFLICT, "already allowed"); } list.push(domain.clone()); }
    else { let before = list.len(); list.retain(|s| !s.eq_ignore_ascii_case(&domain)); if list.len() == before { return error(StatusCode::NOT_FOUND, "allowlist rule not found"); } }
    let items = list.clone();
    match commit_overlay(&st, &rt.cfg, &old, &o) {
        Ok(()) => { audit(&st, &c, if add {"allowlist-add"} else {"allowlist-delete"}, &domain, "ok", ""); ok(json!({"items":items})) },
        Err(e) => e,
    }
}
pub async fn policy_allowlist_add(State(st): St, Extension(c): Extension<Caller>, Json(b): Json<AllowlistBody>) -> Response {
    change_allowlist(st, c, b.domain, true).await
}
pub async fn policy_allowlist_delete(State(st): St, Extension(c): Extension<Caller>, Json(b): Json<AllowlistBody>) -> Response {
    change_allowlist(st, c, b.domain, false).await
}
async fn change_protection(st: Arc<ApiState>, c: Caller, enabled: bool) -> Response {
    let _guard = overlay_guard();
    let rt = st.server.shared.rt();
    let mut o = match rt.cfg.load_overlay() { Ok(v) => v, Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()) };
    let old = o.clone(); o.policy_enabled = Some(enabled);
    match commit_overlay(&st, &rt.cfg, &old, &o) {
        Ok(()) => { audit(&st, &c, if enabled {"protection-enable"} else {"protection-disable"}, "policy", "ok", ""); ok(json!({"enabled": enabled})) },
        Err(e) => e,
    }
}
pub async fn policy_enable(State(st): St, Extension(c): Extension<Caller>) -> Response { change_protection(st, c, true).await }
pub async fn policy_disable(State(st): St, Extension(c): Extension<Caller>) -> Response { change_protection(st, c, false).await }

// Query logging: config stored in the same API overlay, writer remains independent.
pub async fn logging_get(State(st): St) -> Response {
    let rt = st.server.shared.rt();
    ok(json!({"resolver_query": st.server.shared.resolver_query_log.config(),
        "resolver_status": st.server.shared.resolver_query_log.status(),
        "zone_query": st.server.shared.zone_query_log.config(),
        "zone_status": st.server.shared.zone_query_log.status(),
        "application": {"level":rt.cfg.logging.level, "format":rt.cfg.logging.format}}))
}
pub async fn resolver_logging_put(State(st): St, Extension(c): Extension<Caller>, Json(cfg): Json<QueryLoggingConfig>) -> Response {
    let _guard = overlay_guard();
    let rt = st.server.shared.rt();
    let mut o = match rt.cfg.load_overlay() { Ok(v) => v, Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()) };
    let old = o.clone(); o.resolver_query_logging = Some(cfg);
    match commit_overlay(&st, &rt.cfg, &old, &o) {
        Ok(()) => { audit(&st, &c, "resolver-query-log-configure", "logging.resolver_query", "ok", ""); ok(json!({"resolver_query":st.server.shared.resolver_query_log.config(),"resolver_status":st.server.shared.resolver_query_log.status()})) },
        Err(e) => e,
    }
}
pub async fn resolver_log_status(State(st): St) -> Response { ok(st.server.shared.resolver_query_log.status()) }
pub async fn zone_log_status(State(st): St) -> Response { ok(st.server.shared.zone_query_log.status()) }

/// Zone events always use the zone stream, including when it is disabled.
pub async fn zone_logging_put(State(st): St, Extension(c): Extension<Caller>, Json(cfg): Json<QueryLoggingConfig>) -> Response {
    let _guard = overlay_guard();
    let rt = st.server.shared.rt();
    let mut o = match rt.cfg.load_overlay() {
        Ok(v) => v,
        Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };
    let old = o.clone();
    o.zone_query_logging = Some(cfg);
    match commit_overlay(&st, &rt.cfg, &old, &o) {
        Ok(()) => {
            audit(&st, &c, "zone-query-log-configure", "logging.zone_query", "ok", "");
            ok(json!({"zone_query":st.server.shared.zone_query_log.config(),
                "zone_status":st.server.shared.zone_query_log.status()}))
        }
        Err(e) => e,
    }
}
async fn set_zone_log_enabled(st: Arc<ApiState>, c: Caller, enabled: bool) -> Response {
    let mut q = st.server.shared.zone_query_log.config();
    q.enabled = enabled;
    zone_logging_put(State(st), Extension(c), Json(q)).await
}
pub async fn zone_log_enable(State(st): St, Extension(c): Extension<Caller>) -> Response {
    set_zone_log_enabled(st, c, true).await
}
pub async fn zone_log_disable(State(st): St, Extension(c): Extension<Caller>) -> Response {
    set_zone_log_enabled(st, c, false).await
}
pub async fn zone_log_reopen(State(st): St, Extension(c): Extension<Caller>) -> Response {
    let shared = st.server.shared.clone();
    match tokio::task::spawn_blocking(move || shared.zone_query_log.reopen()).await {
        Ok(Ok(())) => { audit(&st, &c, "zone-query-log-reopen", "logging.zone_query", "ok", ""); ok(json!({"reopened":true})) },
        Ok(Err(e)) => error(StatusCode::CONFLICT, &e),
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}
async fn set_logging_enabled(st: Arc<ApiState>, c: Caller, enabled: bool) -> Response {
    let mut q = st.server.shared.resolver_query_log.config(); q.enabled = enabled;
    resolver_logging_put(State(st), Extension(c), Json(q)).await
}
pub async fn resolver_log_enable(State(st): St, Extension(c): Extension<Caller>) -> Response { set_logging_enabled(st, c, true).await }
pub async fn resolver_log_disable(State(st): St, Extension(c): Extension<Caller>) -> Response { set_logging_enabled(st, c, false).await }
pub async fn resolver_log_reopen(State(st): St, Extension(c): Extension<Caller>) -> Response {
    let shared = st.server.shared.clone();
    match tokio::task::spawn_blocking(move || shared.resolver_query_log.reopen()).await {
        Ok(Ok(())) => { audit(&st, &c, "resolver-query-log-reopen", "logging.resolver_query", "ok", ""); ok(json!({"reopened":true})) },
        Ok(Err(e)) => error(StatusCode::CONFLICT, &e),
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}
#[derive(Deserialize, Default)]
pub struct LogTailParams {
    limit: Option<usize>, cursor: Option<String>, qname: Option<String>, qtype: Option<String>,
    client: Option<String>, rcode: Option<String>, decision: Option<String>, source: Option<String>,
}
pub async fn resolver_log_tail(State(st): St, Extension(c): Extension<Caller>, Query(params): Query<LogTailParams>) -> Response {
    if c.role != crate::Role::Admin { return error(StatusCode::FORBIDDEN, "query log requires administrator role"); }
    let shared = st.server.shared.clone();
    match tokio::task::spawn_blocking(move || {
        let filter = TailFilter { qname:params.qname.as_deref(), qtype:params.qtype.as_deref(),
            client:params.client.as_deref(), rcode:params.rcode.as_deref(),
            decision:params.decision.as_deref(), source:params.source.as_deref() };
        shared.resolver_query_log.tail(params.limit.unwrap_or(100), params.cursor.as_deref(), &filter)
    }).await {
        Ok(Ok(v)) => ok(v),
        Ok(Err(e)) => error(StatusCode::BAD_REQUEST, &e),
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

pub async fn zone_log_tail(State(st): St, Extension(c): Extension<Caller>, Query(params): Query<LogTailParams>) -> Response {
    if c.role != crate::Role::Admin { return error(StatusCode::FORBIDDEN, "zone query log requires administrator role"); }
    let shared = st.server.shared.clone();
    match tokio::task::spawn_blocking(move || {
        let filter = TailFilter { qname: params.qname.as_deref(), qtype: params.qtype.as_deref(),
            client: params.client.as_deref(), rcode: params.rcode.as_deref(),
            decision: params.decision.as_deref(), source: params.source.as_deref() };
        shared.zone_query_log.tail(params.limit.unwrap_or(100), params.cursor.as_deref(), &filter)
    }).await {
        Ok(Ok(v)) => ok(v),
        Ok(Err(e)) => error(StatusCode::BAD_REQUEST, &e),
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

fn valid_resource_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 63 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[derive(Deserialize)]
pub struct ACLBody {
    clients: Vec<String>,
}

pub async fn acl_put(State(st): St, Extension(c): Extension<Caller>, Path(name): Path<String>, Json(b): Json<ACLBody>) -> Response {
    if !valid_resource_name(&name) {
        return error(StatusCode::BAD_REQUEST, "invalid ACL name");
    }
    let _guard = overlay_guard();
    let rt = st.server.shared.rt();
    let mut o = match rt.cfg.load_overlay() {
        Ok(o) => o,
        Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };
    if rt.cfg.file_acls.contains(&name) {
        return error(StatusCode::CONFLICT, "ACL is defined in a configuration file and takes precedence over the API overlay");
    }
    let old = o.clone();
    let created = !o.acls.contains_key(&name);
    o.acls.insert(name.clone(), b.clients);
    match commit_overlay(&st, &rt.cfg, &old, &o) {
        Ok(()) => {
            audit(&st, &c, "acl-save", &name, "ok", "");
            (if created { StatusCode::CREATED } else { StatusCode::OK }, Json(json!({"name": name}))).into_response()
        }
        Err(r) => r,
    }
}

pub async fn acl_delete(State(st): St, Extension(c): Extension<Caller>, Path(name): Path<String>) -> Response {
    let _guard = overlay_guard();
    let rt = st.server.shared.rt();
    let mut o = match rt.cfg.load_overlay() {
        Ok(o) => o,
        Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };
    if rt.cfg.file_acls.contains(&name) {
        return error(StatusCode::CONFLICT, "file-owned ACL takes precedence; remove the name collision from the config file first");
    }
    let old = o.clone();
    if o.acls.remove(&name).is_none() {
        return error(StatusCode::CONFLICT, "only API-managed ACLs can be deleted");
    }
    match commit_overlay(&st, &rt.cfg, &old, &o) {
        Ok(()) => {
            audit(&st, &c, "acl-delete", &name, "ok", "");
            StatusCode::NO_CONTENT.into_response()
        }
        Err(r) => r,
    }
}

pub async fn view_put(
    State(st): St,
    Extension(c): Extension<Caller>,
    Path(name): Path<String>,
    Json(b): Json<dns_config::ViewConfig>,
) -> Response {
    if !valid_resource_name(&name) || b.name != name {
        return error(StatusCode::BAD_REQUEST, "view name does not match URL or is invalid");
    }
    let _guard = overlay_guard();
    let rt = st.server.shared.rt();
    let mut o = match rt.cfg.load_overlay() {
        Ok(o) => o,
        Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };
    if rt.cfg.file_views.contains(&name) {
        return error(StatusCode::CONFLICT, "view is defined in a configuration file and takes precedence over the API overlay");
    }
    let old = o.clone();
    let mut created = true;
    if let Some(v) = o.views.iter_mut().find(|v| v.name == name) {
        *v = b;
        created = false;
    } else {
        o.views.push(b);
    }
    match commit_overlay(&st, &rt.cfg, &old, &o) {
        Ok(()) => {
            audit(&st, &c, "view-save", &name, "ok", "");
            (if created { StatusCode::CREATED } else { StatusCode::OK }, Json(json!({"name": name}))).into_response()
        }
        Err(r) => r,
    }
}

pub async fn view_delete(State(st): St, Extension(c): Extension<Caller>, Path(name): Path<String>) -> Response {
    let _guard = overlay_guard();
    let rt = st.server.shared.rt();
    let mut o = match rt.cfg.load_overlay() {
        Ok(o) => o,
        Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };
    if rt.cfg.file_views.contains(&name) {
        return error(StatusCode::CONFLICT, "file-owned view takes precedence; remove the name collision from the config file first");
    }
    let old = o.clone();
    let before = o.views.len();
    o.views.retain(|v| v.name != name);
    if o.views.len() == before {
        return error(StatusCode::CONFLICT, "only API-managed views can be deleted");
    }
    match commit_overlay(&st, &rt.cfg, &old, &o) {
        Ok(()) => {
            audit(&st, &c, "view-delete", &name, "ok", "");
            StatusCode::NO_CONTENT.into_response()
        }
        Err(r) => r,
    }
}

/// Full replacement is deliberate: partial updates to nested RRL options would
/// silently discard configuration the operator did not intend to change.
pub async fn rate_limit_put(State(st): St, Extension(c): Extension<Caller>, Json(b): Json<dns_config::RateLimitConfig>) -> Response {
    let _guard = overlay_guard();
    let rt = st.server.shared.rt();
    let mut o = match rt.cfg.load_overlay() {
        Ok(o) => o,
        Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };
    let old = o.clone();
    o.rate_limit = Some(b);
    match commit_overlay(&st, &rt.cfg, &old, &o) {
        Ok(()) => {
            audit(&st, &c, "rate-limit-update", "rate_limit", "ok", "");
            ok(json!({"updated": true}))
        }
        Err(r) => r,
    }
}

pub async fn rate_limit_delete(State(st): St, Extension(c): Extension<Caller>) -> Response {
    let _guard = overlay_guard();
    let rt = st.server.shared.rt();
    let mut o = match rt.cfg.load_overlay() {
        Ok(o) => o,
        Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };
    let old = o.clone();
    o.rate_limit = None;
    match commit_overlay(&st, &rt.cfg, &old, &o) {
        Ok(()) => {
            audit(&st, &c, "rate-limit-reset", "rate_limit", "ok", "");
            StatusCode::NO_CONTENT.into_response()
        }
        Err(r) => r,
    }
}

pub async fn blocklists_get(State(st): St) -> Response {
    let rt = st.server.shared.rt();
    let state: BTreeMap<String, dns_server::blocklists::ListState> = rt
        .cfg.policy.blocklists.iter().filter(|l| l.url.is_some())
        .map(|l| (l.key().to_string(), dns_server::blocklists::load_state(&rt.cfg, l.key()))).collect();
    let lists: Vec<_> = rt.cfg.policy.blocklists.iter().map(|b| {
        let mut source = serde_json::to_value(safe_source(b)).unwrap_or(Value::Null);
        source["api_managed"] = json!(rt.cfg.load_overlay().ok().is_some_and(|o| o.blocklist_sources.iter().any(|s| s.key() == b.key())));
        source
    }).collect();
    ok(json!({ "lists": lists, "loaded": rt.policy.list_names(), "rules": rt.policy.rule_count(),
        "update_interval": dns_config::duration::format(&rt.cfg.policy.update_interval), "state": state,
        "protection_enabled": rt.cfg.policy.enabled, "paused_until": st.server.shared.blocking_paused_until() }))
}

/// Avoid disclosing HTTP query tokens in status, audit messages and API responses.
fn safe_source(source: &BlocklistConfig) -> BlocklistConfig {
    let mut list = source.clone();
    if let Some(url) = &mut list.url {
        if let Some((base, _)) = url.split_once('?') {
            *url = format!("{base}?REDACTED");
        }
    }
    list
}

fn find_source<'a>(cfg: &'a Config, id: &str) -> Option<&'a BlocklistConfig> {
    cfg.policy.blocklists.iter().find(|list| list.key() == id)
}

fn source_status(cfg: &Config, source: &BlocklistConfig) -> Value {
    let state = dns_server::blocklists::load_state(cfg, source.key());
    let interval = dns_server::blocklists::interval_of(cfg, source);
    let next_refresh = interval.map(|d| state.last_attempt.saturating_add(d.as_secs()));
    let mut out = json!({
        "source": safe_source(source),
        "id": source.key(),
        "active": source.enabled,
        "state": state,
        "next_refresh": next_refresh,
        "refresh_interval": interval.map(|d| dns_config::duration::format(&d)),
    });
    // Config-file feeds are read-only; API-overlay sources can be edited.
    if let Ok(o) = cfg.load_overlay() {
        out["api_managed"] = json!(o.blocklist_sources.iter().any(|b| b.key() == source.key()));
    }
    out
}

fn validate_source(cfg: &Config, list: &BlocklistConfig) -> Result<(), Response> {
    let id = list.key();
    if id.is_empty() || id.len() > 63 || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return Err(error(StatusCode::BAD_REQUEST, "source id must be 1..63 ASCII letters, digits, - or _"));
    }
    if list.name.trim().is_empty() || list.name.len() > 128 {
        return Err(error(StatusCode::BAD_REQUEST, "source name must contain 1..128 characters"));
    }
    if list.file.is_some() == list.url.is_some() {
        return Err(error(StatusCode::BAD_REQUEST, "exactly one file or url is required"));
    }
    if let Some(url) = &list.url {
        if !url.starts_with("https://") || url.contains('@') || url.contains('#') || url.len() > 2048 || !url.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(error(StatusCode::BAD_REQUEST, "URL must be HTTPS, without spaces, credentials or fragment, at most 2048 characters"));
        }
    }
    if let Some(file) = &list.file {
        if file.as_os_str().is_empty() {
            return Err(error(StatusCode::BAD_REQUEST, "file must not be empty"));
        }
        // Missing local files are reported at runtime, never silently replaced.
        if !cfg.resolve_path(file).is_file() {
            return Err(error(StatusCode::BAD_REQUEST, "local blocklist file does not exist"));
        }
    }
    if list.tags.len() > 32 || list.types.len() > 64 {
        return Err(error(StatusCode::BAD_REQUEST, "too many tags or record types"));
    }
    Ok(())
}

pub async fn blocklist_show(State(st): St, Path(id): Path<String>) -> Response {
    let rt = st.server.shared.rt();
    match find_source(&rt.cfg, &id) {
        Some(source) => ok(source_status(&rt.cfg, source)),
        None => error(StatusCode::NOT_FOUND, "blocklist source not found"),
    }
}

pub async fn blocklist_stats(State(st): St, Path(id): Path<String>) -> Response {
    let rt = st.server.shared.rt();
    match find_source(&rt.cfg, &id) {
        Some(source) => ok(source_status(&rt.cfg, source)),
        None => error(StatusCode::NOT_FOUND, "blocklist source not found"),
    }
}

pub async fn blocklist_source_add(State(st): St, Extension(c): Extension<Caller>, Json(list): Json<BlocklistConfig>) -> Response {
    let _guard = overlay_guard();
    let rt = st.server.shared.rt();
    if list.id.is_empty() {
        return error(StatusCode::BAD_REQUEST, "stable source id is required");
    }
    if let Err(e) = validate_source(&rt.cfg, &list) { return e; }
    if find_source(&rt.cfg, list.key()).is_some() {
        return error(StatusCode::CONFLICT, "source id already exists");
    }
    let mut o = match rt.cfg.load_overlay() {
        Ok(o) => o,
        Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };
    let old = o.clone();
    o.blocklist_sources.push(list.clone());
    match commit_overlay(&st, &rt.cfg, &old, &o) {
        Ok(()) => {
            audit(&st, &c, "blocklist-source-add", list.key(), "ok", "");
            (StatusCode::CREATED, Json(json!({"id": list.key(), "source": safe_source(&list)}))).into_response()
        }
        Err(e) => e,
    }
}

pub async fn blocklist_update(State(st): St, Extension(c): Extension<Caller>, Path(id): Path<String>, Json(mut list): Json<BlocklistConfig>) -> Response {
    let _guard = overlay_guard();
    let rt = st.server.shared.rt();
    list.id = id.clone();
    if let Err(e) = validate_source(&rt.cfg, &list) { return e; }
    let mut o = match rt.cfg.load_overlay() {
        Ok(o) => o,
        Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };
    let Some(index) = o.blocklist_sources.iter().position(|b| b.key() == id) else {
        return error(StatusCode::CONFLICT, "only API-managed blocklist sources can be changed");
    };
    let old = o.clone();
    // Switching a source URL/file keeps its id; explicit refresh should be requested afterwards.
    o.blocklist_sources[index] = list.clone();
    match commit_overlay(&st, &rt.cfg, &old, &o) {
        Ok(()) => { audit(&st, &c, "blocklist-source-update", &id, "ok", ""); ok(json!({"source": safe_source(&list)})) }
        Err(e) => e,
    }
}

/// Apply only supplied source fields, preserving private URL query values on the server.
pub async fn blocklist_patch(State(st): St, Extension(c): Extension<Caller>, Path(id): Path<String>, Json(patch): Json<Value>) -> Response {
    let Some(fields) = patch.as_object() else { return error(StatusCode::BAD_REQUEST, "patch must be an object"); };
    if fields.keys().any(|key| !["name","description","tags","file","url","category","enabled","types","update_interval","format","type"].contains(&key.as_str())) {
        return error(StatusCode::BAD_REQUEST, "unsupported source property");
    }
    let _guard = overlay_guard();
    let rt = st.server.shared.rt();
    let mut o = match rt.cfg.load_overlay() { Ok(o) => o, Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()) };
    let Some(idx) = o.blocklist_sources.iter().position(|b| b.key() == id) else {
        return error(StatusCode::CONFLICT, "only API-managed blocklist sources can be patched");
    };
    let old = o.clone();
    let mut value = serde_json::to_value(&o.blocklist_sources[idx]).unwrap_or(Value::Null);
    for (field, data) in fields { value[field.as_str()] = data.clone(); }
    let new_source: BlocklistConfig = match serde_json::from_value(value) {
        Ok(v) => v, Err(e) => return error(StatusCode::BAD_REQUEST, &format!("invalid source fields: {e}")),
    };
    if let Err(e) = validate_source(&rt.cfg, &new_source) { return e; }
    o.blocklist_sources[idx] = new_source.clone();
    match commit_overlay(&st, &rt.cfg, &old, &o) {
        Ok(()) => { audit(&st, &c, "blocklist-source-patch", &id, "ok", ""); ok(json!({"source":safe_source(&new_source)})) },
        Err(e) => e,
    }
}

pub async fn blocklist_delete(State(st): St, Extension(c): Extension<Caller>, Path(id): Path<String>) -> Response {
    let _guard = overlay_guard();
    let rt = st.server.shared.rt();
    let mut o = match rt.cfg.load_overlay() {
        Ok(o) => o,
        Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };
    let old = o.clone();
    o.blocklist_sources.retain(|b| b.key() != id);
    if o.blocklist_sources.len() == old.blocklist_sources.len() {
        return error(StatusCode::CONFLICT, "only API-managed blocklist sources can be removed");
    }
    match commit_overlay(&st, &rt.cfg, &old, &o) {
        Ok(()) => { audit(&st, &c, "blocklist-source-remove", &id, "ok", ""); StatusCode::NO_CONTENT.into_response() }
        Err(e) => e,
    }
}

async fn set_source_enabled(st: Arc<ApiState>, c: Caller, id: String, enabled: bool) -> Response {
    let _guard = overlay_guard();
    let rt = st.server.shared.rt();
    let mut o = match rt.cfg.load_overlay() {
        Ok(o) => o,
        Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };
    let Some(index) = o.blocklist_sources.iter().position(|b| b.key() == id) else {
        return error(StatusCode::CONFLICT, "only API-managed blocklist sources can be changed");
    };
    let old = o.clone();
    o.blocklist_sources[index].enabled = enabled;
    match commit_overlay(&st, &rt.cfg, &old, &o) {
        Ok(()) => { audit(&st, &c, if enabled {"blocklist-enable"} else {"blocklist-disable"}, &id, "ok", ""); ok(json!({"id": id, "enabled": enabled})) }
        Err(e) => e,
    }
}

pub async fn blocklist_enable(State(st): St, Extension(c): Extension<Caller>, Path(id): Path<String>) -> Response {
    set_source_enabled(st, c, id, true).await
}
pub async fn blocklist_disable(State(st): St, Extension(c): Extension<Caller>, Path(id): Path<String>) -> Response {
    set_source_enabled(st, c, id, false).await
}

pub async fn blocklist_validate(State(st): St, Extension(c): Extension<Caller>, Path(id): Path<String>) -> Response {
    let rt = st.server.shared.rt();
    let Some(source) = find_source(&rt.cfg, &id) else { return error(StatusCode::NOT_FOUND, "source not found") };
    let file = match &source.file {
        Some(f) => rt.cfg.resolve_path(f),
        None => dns_server::blocklists::list_path(&rt.cfg, source.key()),
    };
    let too_large = |len: u64| len > dns_server::blocklists::MAX_LIST_BYTES as u64;
    let content = match tokio::fs::metadata(&file).await {
        Ok(m) if too_large(m.len()) => return error(StatusCode::BAD_REQUEST, "source larger than 64 MiB"),
        _ => tokio::fs::read_to_string(&file).await,
    };
    let content = match content {
        Ok(content) if !too_large(content.len() as u64) => content,
        Ok(_) => return error(StatusCode::BAD_REQUEST, "source larger than 64 MiB"),
        Err(e) => return error(StatusCode::CONFLICT, &format!("source not downloaded/readable: {e}")),
    };
    match dns_policy::parse_source(&content, source.format) {
        Ok(stats) => {
            audit(&st, &c, "blocklist-validate", &id, "ok", "");
            ok(json!({"valid": true, "stats": stats}))
        }
        Err(e) => error(StatusCode::UNPROCESSABLE_ENTITY, &e),
    }
}

#[derive(Deserialize, Default)]
pub struct RefreshRequest {
    #[serde(default)] force: bool,
    #[serde(default)] ids: Vec<String>,
}

/// Download tasks are tracked independently from HTTP lifetime. Retain the newest 128 jobs.
static REFRESH_JOBS: std::sync::LazyLock<Mutex<BTreeMap<u64, Value>>> =
    std::sync::LazyLock::new(|| Mutex::new(BTreeMap::new()));
/// One download run at a time; further jobs wait, up to this many.
static REFRESH_TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const MAX_WAITING_REFRESHES: usize = 16;
static REFRESH_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

fn refresh_start(st: &ApiState, c: &Caller, requested: Vec<String>, force: bool) -> Response {
    let rt = st.server.shared.rt();
    let lists: Vec<_> = rt.cfg.policy.blocklists.iter().filter(|l| l.enabled && l.url.is_some())
        .filter(|l| requested.is_empty() || requested.iter().any(|id| id == l.key()))
        .cloned().collect();
    if lists.is_empty() { return error(StatusCode::NOT_FOUND, "no enabled remote sources matched"); }
    if !requested.is_empty() && requested.iter().any(|id| !lists.iter().any(|b| b.key() == id)) {
        return error(StatusCode::BAD_REQUEST, "unknown or disabled source id");
    }
    let number = REFRESH_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let job = number.to_string();
    {
        let mut jobs = REFRESH_JOBS.lock().unwrap_or_else(|e| e.into_inner());
        if jobs.values().filter(|j| j["status"] == "running").count() >= MAX_WAITING_REFRESHES {
            return error(StatusCode::TOO_MANY_REQUESTS, "too many list refreshes are waiting; try again later");
        }
        if jobs.len() >= 128 {
            jobs.pop_first();
        }
        jobs.insert(number, json!({"status":"running", "items":[], "job_id": job}));
    }
    let cfg = rt.cfg.clone();
    let shared = st.server.shared.clone();
    let job_copy = job.clone();
    tokio::spawn(async move {
        let _turn = REFRESH_TURN.lock().await;
        let mut outcomes = Vec::new();
        for list in lists {
            outcomes.push(dns_server::blocklists::update_list(&cfg, &list, force).await);
        }
        let updated = outcomes.iter().any(|r| r.changed);
        let reloaded = if updated { dns_server::blocklists::rebuild(&shared).is_ok() } else { true };
        let success = reloaded && outcomes.iter().all(|o| o.ok);
        REFRESH_JOBS.lock().unwrap_or_else(|e| e.into_inner()).insert(number,
            json!({"status": if success {"completed"} else {"failed"}, "items": outcomes, "reloaded": reloaded, "job_id": job_copy}));
    });
    audit(st, c, "blocklist-refresh", &job, "accepted", &format!("{} sources", requested.len()));
    (StatusCode::ACCEPTED, Json(json!({"job_id": job, "status":"running"}))).into_response()
}

pub async fn blocklist_refresh(State(st): St, Extension(c): Extension<Caller>, Path(id): Path<String>, body: Option<Json<RefreshRequest>>) -> Response {
    refresh_start(&st, &c, vec![id], body.map_or(false, |Json(b)| b.force))
}
pub async fn blocklist_refresh_all(State(st): St, Extension(c): Extension<Caller>, body: Option<Json<RefreshRequest>>) -> Response {
    let b = body.map_or_else(RefreshRequest::default, |Json(b)| b);
    refresh_start(&st, &c, b.ids, b.force)
}
pub async fn blocklist_job(Path(job): Path<String>) -> Response {
    let found = job.parse().ok().and_then(|n: u64| REFRESH_JOBS.lock().unwrap_or_else(|e| e.into_inner()).get(&n).cloned());
    match found {
        Some(v) => ok(v),
        None => error(StatusCode::NOT_FOUND, "refresh job no longer available"),
    }
}

#[derive(Deserialize)]
pub struct NewRule {
    rule: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
pub enum BlockCreate {
    Rule(NewRule),
    Source(BlocklistConfig),
}

pub async fn blocklists_add(State(st): St, Extension(c): Extension<Caller>, Json(b): Json<BlockCreate>) -> Response {
    match b {
        BlockCreate::Source(list) => blocklist_source_add(State(st), Extension(c), Json(list)).await,
        BlockCreate::Rule(rule) => block_rule_add(State(st), Extension(c), Json(rule)).await,
    }
}

pub async fn block_rule_add(State(st): St, Extension(c): Extension<Caller>, Json(b): Json<NewRule>) -> Response {
    let rule = b.rule.trim().to_string();
    if let Err(r) = valid_rule(&rule) {
        return r;
    }
    let _guard = overlay_guard();
    let rt = st.server.shared.rt();
    let mut o = match rt.cfg.load_overlay() {
        Ok(o) => o,
        Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };
    if o.block_rules.contains(&rule) {
        return error(StatusCode::CONFLICT, "rule already exists");
    }
    let old = o.clone();
    o.block_rules.push(rule.clone());
    match save_block_rules(&st, &rt.cfg, &old, &o) {
        Ok(()) => {
            audit(&st, &c, "blocklist-add", &rule, "ok", "");
            (StatusCode::CREATED, Json(json!({"rule": rule, "id": block_rule_id(&rule)}))).into_response()
        }
        Err(r) => r,
    }
}

fn block_rule_id(rule: &str) -> String {
    crate::hash_token(rule)[..16].to_string()
}

/// Only rules created by this API are browseable/mutable; imported feeds remain
/// read-only. Expose opaque IDs to keep arbitrary rule syntax out of URL paths.
pub async fn block_rules_list(State(st): St) -> Response {
    match st.server.shared.rt().cfg.load_overlay() {
        Ok(o) => ok(json!({"items": o.block_rules.iter().map(|r|
            json!({"id": block_rule_id(r), "rule": r})).collect::<Vec<_>>() })),
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

fn save_block_rules(st: &ApiState, cfg: &Config, old: &ApiOverlay, new: &ApiOverlay) -> Result<(), Response> {
    let file = cfg.data_dir().join("blocklists").join("api.txt");
    let content = |rules: &[String]| if rules.is_empty() { String::new() } else { rules.join("\n") + "\n" };
    dns_core::zonefile::atomic_write(&file, content(&new.block_rules).as_bytes()).map_err(|e| {
        tracing::error!(path = %file.display(), error = %e, "cannot persist API block rules");
        error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string())
    })?;
    if let Err(r) = commit_overlay(st, cfg, old, new) {
        if let Err(e) = dns_core::zonefile::atomic_write(&file, content(&old.block_rules).as_bytes()) {
            tracing::error!(path = %file.display(), error = %e, "cannot restore API block rules after failed reload");
            return Err(error(StatusCode::INTERNAL_SERVER_ERROR, "reload rejected block rules and restoring the previous list failed; check server logs"));
        }
        return Err(r);
    }
    Ok(())
}

fn valid_rule(rule: &str) -> Result<(), Response> {
    if rule.trim().is_empty() || rule.contains('\n') || rule.contains('\r') || rule.len() > 4096 {
        return Err(error(StatusCode::BAD_REQUEST, "invalid block rule"));
    }
    let mut policy = dns_policy::BlockPolicy::default();
    policy.add_rule("api", rule).map_err(|e| error(StatusCode::BAD_REQUEST, &e))
}

pub async fn block_rule_update(State(st): St, Extension(c): Extension<Caller>, Path(id): Path<String>, Json(b): Json<NewRule>) -> Response {
    let rule = b.rule.trim().to_string();
    if let Err(r) = valid_rule(&rule) {
        return r;
    }
    let _guard = overlay_guard();
    let rt = st.server.shared.rt();
    let mut o = match rt.cfg.load_overlay() {
        Ok(o) => o,
        Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };
    let Some(index) = o.block_rules.iter().position(|r| block_rule_id(r) == id) else {
        return error(StatusCode::NOT_FOUND, "API-managed rule not found");
    };
    if o.block_rules.iter().enumerate().any(|(i, r)| i != index && r == &rule) {
        return error(StatusCode::CONFLICT, "rule already exists");
    }
    let old = o.clone();
    o.block_rules[index] = rule.clone();
    match save_block_rules(&st, &rt.cfg, &old, &o) {
        Ok(()) => {
            audit(&st, &c, "blocklist-rule-update", &id, "ok", &rule);
            ok(json!({"id": block_rule_id(&rule), "rule": rule}))
        }
        Err(r) => r,
    }
}

pub async fn block_rule_delete(State(st): St, Extension(c): Extension<Caller>, Path(id): Path<String>) -> Response {
    let _guard = overlay_guard();
    let rt = st.server.shared.rt();
    let mut o = match rt.cfg.load_overlay() {
        Ok(o) => o,
        Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };
    let Some(index) = o.block_rules.iter().position(|r| block_rule_id(r) == id) else {
        return error(StatusCode::NOT_FOUND, "API-managed rule not found");
    };
    let old = o.clone();
    let rule = o.block_rules.remove(index);
    match save_block_rules(&st, &rt.cfg, &old, &o) {
        Ok(()) => {
            audit(&st, &c, "blocklist-rule-delete", &id, "ok", &rule);
            StatusCode::NO_CONTENT.into_response()
        }
        Err(r) => r,
    }
}

/// Perform an offline preflight of the on-disk configuration and API overlay.
/// No listeners are rebound, no DNS zone is modified and no reload is applied.
/// A valid result is a schema/configuration check, not a guarantee of runtime
/// reload success (e.g. unavailable certificates or failing network operations).
pub async fn config_check(State(st): St) -> Response {
    let Some(path) = st.server.shared.config_path.as_ref() else {
        return ok(json!({"valid": false, "errors": 1, "warnings": 0,
            "issues": [{"severity": "error", "path": "config", "message": "server started without a configuration file"}]}));
    };
    let cfg = match Config::load_with(path, &st.server.shared.overrides) {
        Ok(cfg) => cfg,
        Err(e) => {
            return ok(json!({"valid": false, "errors": 1, "warnings": 0,
            "issues": [{"severity": "error", "path": "config", "message": e.to_string()}]}));
        }
    };
    let issues = cfg.validate();
    let errors = issues.iter().filter(|issue| issue.is_error()).count();
    let warnings = issues.len() - errors;
    ok(json!({ "valid": errors == 0, "errors": errors, "warnings": warnings, "issues": issues }))
}

pub async fn config_reload(State(st): St, Extension(c): Extension<Caller>) -> Response {
    match st.server.reload() {
        Ok(rep) => {
            let status = if rep.zone_errors.is_empty() && rep.restart_required.is_empty() { "ok" } else { "partial" };
            audit(&st, &c, "config-reload", "config", status, &format!("{rep:?}"));
            ok(serde_json::to_value(rep).unwrap_or(Value::Null))
        }
        Err(e) => {
            audit(&st, &c, "config-reload", "config", "failed", &e);
            error(StatusCode::UNPROCESSABLE_ENTITY, &format!("reload failed, previous configuration kept: {e}"))
        }
    }
}

#[derive(Deserialize)]
pub struct AuditQ {
    n: Option<usize>,
}

pub async fn audit_tail(State(st): St, Query(q): Query<AuditQ>) -> Response {
    ok(json!({ "items": st.server.shared.audit.tail(q.n.unwrap_or(100).min(10_000)) }))
}

#[derive(Deserialize)]
pub struct DnsQ {
    name: String,
    #[serde(rename = "type")]
    rtype: Option<String>,
}

/// Run a query through this server (convenience for `easydns query`).
pub async fn api_query(State(st): St, Query(q): Query<DnsQ>) -> Response {
    let Some(mut addr) = st.server.bound.dns.first().copied() else { return error(StatusCode::SERVICE_UNAVAILABLE, "no DNS listener") };
    if addr.ip().is_unspecified() {
        addr.set_ip(if addr.is_ipv4() { [127, 0, 0, 1].into() } else { std::net::Ipv6Addr::LOCALHOST.into() });
    }
    let name = match dns_core::names::parse_name(&q.name) {
        Ok(n) => n,
        Err(e) => return error(StatusCode::BAD_REQUEST, &e.to_string()),
    };
    let Some(t) = dns_core::names::parse_rtype(q.rtype.as_deref().unwrap_or("A")) else {
        return error(StatusCode::BAD_REQUEST, "unknown record type");
    };
    match dns_core::client::query(addr, &name, t, &Default::default()).await {
        Ok(ex) => ok(json!({
            "rcode": rcode_name(ex.message.metadata.response_code),
            "aa": ex.message.metadata.authoritative,
            "answers": ex.message.answers.iter().map(record_json).collect::<Vec<_>>(),
            "authority": ex.message.authorities.iter().map(record_json).collect::<Vec<_>>(),
            "ede": dns_core::ede::of(&ex.message).map(|e| json!({ "code": e.code, "name": dns_core::ede::name(e.code), "text": e.text })),
            "elapsed_ms": ex.elapsed.as_secs_f64() * 1000.0,
        })),
        Err(e) => error(StatusCode::BAD_GATEWAY, &e.to_string()),
    }
}

fn rcode_name(r: dns_core::proto::op::ResponseCode) -> String {
    use dns_core::proto::op::ResponseCode as R;
    match r {
        R::NoError => "NOERROR".into(),
        R::NXDomain => "NXDOMAIN".into(),
        R::ServFail => "SERVFAIL".into(),
        R::Refused => "REFUSED".into(),
        R::FormErr => "FORMERR".into(),
        R::NotImp => "NOTIMP".into(),
        other => format!("RCODE{}", u16::from(other)),
    }
}

pub async fn openapi() -> Response {
    let eps: &[(&str, &[&str], &str)] = &[
        ("/status", &["get"], "Service and role status"),
        ("/stats", &["get"], "Counters and statistics"),
        ("/zones", &["get", "post"], "List / create primary or secondary zones"),
        ("/zones/{zone}", &["get", "put", "delete"], "Zone details / replace contents / delete API-created zone"),
        ("/zones/{zone}/file", &["get"], "Export current zone snapshot as text"),
        ("/zones/{zone}/settings", &["put"], "Update API-created zone transfer, authenticated DDNS, journal and view settings"),
        ("/zones/{zone}/records", &["get", "post"], "List (paginated, filter by name/type) / add records"),
        ("/zones/{zone}/records/batch", &["post"], "Add, update and delete records as one change (all or nothing)"),
        ("/zones/{zone}/history", &["get"], "Changes kept in the zone journal, newest first"),
        ("/zones/{zone}/check", &["get"], "Mistakes in the zone, serials on its name servers, delegation and DS"),
        ("/records/search", &["get"], "Find records in all zones by name or data (?q=, ?type=)"),
        ("/records/replace", &["post"], "Replace an address or host name in all primary zones (dry_run to preview)"),
        ("/stats/top", &["get"], "Most asked names, clients, blocked and failing names of the last hour"),
        ("/zones/{zone}/dnssec", &["get", "put", "delete"], "DNSSEC of a primary zone: keys and DS / switch on or change / switch off (?ds_removed=true)"),
        ("/zones/{zone}/dnssec/ds-seen", &["post"], "The parent zone has the DS of a new key; go on with the rollover"),
        ("/zones/{zone}/update-rules", &["get", "put"], "Which TSIG key may change which records (RFC 2136)"),
        ("/keys", &["get", "post"], "TSIG keys (never their secrets) / create one; the secret is in this answer only"),
        ("/keys/{name}", &["delete"], "Delete an API-created TSIG key that no zone uses"),
        ("/keys/{name}/rotate", &["post"], "Give an API-created TSIG key a new secret"),
        ("/dnssec/negative-trust-anchors", &["get"], "Domains whose DNSSEC is not checked"),
        ("/dnssec/negative-trust-anchors/{domain}", &["put", "delete"], "Do not check the DNSSEC of a domain (for some minutes) / check it again"),
        ("/policies/pause", &["post", "delete"], "Do not apply block lists for some minutes / apply them again"),
        ("/zones/{zone}/restore", &["post"], "Bring back the records of an earlier serial from the journal"),
        ("/zones/{zone}/records/{id}", &["get", "put", "delete"], "Read / replace / delete one record (If-Match supported)"),
        ("/zones/{zone}/notify", &["post"], "Send NOTIFY to secondaries"),
        ("/zones/{zone}/sync", &["post"], "Refresh a secondary zone now"),
        ("/zones/{zone}/transfers", &["get"], "Transfer history"),
        ("/cache", &["get", "delete"], "Cache statistics / flush (optionally ?domain=)"),
        ("/upstreams", &["get", "post"], "Upstream status / add an upstream"),
        ("/upstreams/{id}", &["put", "delete"], "Edit or delete an API-managed upstream by opaque ID"),
        ("/policies", &["get", "put"], "ACLs, views, rate limits, allowlist / block action"),
        ("/policies/acls/{name}", &["put", "delete"], "Create, update or remove an API-managed ACL"),
        ("/policies/views/{name}", &["put", "delete"], "Create, update or remove an API-managed view"),
        ("/policies/rate-limit", &["put", "delete"], "Override rate limiting / restore file config"),
        ("/blocklists", &["get", "post"], "Block lists / add a rule"),
        ("/policies/test", &["post"], "Test what filtering does with a name"),
        ("/policies/validate", &["get"], "Check the filtering configuration"),
        ("/policies/effective", &["get"], "Filtering that applies to a client"),
        ("/policies/enable", &["post"], "Turn filtering on"),
        ("/policies/disable", &["post"], "Turn filtering off"),
        ("/policies/allowlist", &["get", "post", "delete"], "Allowed domains"),
        ("/policies/clients", &["get", "post"], "Client policies"),
        ("/policies/clients/{name}", &["get", "put", "delete"], "One client policy"),
        ("/blocklists/refresh", &["post"], "Download remote lists now"),
        ("/blocklists/jobs/{job}", &["get"], "State of a download job"),
        ("/blocklists/{id}", &["get", "put", "patch", "delete"], "One blocklist source"),
        ("/blocklists/{id}/enable", &["post"], "Enable a source"),
        ("/blocklists/{id}/disable", &["post"], "Disable a source"),
        ("/blocklists/{id}/refresh", &["post"], "Download one source now"),
        ("/blocklists/{id}/validate", &["post"], "Check the stored data of a source"),
        ("/blocklists/{id}/stats", &["get"], "Counters of a source"),
        ("/logging", &["get"], "Settings and state of both query logs"),
        ("/logging/resolver-query", &["get", "put"], "Resolver query log: read the end (admin) / settings"),
        ("/logging/resolver-query/status", &["get"], "Resolver query log state"),
        ("/logging/resolver-query/enable", &["post"], "Start the resolver query log"),
        ("/logging/resolver-query/disable", &["post"], "Stop the resolver query log"),
        ("/logging/resolver-query/reopen", &["post"], "Reopen the resolver query log file"),
        ("/logging/zone-query", &["get", "put"], "Zone query log: read the end (admin) / settings"),
        ("/logging/zone-query/status", &["get"], "Zone query log state"),
        ("/logging/zone-query/enable", &["post"], "Start the zone query log"),
        ("/logging/zone-query/disable", &["post"], "Stop the zone query log"),
        ("/logging/zone-query/reopen", &["post"], "Reopen the zone query log file"),
        ("/blocklists/rules", &["get", "post"], "List / add API-managed block rules"),
        ("/blocklists/rules/{id}", &["put", "delete"], "Edit / delete API-managed block rule"),
        ("/config/check", &["get"], "Read-only configuration preflight (no reload)"),
        ("/config/reload", &["post"], "Hot reload with rollback"),
        ("/audit", &["get"], "Audit log tail"),
        ("/query", &["get"], "Resolve through this server"),
        ("/health", &["get"], "Health check (no auth)"),
    ];
    let mut paths = serde_json::Map::new();
    for (p, methods, desc) in eps {
        let mut m = serde_json::Map::new();
        for meth in *methods {
            m.insert((*meth).into(), json!({ "summary": desc, "security": [{"bearer": []}],
                "responses": { "200": {"description": "OK"}, "401": {"description": "Unauthorized"}, "403": {"description": "Forbidden"} } }));
        }
        paths.insert(format!("/api/v1{p}"), Value::Object(m));
    }
    ok(json!({
        "openapi": "3.0.3",
        "info": { "title": "EasyDNS API", "version": env!("CARGO_PKG_VERSION") },
        "components": { "securitySchemes": { "bearer": { "type": "http", "scheme": "bearer" } } },
        "paths": paths,
    }))
}

/// Per-zone gauges (cardinality bounded by the number of configured zones).
pub fn zone_metrics(rt: &Runtime) -> String {
    let mut s = String::from("# HELP dns_zone_serial Current SOA serial per zone\n# TYPE dns_zone_serial gauge\n");
    for z in rt.zones.all() {
        if let Some(cur) = z.snapshot_any() {
            s.push_str(&format!("dns_zone_serial{{zone=\"{}\",role=\"{:?}\"}} {}\n", z.name, z.kind, cur.serial()));
        }
    }
    s.push_str("# HELP dns_zone_queries_total Queries answered from a local zone\n# TYPE dns_zone_queries_total counter\n");
    for z in rt.zones.all() {
        let n = z.queries.load(std::sync::atomic::Ordering::Relaxed);
        s.push_str(&format!("dns_zone_queries_total{{zone=\"{}\",views=\"{}\"}} {n}\n", z.name, z.views.join(",")));
    }
    s.push_str("# HELP dns_zone_expired Secondary zone expired (1) or not (0)\n# TYPE dns_zone_expired gauge\n");
    for z in rt.zones.all().iter().filter(|z| z.kind == ZoneKind::Secondary) {
        s.push_str(&format!("dns_zone_expired{{zone=\"{}\"}} {}\n", z.name, u8::from(z.is_expired())));
    }
    s.push_str("# HELP dns_zone_last_sync_timestamp_seconds Last successful refresh of a secondary zone\n# TYPE dns_zone_last_sync_timestamp_seconds gauge\n");
    for z in rt.zones.all().iter().filter(|z| z.kind == ZoneKind::Secondary) {
        if let Some(t) = z.status().last_success_unix {
            s.push_str(&format!("dns_zone_last_sync_timestamp_seconds{{zone=\"{}\"}} {t}\n", z.name));
        }
    }
    s
}
