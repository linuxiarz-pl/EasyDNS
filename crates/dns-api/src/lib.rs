//! REST API (`/api/v1`), health endpoints and the Prometheus `/metrics` listener.
//!
//! * Listens on loopback by default; `api.allowed_clients` is enforced per request.
//! * Bearer tokens with roles `admin` / `read-only`; tokens are configured as references
//!   (`env:`, `file:`) or as `sha256:<hex>` hashes and compared in constant time.
//! * Every state-changing call is audited; record changes support `If-Match` (zone serial ETag).
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]
// Handlers return `Result<_, axum::Response>`; boxing the error would only add noise.
#![allow(clippy::result_large_err)]

mod auth;
mod changes;
mod handlers;
mod resources;
mod tools;

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::routing::{delete, get, post, put};
use dns_server::ServerHandle;
use tokio::net::TcpListener;
use tokio::sync::watch;

pub use auth::{Auth, Role, hash_token};

/// Shared API state.
pub struct ApiState {
    pub server: Arc<ServerHandle>,
    pub auth: auth::Auth,
}

/// Build the API router (TCP: client ACL, rate limit, bearer tokens).
pub fn router(state: Arc<ApiState>) -> Router {
    routes().layer(axum::middleware::from_fn_with_state(Arc::clone(&state), auth::guard)).with_state(state)
}

/// Router for the local control socket: callers are authorised by the socket's file
/// permissions and act as admin; the peer's UID is recorded in the audit log.
#[cfg(unix)]
pub fn unix_router(state: Arc<ApiState>) -> Router {
    routes().layer(axum::middleware::from_fn(auth::guard_unix)).with_state(state)
}

fn routes() -> Router<Arc<ApiState>> {
    use changes::*;
    use handlers::*;
    use resources::*;
    use tools::*;
    let v1 = Router::new()
        .route("/status", get(status))
        .route("/stats", get(stats))
        .route("/zones", get(zones_list).post(zone_create))
        // Full-zone editor accepts substantially larger payloads than Axum's
        // 2 MiB JSON default. Other API mutation routes retain that default.
        .route("/zones/{zone}", get(zone_show).put(zone_replace).delete(zone_delete).layer(DefaultBodyLimit::max(16 << 20)))
        .route("/zones/{zone}/file", get(zone_file))
        .route("/zones/{zone}/settings", put(zone_settings))
        .route("/zones/{zone}/records", get(records_list).post(record_add))
        .route("/zones/{zone}/records/batch", post(records_batch))
        .route("/zones/{zone}/history", get(zone_history))
        .route("/zones/{zone}/check", get(zone_check))
        .route("/records/search", get(records_search))
        .route("/records/replace", post(records_replace))
        .route("/zones/{zone}/dnssec", get(dnssec_get).put(dnssec_put).delete(dnssec_delete))
        .route("/zones/{zone}/dnssec/ds-seen", post(dnssec_ds_seen))
        .route("/zones/{zone}/update-rules", get(update_rules_get).put(update_rules_put))
        .route("/keys", get(keys_list).post(key_create))
        .route("/keys/{name}", delete(key_delete))
        .route("/keys/{name}/rotate", post(key_rotate))
        .route("/dnssec/negative-trust-anchors", get(nta_list))
        .route("/dnssec/negative-trust-anchors/{domain}", put(nta_put).delete(nta_delete))
        .route("/stats/top", get(stats_top))
        .route("/zones/{zone}/restore", post(zone_restore))
        .route("/zones/{zone}/records/{id}", get(record_show).put(record_update).delete(record_delete))
        .route("/zones/{zone}/notify", post(zone_notify))
        .route("/zones/{zone}/sync", post(zone_sync))
        .route("/zones/{zone}/transfers", get(zone_transfers))
        .route("/cache", get(cache_stats).delete(cache_clear))
        .route("/upstreams", get(upstreams_list).post(upstreams_add))
        .route("/upstreams/{id}", put(upstreams_update).delete(upstreams_delete))
        .route("/policies", get(policies_get).put(policies_put))
        .route("/policies/test", post(policy_test))
        .route("/policies/validate", get(policy_validate))
        .route("/policies/effective", get(policy_effective))
        .route("/policies/clients", get(policy_clients_list).post(policy_client_add))
        .route("/policies/clients/{name}", get(policy_client_show).put(policy_client_update).delete(policy_client_delete))
        .route("/policies/allowlist", get(policy_allowlist).post(policy_allowlist_add).delete(policy_allowlist_delete))
        .route("/policies/enable", post(policy_enable))
        .route("/policies/pause", post(policy_pause).delete(policy_resume))
        .route("/policies/disable", post(policy_disable))
        .route("/logging", get(logging_get))
        .route("/logging/resolver-query", get(resolver_log_tail).put(resolver_logging_put))
        .route("/logging/resolver-query/status", get(resolver_log_status))
        .route("/logging/resolver-query/stats", get(resolver_log_status))
        .route("/logging/resolver-query/enable", post(resolver_log_enable))
        .route("/logging/resolver-query/disable", post(resolver_log_disable))
        .route("/logging/resolver-query/reopen", post(resolver_log_reopen))
        .route("/logging/zone-query", get(zone_log_tail).put(zone_logging_put))
        .route("/logging/zone-query/status", get(zone_log_status))
        .route("/logging/zone-query/stats", get(zone_log_status))
        .route("/logging/zone-query/enable", post(zone_log_enable))
        .route("/logging/zone-query/disable", post(zone_log_disable))
        .route("/logging/zone-query/reopen", post(zone_log_reopen))
        .route("/policies/acls/{name}", put(acl_put).delete(acl_delete))
        .route("/policies/views/{name}", put(view_put).delete(view_delete))
        .route("/policies/rate-limit", put(rate_limit_put).delete(rate_limit_delete))
        .route("/blocklists", get(blocklists_get).post(blocklists_add))
        .route("/blocklists/refresh", post(blocklist_refresh_all))
        .route("/blocklists/jobs/{job}", get(blocklist_job))
        .route("/blocklists/{id}", get(blocklist_show).put(blocklist_update).patch(blocklist_patch).delete(blocklist_delete))
        .route("/blocklists/{id}/enable", post(blocklist_enable))
        .route("/blocklists/{id}/disable", post(blocklist_disable))
        .route("/blocklists/{id}/refresh", post(blocklist_refresh))
        .route("/blocklists/{id}/validate", post(blocklist_validate))
        .route("/blocklists/{id}/stats", get(blocklist_stats))
        .route("/blocklists/rules", get(block_rules_list).post(block_rule_add))
        .route("/blocklists/rules/{id}", put(block_rule_update).delete(block_rule_delete))
        .route("/config/check", get(config_check))
        .route("/config/reload", post(config_reload))
        .route("/audit", get(audit_tail))
        .route("/query", get(api_query))
        .route("/health", get(health))
        .route("/openapi.json", get(openapi));
    Router::new().nest("/api/v1", v1).route("/healthz", get(health)).route("/readyz", get(ready))
}

/// Peer credentials of a control-socket connection.
#[cfg(unix)]
#[derive(Clone, Copy, Debug)]
pub struct UnixPeer {
    pub uid: Option<u32>,
    pub pid: Option<i32>,
}

#[cfg(unix)]
impl axum::extract::connect_info::Connected<axum::serve::IncomingStream<'_, tokio::net::UnixListener>> for UnixPeer {
    fn connect_info(stream: axum::serve::IncomingStream<'_, tokio::net::UnixListener>) -> Self {
        match stream.io().peer_cred() {
            Ok(c) => UnixPeer { uid: Some(c.uid()), pid: c.pid() },
            Err(e) => {
                tracing::debug!(error = %e, "cannot obtain control socket peer credentials; request will not be trusted");
                UnixPeer { uid: None, pid: None }
            }
        }
    }
}

/// Serve the API on a UNIX socket until shutdown. A stale socket file left by a crashed
/// server is replaced; a socket another running server answers on is an error.
#[cfg(unix)]
pub async fn serve_unix(state: Arc<ApiState>, path: std::path::PathBuf, mut shutdown: watch::Receiver<bool>) -> Result<(), String> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    if let Ok(meta) = std::fs::symlink_metadata(&path) {
        if !meta.file_type().is_socket() {
            return Err(format!("{}: exists and is not a socket", path.display()));
        }
        if std::os::unix::net::UnixStream::connect(&path).is_ok() {
            return Err(format!("{}: another server is listening on this control socket", path.display()));
        }
        std::fs::remove_file(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let l = tokio::net::UnixListener::bind(&path).map_err(|e| format!("bind control socket {}: {e}", path.display()))?;
    // owner and group may connect (root always can); nobody else
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o660)).map_err(|e| format!("{}: {e}", path.display()))?;
    let app = unix_router(state).into_make_service_with_connect_info::<UnixPeer>();
    let cleanup = path.clone();
    tokio::spawn(async move {
        if let Err(e) = axum::serve(l, app)
            .with_graceful_shutdown(async move {
                let _ = shutdown.changed().await;
            })
            .await
        {
            tracing::error!(path = %cleanup.display(), error = %e, "control socket server stopped with an error");
        }
        if let Err(e) = std::fs::remove_file(&cleanup) {
            if e.kind() != std::io::ErrorKind::NotFound {
                tracing::warn!(path = %cleanup.display(), error = %e, "cannot remove control socket");
            }
        }
    });
    tracing::info!(path = %path.display(), "control socket listening");
    Ok(())
}

/// Serve the API until shutdown. Returns the bound address.
pub async fn serve_api(state: Arc<ApiState>, addr: SocketAddr, mut shutdown: watch::Receiver<bool>) -> Result<SocketAddr, String> {
    let l = TcpListener::bind(addr).await.map_err(|e| format!("bind API {addr}: {e}"))?;
    let bound = l.local_addr().map_err(|e| e.to_string())?;
    let app = router(state).into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move {
        if let Err(e) = axum::serve(l, app)
            .with_graceful_shutdown(async move {
                let _ = shutdown.changed().await;
            })
            .await
        {
            tracing::error!(%bound, error = %e, "REST API server stopped with an error");
        }
    });
    tracing::info!(%bound, "REST API listening");
    Ok(bound)
}

/// Serve `/metrics` (Prometheus text format) until shutdown.
pub async fn serve_metrics(server: Arc<ServerHandle>, addr: SocketAddr, mut shutdown: watch::Receiver<bool>) -> Result<SocketAddr, String> {
    let l = TcpListener::bind(addr).await.map_err(|e| format!("bind metrics {addr}: {e}"))?;
    let bound = l.local_addr().map_err(|e| e.to_string())?;
    let app = Router::new()
        .route(
            "/metrics",
            get(move || {
                let s = Arc::clone(&server);
                async move {
                    let shared = &s.shared;
                    let mut extra = shared.cache.render_metrics();
                    extra.push_str(&handlers::zone_metrics(&shared.rt()));
                    extra.push_str(&shared.packet_cache.render_metrics());
                    let rt = shared.rt();
                    extra.push_str(&format!(
                        "# HELP dns_rrl_dropped_total Responses dropped by response rate limiting\n# TYPE dns_rrl_dropped_total counter\ndns_rrl_dropped_total {}\n\
                         # HELP dns_rrl_slipped_total Responses truncated by response rate limiting\n# TYPE dns_rrl_slipped_total counter\ndns_rrl_slipped_total {}\n",
                        rt.rrl.dropped.load(std::sync::atomic::Ordering::Relaxed),
                        rt.rrl.slipped.load(std::sync::atomic::Ordering::Relaxed)
                    ));
                    if let Some(res) = rt.resolver.as_ref() {
                        use std::sync::atomic::Ordering::Relaxed;
                        shared.metrics.recursion_queries_sent.store(res.queries_sent.load(Relaxed), Relaxed);
                        extra.push_str(&format!(
                            "# HELP dns_resolver_aggressive_answers_total Answers synthesised from validated NSEC/NSEC3 (RFC 8198)\n# TYPE dns_resolver_aggressive_answers_total counter\ndns_resolver_aggressive_answers_total {}\n",
                            res.aggressive.answers.load(Relaxed)
                        ));
                    }
                    ([(axum::http::header::CONTENT_TYPE, "text/plain; version=0.0.4")], shared.metrics.render(&extra))
                }
            }),
        )
        .route("/healthz", get(|| async { "ok\n" }));
    tokio::spawn(async move {
        if let Err(e) = axum::serve(l, app)
            .with_graceful_shutdown(async move {
                let _ = shutdown.changed().await;
            })
            .await
        {
            tracing::error!(%bound, error = %e, "metrics server stopped with an error");
        }
    });
    tracing::info!(%bound, "metrics listening");
    Ok(bound)
}
