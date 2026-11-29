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
mod handlers;

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::routing::{get, post, put};
use dns_server::ServerHandle;
use tokio::net::TcpListener;
use tokio::sync::watch;

pub use auth::{Auth, Role, hash_token};

/// Shared API state.
pub struct ApiState {
    pub server: Arc<ServerHandle>,
    pub auth: auth::Auth,
}

/// Build the API router.
pub fn router(state: Arc<ApiState>) -> Router {
    use handlers::*;
    let v1 = Router::new()
        .route("/status", get(status))
        .route("/stats", get(stats))
        .route("/zones", get(zones_list).post(zone_create))
        .route("/zones/{zone}", get(zone_show).put(zone_replace).delete(zone_delete))
        .route("/zones/{zone}/records", get(records_list).post(record_add))
        .route("/zones/{zone}/records/{id}", put(record_update).delete(record_delete))
        .route("/zones/{zone}/notify", post(zone_notify))
        .route("/zones/{zone}/sync", post(zone_sync))
        .route("/zones/{zone}/transfers", get(zone_transfers))
        .route("/cache", get(cache_stats).delete(cache_clear))
        .route("/upstreams", get(upstreams_list).post(upstreams_add))
        .route("/policies", get(policies_get).put(policies_put))
        .route("/blocklists", get(blocklists_get).post(blocklists_add))
        .route("/config/reload", post(config_reload))
        .route("/audit", get(audit_tail))
        .route("/query", get(api_query))
        .route("/health", get(health))
        .route("/openapi.json", get(openapi));
    Router::new()
        .nest("/api/v1", v1)
        .route("/healthz", get(health))
        .route("/readyz", get(ready))
        .layer(axum::middleware::from_fn_with_state(Arc::clone(&state), auth::guard))
        .with_state(state)
}

/// Serve the API until shutdown. Returns the bound address.
pub async fn serve_api(state: Arc<ApiState>, addr: SocketAddr, mut shutdown: watch::Receiver<bool>) -> Result<SocketAddr, String> {
    let l = TcpListener::bind(addr).await.map_err(|e| format!("bind API {addr}: {e}"))?;
    let bound = l.local_addr().map_err(|e| e.to_string())?;
    let app = router(state).into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move {
        let _ = axum::serve(l, app)
            .with_graceful_shutdown(async move {
                let _ = shutdown.changed().await;
            })
            .await;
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
        let _ = axum::serve(l, app)
            .with_graceful_shutdown(async move {
                let _ = shutdown.changed().await;
            })
            .await;
    });
    tracing::info!(%bound, "metrics listening");
    Ok(bound)
}
