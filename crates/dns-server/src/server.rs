//! Server lifecycle: start, hot reload, graceful shutdown.
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use dns_authoritative::{ZoneEntry, ZoneKind};
use dns_cache::Cache;
use dns_config::{Config, Overrides};
use dns_core::proto::dnssec::rdata::DNSSECRData;
use dns_core::proto::rr::RData;
use dns_metrics::Metrics;
use serde::Serialize;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::runtime::{Runtime, Shared};

/// Entry point.
pub struct Server;

/// Bound addresses (useful when binding port 0 in tests).
#[derive(Debug, Clone, Default, Serialize)]
pub struct Bound {
    pub dns: Vec<SocketAddr>,
    pub dot: Vec<SocketAddr>,
    pub doh: Vec<SocketAddr>,
    pub doq: Vec<SocketAddr>,
    pub doh3: Vec<SocketAddr>,
}

/// Running server.
pub struct ServerHandle {
    pub shared: Arc<Shared>,
    pub bound: Bound,
    shutdown_tx: watch::Sender<bool>,
    tasks: std::sync::Mutex<Vec<JoinHandle<()>>>,
    /// Reloads come from the API, SIGHUP and catalog zones: one at a time.
    reloading: std::sync::Mutex<()>,
}

/// What a reload changed.
#[derive(Debug, Clone, Serialize, Default)]
pub struct ReloadReport {
    pub zones: usize,
    pub new_zones: Vec<String>,
    pub restart_required: Vec<String>,
    /// File-backed zones that could not be reloaded and still serve their prior snapshot.
    pub zone_errors: Vec<String>,
}

/// KSK rollover: ask the zone's parental agents whether the successor's DS is published.
async fn check_parent_ds(z: &ZoneEntry) {
    let agents = z.parental_agents();
    if agents.is_empty() {
        return;
    }
    for (tag, want) in z.pending_ds() {
        let RData::DNSSEC(DNSSECRData::DS(want)) = &want.data else { continue };
        for a in &agents {
            let opts = dns_core::client::QueryOptions {
                timeout: Duration::from_secs(3),
                retries: 1,
                recursion_desired: false,
                ..Default::default()
            };
            let ex = match dns_core::client::query(*a, &z.name, dns_core::proto::rr::RecordType::DS, &opts).await {
                Ok(ex) => ex,
                Err(err) => {
                    tracing::debug!(zone = %z.name, key_tag = tag, agent = %a, error = %err,
                        "could not query parental agent for published DNSSEC DS");
                    continue;
                }
            };
            let seen = ex
                .message
                .answers
                .iter()
                .any(|r| matches!(&r.data, RData::DNSSEC(DNSSECRData::DS(d)) if d.key_tag() == tag && d.digest() == want.digest()));
            if seen {
                match z.mark_ds_seen(tag) {
                    Ok(true) => tracing::warn!(zone = %z.name, key_tag = tag, agent = %a, "DS of the new KSK is published at the parent"),
                    Ok(false) => {}
                    Err(e) => tracing::error!(zone = %z.name, error = %e, "cannot record the DS"),
                }
                break;
            }
        }
    }
}

fn spawn_secondary(e: Arc<ZoneEntry>) {
    if e.kind == ZoneKind::Secondary {
        tokio::spawn(dns_authoritative::secondary::run(e, |z| z.send_notifies()));
    }
}

impl Server {
    /// Validate, build and start all listeners and background tasks.
    pub async fn start(cfg: Config, config_path: Option<PathBuf>, overrides: Overrides) -> Result<ServerHandle, String> {
        let cache = Arc::new(Cache::new(&cfg.cache));
        let metrics = Arc::new(Metrics::default());
        let (rt, fresh) = Runtime::build(cfg, Arc::clone(&cache), None)?;
        let cfg = rt.cfg.clone();
        let shared = Arc::new(Shared::new(rt, cache, metrics, config_path, overrides)?);
        let (tx, rx) = watch::channel(false);
        let mut tasks = Vec::new();
        let mut bound = Bound::default();

        let udp_sockets = crate::listener::udp_socket_count(cfg.server.udp_sockets);
        let udp_inflight = Arc::new(tokio::sync::Semaphore::new(cfg.server.max_inflight));
        tracing::info!(udp_sockets, "UDP sockets per listen address");
        for addr in &cfg.server.listen {
            // UDP and TCP share the port number. With port 0 the number comes from the UDP
            // bind; if another process holds it for TCP, try another one.
            let attempts = if addr.port() == 0 && cfg.server.udp && cfg.server.tcp { 32 } else { 1 };
            let mut bound_pair = None;
            for attempt in 1..=attempts {
                let mut port_addr = *addr;
                let mut socks = Vec::new();
                if cfg.server.udp {
                    socks = crate::listener::bind_udp_group(*addr, udp_sockets).map_err(|e| format!("bind UDP {addr}: {e}"))?;
                    if let Some(s) = socks.first() {
                        port_addr = s.local_addr().map_err(|e| e.to_string())?;
                    }
                }
                let tcp = if cfg.server.tcp {
                    match crate::listener::bind_tcp(port_addr) {
                        Ok(l) => Some(l),
                        Err(e) if attempt < attempts && e.kind() == std::io::ErrorKind::AddrInUse => continue,
                        Err(e) => return Err(format!("bind TCP {port_addr}: {e}")),
                    }
                } else {
                    None
                };
                bound_pair = Some((port_addr, socks, tcp));
                break;
            }
            let Some((mut port_addr, socks, tcp)) = bound_pair else { return Err(format!("bind {addr}: no free port")) };
            for sock in socks {
                let (sh, inf) = (Arc::clone(&shared), Arc::clone(&udp_inflight));
                tasks.push(tokio::spawn(crate::listener::serve_udp(sh, Arc::new(sock), inf, rx.clone())));
            }
            if let Some(l) = tcp {
                port_addr = l.local_addr().map_err(|e| e.to_string())?;
                tasks.push(tokio::spawn(crate::listener::serve_tcp(Arc::clone(&shared), l, rx.clone())));
            }
            bound.dns.push(port_addr);
            tracing::info!(%port_addr, "DNS listener started");
        }
        let quic = !cfg.tls.doq_listen.is_empty() || !cfg.tls.doh3_listen.is_empty();
        if !cfg.tls.dot_listen.is_empty() || (!cfg.tls.doh_listen.is_empty() && !cfg.tls.doh_plaintext_behind_proxy) || quic {
            let (Some(c), Some(k)) = (&cfg.tls.cert_file, &cfg.tls.key_file) else {
                return Err("tls.cert_file and tls.key_file are required for DoT/DoH/DoQ/DoH3".into());
            };
            let (c, k) = (cfg.resolve_path(c), cfg.resolve_path(k));
            let certs = crate::tls::CertStore::load(&c, &k)?;
            tasks.push(tokio::spawn(Arc::clone(&certs).watch(Duration::from_secs(60), rx.clone())));
            for addr in &cfg.tls.dot_listen {
                let tls = crate::tls::server_config_with(Arc::clone(&certs), &[b"dot"])?;
                let l = crate::listener::bind_tcp(*addr).map_err(|e| format!("bind DoT {addr}: {e}"))?;
                bound.dot.push(l.local_addr().map_err(|e| e.to_string())?);
                tasks.push(tokio::spawn(crate::tls::serve_dot(Arc::clone(&shared), l, tls, rx.clone())));
            }
            let idle = cfg.server.tcp_idle_timeout;
            for addr in &cfg.tls.doq_listen {
                let ep = crate::quic::bind(*addr, Arc::clone(&certs), crate::quic::ALPN_DOQ, idle)?;
                bound.doq.push(ep.local_addr().map_err(|e| e.to_string())?);
                tracing::info!(%addr, "DoQ listener started");
                tasks.push(tokio::spawn(crate::quic::serve_doq(Arc::clone(&shared), ep, rx.clone())));
            }
            for addr in &cfg.tls.doh3_listen {
                let ep = crate::quic::bind(*addr, Arc::clone(&certs), crate::quic::ALPN_H3, idle)?;
                let local = ep.local_addr().map_err(|e| e.to_string())?;
                if let Ok(v) = hyper::header::HeaderValue::from_str(&format!("h3=\":{}\"; ma=86400", local.port())) {
                    let _ = shared.alt_svc.set(v);
                }
                bound.doh3.push(local);
                tracing::info!(%addr, "DoH3 listener started");
                tasks.push(tokio::spawn(crate::quic::serve_doh3(Arc::clone(&shared), ep, rx.clone())));
            }
            for addr in &cfg.tls.doh_listen {
                if cfg.tls.doh_plaintext_behind_proxy {
                    let l = crate::listener::bind_tcp(*addr).map_err(|e| format!("bind DoH {addr}: {e}"))?;
                    bound.doh.push(l.local_addr().map_err(|e| e.to_string())?);
                    tracing::warn!(%addr, "DoH served WITHOUT TLS (doh_plaintext_behind_proxy)");
                    tasks.push(tokio::spawn(crate::tls::serve_doh(Arc::clone(&shared), l, None, rx.clone())));
                    continue;
                }
                let tls = crate::tls::server_config_with(Arc::clone(&certs), crate::tls::DOH_ALPN)?;
                let l = crate::listener::bind_tcp(*addr).map_err(|e| format!("bind DoH {addr}: {e}"))?;
                bound.doh.push(l.local_addr().map_err(|e| e.to_string())?);
                tasks.push(tokio::spawn(crate::tls::serve_doh(Arc::clone(&shared), l, Some(tls), rx.clone())));
            }
        } else {
            for addr in &cfg.tls.doh_listen {
                let l = crate::listener::bind_tcp(*addr).map_err(|e| format!("bind DoH {addr}: {e}"))?;
                bound.doh.push(l.local_addr().map_err(|e| e.to_string())?);
                tracing::warn!(%addr, "DoH served WITHOUT TLS (doh_plaintext_behind_proxy)");
                tasks.push(tokio::spawn(crate::tls::serve_doh(Arc::clone(&shared), l, None, rx.clone())));
            }
        }
        for e in fresh {
            spawn_secondary(e);
        }
        // Persistent cache: load the snapshot, then write it periodically.
        if cfg.cache.persist && cfg.cache.enabled {
            let sh = Arc::clone(&shared);
            match tokio::task::spawn_blocking(move || crate::persist::load(&sh)).await {
                Ok(Ok(msg)) => tracing::info!("{msg}"),
                Ok(Err(e)) => tracing::warn!(error = %e, "cache snapshot not used"),
                Err(e) => tracing::error!(error = %e, "cache snapshot loading task failed"),
            }
            let shared = Arc::clone(&shared);
            let mut rx = rx.clone();
            tasks.push(tokio::spawn(async move {
                loop {
                    let every = shared.rt().cfg.cache.persist_interval;
                    tokio::select! {
                        _ = tokio::time::sleep(if every.is_zero() { Duration::from_secs(3600) } else { every }) => {}
                        _ = rx.changed() => return,
                    }
                    if every.is_zero() {
                        continue;
                    }
                    let sh = Arc::clone(&shared);
                    match tokio::task::spawn_blocking(move || crate::persist::save(&sh)).await {
                        Ok(Ok(_)) => {}
                        Ok(Err(e)) => tracing::warn!(error = %e, "writing the cache snapshot failed"),
                        Err(e) => tracing::error!(error = %e, "cache snapshot saving task failed"),
                    }
                }
            }));
        }
        // Catalog zones (consumer): turn membership changes into secondary zones.
        {
            let shared = Arc::clone(&shared);
            let mut rx = rx.clone();
            tasks.push(tokio::spawn(async move {
                let mut seen: std::collections::HashMap<String, u32> = std::collections::HashMap::new();
                loop {
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                        _ = rx.changed() => return,
                    }
                    let rt = shared.rt();
                    let mut changed = false;
                    for z in rt.zones.all().iter().filter(|z| z.config.catalog == Some(dns_config::CatalogRole::Consumer)) {
                        let Some(cur) = z.current() else { continue };
                        if seen.get(&z.name.to_ascii()) == Some(&cur.serial()) {
                            continue;
                        }
                        match crate::catalog::update_members(&rt.cfg, &z.name, &cur) {
                            Ok(c) => changed |= c,
                            Err(e) => tracing::error!(catalog = %z.name, error = %e, "catalog zone not used"),
                        }
                        seen.insert(z.name.to_ascii(), cur.serial());
                    }
                    if changed {
                        match Runtime::build((*rt.cfg).clone(), Arc::clone(&shared.cache), Some(&rt)) {
                            Ok((new, fresh)) => {
                                if shared.swap_if_current(&rt, new) {
                                    for e in fresh {
                                        spawn_secondary(e);
                                    }
                                }
                            }
                            Err(e) => tracing::error!(error = %e, "applying catalog changes failed"),
                        }
                    }
                }
            }));
        }
        // Response policy zones: rebuild indexes when a zone's serial changes.
        {
            let shared = Arc::clone(&shared);
            let mut rx = rx.clone();
            tasks.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                        _ = rx.changed() => return,
                    }
                    let rt = shared.rt();
                    if rt.rpz.is_empty() {
                        continue;
                    }
                    let sh = Arc::clone(&shared);
                    let changed = tokio::task::spawn_blocking(move || rt.rpz.refresh()).await.unwrap_or(false);
                    if changed {
                        sh.packet_cache.invalidate();
                    }
                }
            }));
        }
        // Negative trust anchors end by themselves.
        {
            let shared = Arc::clone(&shared);
            let mut rx = rx.clone();
            tasks.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_secs(1)) => shared.refresh_unchecked(),
                        _ = rx.changed() => return,
                    }
                }
            }));
        }
        // Addresses of ANAME targets.
        tasks.push(tokio::spawn(crate::aliases::run(Arc::clone(&shared), rx.clone())));
        // RFC 5011 trust anchor maintenance.
        {
            let shared = Arc::clone(&shared);
            let mut rx = rx.clone();
            tasks.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_secs(30)) => {}
                        _ = rx.changed() => return,
                    }
                    crate::trust_anchors::tick(&shared).await;
                    tokio::select! {
                        _ = tokio::time::sleep(crate::trust_anchors::TICK) => {}
                        _ = rx.changed() => return,
                    }
                }
            }));
        }
        // Built-in block list scheduler (checks every minute which lists are due).
        {
            let shared = Arc::clone(&shared);
            let mut rx = rx.clone();
            tasks.push(tokio::spawn(async move {
                loop {
                    let scheduled = {
                        let rt = shared.rt();
                        rt.cfg.policy.blocklists.iter().any(|l| crate::blocklists::interval_of(&rt.cfg, l).is_some())
                    };
                    if scheduled {
                        crate::blocklists::tick(&shared).await;
                    }
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_secs(60)) => {}
                        _ = rx.changed() => return,
                    }
                }
            }));
        }
        // DNSSEC re-signing (hourly check).
        {
            let shared = Arc::clone(&shared);
            let mut rx = rx.clone();
            tasks.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_secs(3600)) => {}
                        _ = rx.changed() => return,
                    }
                    for z in shared.rt().zones.all() {
                        check_parent_ds(z).await;
                        match z.resign_if_needed() {
                            Ok(true) => z.send_notifies(),
                            Ok(false) => {}
                            Err(e) => tracing::error!(zone = %z.name, error = %e, "re-signing failed"),
                        }
                    }
                }
            }));
        }
        // Hosts files: re-read when they change (modification time / size).
        {
            let shared = Arc::clone(&shared);
            let mut rx = rx.clone();
            tasks.push(tokio::spawn(async move {
                loop {
                    let rt = shared.rt();
                    let interval = rt.cfg.hosts.reload_interval;
                    let active = rt.hosts.enabled() && !interval.is_zero();
                    drop(rt);
                    tokio::select! {
                        _ = tokio::time::sleep(if active { interval } else { Duration::from_secs(5) }) => {}
                        _ = rx.changed() => return,
                    }
                    if !active {
                        continue;
                    }
                    let rt = shared.rt();
                    let changed = tokio::task::spawn_blocking(move || rt.hosts.refresh(false)).await.unwrap_or(false);
                    if changed {
                        // cached answers may contain the old addresses
                        shared.packet_cache.invalidate();
                    }
                }
            }));
        }
        // Upstream health checks.
        {
            let shared = Arc::clone(&shared);
            let mut rx = rx.clone();
            tasks.push(tokio::spawn(async move {
                loop {
                    let interval = shared.rt().cfg.upstreams.health_check_interval.unwrap_or(Duration::from_secs(30));
                    tokio::select! {
                        _ = tokio::time::sleep(interval) => {}
                        _ = rx.changed() => return,
                    }
                    let rt = shared.rt();
                    if let Some(p) = &rt.router.default_pool {
                        p.health_check().await;
                    }
                    for r in &rt.router.rules {
                        r.pool.health_check().await;
                    }
                    for v in rt.router.views.values() {
                        if let Some((p, _)) = &v.pool {
                            p.health_check().await;
                        }
                        for r in &v.rules {
                            r.pool.health_check().await;
                        }
                    }
                }
            }));
        }
        Ok(ServerHandle { shared, bound, shutdown_tx: tx, tasks: std::sync::Mutex::new(tasks), reloading: std::sync::Mutex::new(()) })
    }
}

impl ServerHandle {
    /// Re-read the configuration file and atomically switch to it. On error the
    /// running configuration stays active (rollback).
    pub fn reload(&self) -> Result<ReloadReport, String> {
        let path = self.shared.config_path.clone().ok_or("server was started without a config file")?;
        let cfg = Config::load_with(&path, &self.shared.overrides).map_err(|e| e.to_string())?;
        self.reload_with(cfg)
    }

    /// Apply an already-loaded configuration.
    pub fn reload_with(&self, cfg: Config) -> Result<ReloadReport, String> {
        let _one = self.reloading.lock().unwrap_or_else(|e| e.into_inner());
        let old = self.shared.rt();
        let mut report = ReloadReport::default();
        if cfg.server.listen != old.cfg.server.listen || cfg.server.udp != old.cfg.server.udp || cfg.server.tcp != old.cfg.server.tcp {
            report.restart_required.push("server.listen/udp/tcp".into());
        }
        if cfg.server.udp_sockets != old.cfg.server.udp_sockets || cfg.server.max_inflight != old.cfg.server.max_inflight {
            report.restart_required.push("server.udp_sockets/max_inflight".into());
        }
        // which proxies are believed is looked up for every request
        let tls = |c: &Config| {
            let t = dns_config::TlsConfig { doh_trusted_proxies: Vec::new(), doh_client_header: Default::default(), ..c.tls.clone() };
            serde_json::to_string(&t).ok()
        };
        if tls(&cfg) != tls(&old.cfg) {
            report.restart_required.push("tls".into());
        }
        if cfg.api.listen != old.cfg.api.listen || cfg.metrics.listen != old.cfg.metrics.listen {
            report.restart_required.push("api.listen/metrics.listen".into());
        }
        if cfg.api.tcp != old.cfg.api.tcp || cfg.control_socket_path() != old.cfg.control_socket_path() {
            report.restart_required.push("api.tcp/api.socket".into());
        }
        if cfg.cache.persist != old.cfg.cache.persist {
            report.restart_required.push("cache.persist".into());
        }
        if cfg.cache.max_entries != old.cfg.cache.max_entries
            || cfg.cache.answer_entries != old.cfg.cache.answer_entries
            || cfg.cache.answer_max_age != old.cfg.cache.answer_max_age
        {
            report.restart_required.push("cache.max_entries/answer_entries/answer_max_age".into());
        }
        let (rt, fresh) = Runtime::build(cfg, Arc::clone(&self.shared.cache), Some(&old))?;
        report.zones = rt.zones.all().len();
        report.new_zones = fresh.iter().map(|e| e.name.to_string()).collect();
        report.zone_errors = rt.zone_reload_errors.clone();
        // Reconfigure both independent streams; keep the old resolver stream
        // if the new zone writer cannot open its file.
        let previous_query = self.shared.resolver_query_log.config();
        self.shared.resolver_query_log.configure(crate::runtime::resolver_query_config(&rt.cfg))?;
        if let Err(e) = self.shared.zone_query_log.configure(crate::runtime::zone_query_config(&rt.cfg)) {
            self.shared.resolver_query_log.configure(previous_query)
                .map_err(|rollback| format!("zone logger: {e}; resolver rollback failed: {rollback}"))?;
            return Err(format!("zone logger: {e}"));
        }
        for e in fresh {
            spawn_secondary(e);
        }
        self.shared.swap(rt);
        for r in &report.restart_required {
            tracing::warn!(setting = %r, "changed setting requires a restart to take effect");
        }
        for zone_error in &report.zone_errors {
            tracing::warn!(error = %zone_error, "zone kept its previous version; reload partially applied");
        }
        tracing::info!(zones = report.zones, failed_zones = report.zone_errors.len(), "configuration reload finished");
        Ok(report)
    }

    /// Stop listeners, wait for in-flight work (bounded), stop secondary tasks.
    pub async fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        for z in self.shared.rt().zones.all() {
            z.shutdown.store(true, std::sync::atomic::Ordering::Release);
            z.refresh_trigger.notify_one();
        }
        let tasks: Vec<JoinHandle<()>> = std::mem::take(&mut *self.tasks.lock().unwrap_or_else(|e| e.into_inner()));
        for task in tasks {
            match tokio::time::timeout(Duration::from_secs(5), task).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => tracing::error!(error = %e, "server listener task failed during shutdown"),
                Err(e) => tracing::warn!(error = %e, "timed out waiting for server listener during shutdown"),
            }
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let persist = {
            let c = &self.shared.rt().cfg.cache;
            c.persist && c.enabled
        };
        if persist {
            let sh = Arc::clone(&self.shared);
            match tokio::task::spawn_blocking(move || crate::persist::save(&sh)).await {
                Ok(Ok(n)) => tracing::info!(entries = n, "cache snapshot written"),
                Ok(Err(e)) => tracing::warn!(error = %e, "writing the cache snapshot failed"),
                Err(e) => tracing::error!(error = %e, "cache snapshot shutdown task failed"),
            }
        }
        while self.shared.metrics.inflight.load(std::sync::atomic::Ordering::Relaxed) > 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let mut logging = self.shared.resolver_query_log.config();
        logging.enabled = false;
        if let Err(e) = self.shared.resolver_query_log.configure(logging) { tracing::warn!(error = %e, "query log shutdown failed"); }
        let mut zone_logging = self.shared.zone_query_log.config();
        zone_logging.enabled = false;
        if let Err(e) = self.shared.zone_query_log.configure(zone_logging) { tracing::warn!(error = %e, "zone query log shutdown failed"); }
    }

    /// Shutdown signal receiver (for auxiliary services such as the API).
    pub fn shutdown_signal(&self) -> watch::Receiver<bool> {
        self.shutdown_tx.subscribe()
    }
}
