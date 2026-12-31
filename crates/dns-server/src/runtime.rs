//! Process-wide shared state and the hot-reloadable runtime snapshot.
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Instant;

use dns_authoritative::{ZoneEntry, ZoneStore};
use dns_cache::Cache;
use dns_config::{Config, Overrides};
use dns_core::tsig::KeyRing;
use dns_metrics::Metrics;
use dns_policy::{Acl, BlockPolicy, RateLimiter, SuffixSet, Views};

use crate::audit::AuditLog;
use crate::query_log::QueryLog;
use crate::router::{RECURSION_NS, Router};

/// Everything derived from one configuration version. Swapped atomically on reload;
/// in-flight queries keep using the snapshot they started with.
pub struct Runtime {
    pub cfg: Arc<Config>,
    pub zones: Arc<ZoneStore>,
    /// Primary files rejected during the most recent reload, not just log entries.
    pub zone_reload_errors: Vec<String>,
    pub ring: KeyRing,
    /// Server cookies; `None` = off.
    pub cookies: Option<dns_core::cookie::ServerCookies>,
    pub recursion_acl: Acl,
    pub views: Views,
    pub ratelimit: RateLimiter,
    /// Response rate limiting (RRL) of UDP answers.
    pub rrl: dns_policy::ResponseLimiter,
    /// Response policy zones.
    pub rpz: crate::rpz::RpzSet,
    pub policy: BlockPolicy,
    pub local_only: SuffixSet,
    pub router: Router,
    pub resolver: Option<Arc<dns_recursive::Resolver>>,
    /// Hosts files (`hosts:`), answered before local zones.
    pub hosts: crate::hosts::HostsStore,
    pub dns64: crate::dns64::Dns64,
    /// Proxies whose word about the client's address counts (DoH).
    pub doh_proxies: Acl,
}

impl Runtime {
    /// Build a runtime. Returns it together with newly created zone entries
    /// (secondary tasks must be spawned for them).
    pub fn build(cfg: Config, cache: Arc<Cache>, previous: Option<&Runtime>) -> Result<(Self, Vec<Arc<ZoneEntry>>), String> {
        let errors: Vec<String> = cfg.validate().into_iter().filter(|i| i.is_error()).map(|i| i.to_string()).collect();
        if !errors.is_empty() {
            return Err(errors.join("\n"));
        }
        let mut cfg = cfg;
        crate::catalog::prepare(&mut cfg)?;
        let ring = cfg.key_ring()?;
        let resolver = if cfg.recursion.enabled {
            let hints = dns_recursive::hints::load(cfg.recursion.root_hints.as_ref().map(|p| cfg.resolve_path(p)).as_deref())?;
            let mut r = dns_recursive::Resolver::new(
                dns_recursive::Settings::from_config(&cfg.recursion),
                hints,
                Arc::clone(&cache),
                RECURSION_NS,
            )?;
            if let (true, Some(p)) = (cfg.recursion.dnssec_validation, &cfg.recursion.trust_anchors) {
                let path = cfg.resolve_path(p);
                let recs =
                    dns_core::zonefile::parse_file(&path, &dns_core::proto::rr::Name::root()).map_err(|e| format!("trust anchors: {e}"))?;
                r.set_trust_anchors(&recs)?;
            }
            if cfg.recursion.dnssec_validation && cfg.recursion.rfc5011 {
                if let Some(v) = r.validator() {
                    // managed (RFC 5011) keys replace the configured/built-in DNSKEY anchors
                    let mut m = crate::trust_anchors::load(&cfg)?;
                    crate::trust_anchors::apply(&mut m, v);
                }
            }
            r.set_negative_trust_anchors(crate::router::negative_trust_anchors(&cfg)?);
            Some(Arc::new(r))
        } else {
            None
        };
        let mut local = dns_policy::default_local_only();
        for s in &cfg.recursion.local_only_suffixes {
            local.push(dns_core::names::parse_lower(s).map_err(|e| e.to_string())?);
        }
        // Names served by forward rules are explicitly routed, never "local-only".
        let fwd: Vec<_> = cfg.forward_zones.iter().filter_map(|f| dns_core::names::parse_lower(&f.domain).ok()).collect();
        local.retain(|l| !fwd.iter().any(|f| l.zone_of(f) || f.zone_of(l)));
        let router = Router::build(&cfg, Arc::clone(&cache), resolver.clone())?;
        let views = Views::from_config(&cfg)?;
        let ratelimit = RateLimiter::from_config(&cfg)?;
        let policy = BlockPolicy::from_config(&cfg)?;
        let recursion_acl = Acl(cfg.expand_acl(&cfg.recursion.allowed_clients)?);
        let cfg = Arc::new(cfg);
        let hosts = crate::hosts::HostsStore::build(Arc::clone(&cfg))?;
        let rrl = dns_policy::ResponseLimiter::from_config(&cfg)?;
        for r in &cfg.policy.rpz {
            let n = dns_core::names::parse_lower(&r.zone).map_err(|e| format!("rpz {}: {e}", r.zone))?;
            if !cfg.zones.iter().any(|z| dns_core::names::parse_lower(&z.name).is_ok_and(|zn| zn == n)) {
                return Err(format!("policy.rpz: {} is not a configured zone", r.zone));
            }
            if r.policy == dns_config::RpzPolicy::Cname && r.cname_target.is_none() {
                return Err(format!("policy.rpz {}: policy cname needs cname_target", r.zone));
            }
        }
        let cookies = if cfg.server.cookies.enabled {
            let mut secrets = cfg.cookie_secrets().map_err(|e| format!("server.cookies: {e}"))?;
            if secrets.is_empty() {
                // the same for the whole life of the process, reloads included
                static RANDOM: std::sync::OnceLock<dns_core::cookie::Secret> = std::sync::OnceLock::new();
                secrets.push(*RANDOM.get_or_init(dns_core::cookie::Secret::random));
            }
            Some(dns_core::cookie::ServerCookies::new(secrets))
        } else {
            None
        };
        dns_core::cookie::set_client(cfg.server.cookies.upstream);
        // Zones last: building the store has side effects (stopping removed secondaries).
        let (zones, fresh, zone_reload_errors) = ZoneStore::build(&cfg, &ring, previous.map(|p| p.zones.as_ref()))?;
        let rpz = crate::rpz::RpzSet::build(&cfg.policy.rpz, &zones)?;
        let rt = Runtime {
            hosts,
            dns64: crate::dns64::Dns64::build(&cfg)?,
            doh_proxies: Acl(cfg.expand_acl(&cfg.tls.doh_trusted_proxies)?),
            recursion_acl,
            views,
            ratelimit,
            rrl,
            rpz,
            policy,
            local_only: SuffixSet::new(local),
            router,
            resolver,
            zones: Arc::new(zones),
            zone_reload_errors,
            ring,
            cookies,
            cfg,
        };
        Ok((rt, fresh))
    }
}

impl Runtime {
    /// Everything about a client that can change the answer to the same query:
    /// view, recursion permission, block-list exemption, client-restricted forward rules
    /// and stream vs UDP transport. Clients with equal profiles get identical answers.
    pub fn client_profile(&self, ip: std::net::IpAddr, stream: bool) -> u64 {
        use std::hash::{BuildHasher, Hash, Hasher};
        let ip = dns_policy::canonical_ip(ip);
        let mut h = foldhash::quality::FixedState::default().build_hasher();
        self.views.classify(ip).hash(&mut h);
        self.recursion_acl.contains(ip).hash(&mut h);
        self.policy.exempt.contains(ip).hash(&mut h);
        self.policy.client_group(ip).hash(&mut h);
        if !self.rpz.is_empty() {
            self.rpz.client_key(ip).hash(&mut h);
        }
        for r in self.router.rules.iter().filter(|r| !r.clients.is_empty()) {
            r.clients.contains(ip).hash(&mut h);
        }
        if !self.dns64.is_empty() {
            self.dns64.index(ip).hash(&mut h);
        }
        stream.hash(&mut h);
        h.finish()
    }
}

/// State shared for the lifetime of the process.
pub struct Shared {
    pub metrics: Arc<Metrics>,
    pub cache: Arc<Cache>,
    runtime: RwLock<Arc<Runtime>>,
    pub config_path: Option<PathBuf>,
    pub overrides: Overrides,
    pub started: Instant,
    pub audit: AuditLog,
    pub resolver_query_log: QueryLog,
    pub zone_query_log: QueryLog,
    pub version: &'static str,
    /// Encoded answers for repeated queries (see `packet_cache`).
    pub packet_cache: crate::packet_cache::PacketCache,
    /// Most asked names and clients of the last hour.
    pub top: crate::top::Top,
    /// Block lists are not applied until this Unix time; 0 = not paused. Not stored, so
    /// blocking is on again after a restart.
    paused_until: std::sync::atomic::AtomicU64,
    /// Negative trust anchors in force when last looked at (see `refresh_unchecked`).
    unchecked: std::sync::Mutex<Vec<dns_core::proto::rr::Name>>,
    /// `Alt-Svc` advertised by DoH (HTTP/1.1, HTTP/2) when a DoH3 listener exists.
    /// Set once the DoH3 listener is bound (its real port).
    pub alt_svc: std::sync::OnceLock<hyper::header::HeaderValue>,
}

impl Shared {
    pub fn new(rt: Runtime, cache: Arc<Cache>, metrics: Arc<Metrics>, config_path: Option<PathBuf>, overrides: Overrides) -> Result<Self, String> {
        let audit_path = if rt.cfg.logging.audit_path.is_absolute() {
            rt.cfg.logging.audit_path.clone()
        } else {
            rt.cfg.data_dir().join(&rt.cfg.logging.audit_path)
        };
        let audit = AuditLog::new(Some(audit_path));
        let resolver_query_log = QueryLog::new(resolver_query_config(&rt.cfg), rt.cfg.data_dir())?;
        let zone_query_log = QueryLog::new(zone_query_config(&rt.cfg), rt.cfg.data_dir())?;
        let packet_cache = crate::packet_cache::PacketCache::with_zone_generation(
            rt.cfg.cache.answer_entries,
            rt.cfg.cache.answer_max_age,
            rt.zones.generation_counter(),
        );
        Ok(Self {
            resolver_query_log,
            zone_query_log,
            alt_svc: std::sync::OnceLock::new(),
            packet_cache,
            top: crate::top::Top::default(),
            paused_until: std::sync::atomic::AtomicU64::new(0),
            unchecked: std::sync::Mutex::new(unchecked_now(&rt)),
            metrics,
            cache,
            runtime: RwLock::new(Arc::new(rt)),
            config_path,
            overrides,
            started: Instant::now(),
            audit,
            version: env!("CARGO_PKG_VERSION"),
        })
    }

    /// Current runtime snapshot.
    pub fn rt(&self) -> Arc<Runtime> {
        self.runtime.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Authoritative answers and their packet-cache hits always use the zone stream.
    #[inline]
    pub fn authoritative_log(&self) -> &QueryLog {
        &self.zone_query_log
    }

    /// Settings that ask for less to be kept apply to what is kept already.
    fn forget_top(&self, old: &Config, new: &Config) {
        let full = |c: &Config| !c.logging.resolver_query.anonymize_clients;
        if !new.logging.top_queries || full(old) && !full(new) {
            self.top.clear();
        }
    }

    /// When a negative trust anchor came or went (its time may also simply be over), forget
    /// what was answered for that domain under the other rule.
    pub fn refresh_unchecked(&self) {
        let now = unchecked_now(&self.rt());
        let mut before = self.unchecked.lock().unwrap_or_else(|e| e.into_inner());
        if *before == now {
            return;
        }
        for n in before.iter().filter(|n| !now.contains(n)).chain(now.iter().filter(|n| !before.contains(n))) {
            let removed = self.cache.clear_domain(n);
            tracing::info!(domain = %n, unchecked = now.contains(n), removed, "negative trust anchor changed");
        }
        *before = now;
        self.packet_cache.invalidate();
    }

    /// Until when block lists are not applied (Unix time), if they are paused now.
    pub fn blocking_paused_until(&self) -> Option<u64> {
        let until = self.paused_until.load(std::sync::atomic::Ordering::Relaxed);
        (until != 0 && until > unix_now()).then_some(until)
    }

    /// Stop applying block lists until `until` (Unix time); 0 applies them again now.
    pub fn pause_blocking(self: &Arc<Self>, until: u64) {
        self.paused_until.store(until, std::sync::atomic::Ordering::Relaxed);
        self.packet_cache.invalidate();
        if until == 0 {
            return;
        }
        // Answers cached during the pause must not outlive it.
        let shared = Arc::downgrade(self);
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(until.saturating_sub(unix_now()))).await;
            while unix_now() < until {
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
            if let Some(s) = shared.upgrade()
                && s.paused_until.compare_exchange(until, 0, std::sync::atomic::Ordering::Relaxed, std::sync::atomic::Ordering::Relaxed).is_ok()
            {
                s.packet_cache.invalidate();
                tracing::info!("the pause of block lists is over");
            }
        });
    }

    /// Replace the runtime only if `expected` is still the current one.
    pub(crate) fn swap_if_current(&self, expected: &Arc<Runtime>, rt: Runtime) -> bool {
        let mut g = self.runtime.write().unwrap_or_else(|e| e.into_inner());
        if !Arc::ptr_eq(&g, expected) {
            return false;
        }
        self.forget_top(&g.cfg, &rt.cfg);
        *g = Arc::new(rt);
        drop(g);
        self.refresh_unchecked();
        self.packet_cache.invalidate();
        true
    }

    pub(crate) fn swap(&self, rt: Runtime) {
        let mut g = self.runtime.write().unwrap_or_else(|e| e.into_inner());
        self.forget_top(&g.cfg, &rt.cfg);
        *g = Arc::new(rt);
        drop(g);
        self.refresh_unchecked();
        // policies, views, ACLs or forwarders may have changed
        self.packet_cache.invalidate();
    }
}

fn unchecked_now(rt: &Runtime) -> Vec<dns_core::proto::rr::Name> {
    let now = unix_now();
    rt.router.unchecked.iter().filter(|(_, until)| until.is_none_or(|u| now < u)).map(|(n, _)| n.clone()).collect()
}

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs()
}

/// Resolver and authoritative logging are always disjoint, including while idle.
pub fn resolver_query_config(cfg: &Config) -> dns_config::QueryLoggingConfig {
    cfg.logging.resolver_query.clone()
}

pub fn zone_query_config(cfg: &Config) -> dns_config::QueryLoggingConfig {
    cfg.logging.zone_query.clone()
}

#[cfg(test)]
mod query_log_defaults_tests {
    use super::*;

    #[test]
    fn both_streams_are_idle_by_default() {
        let cfg = Config::default();
        let resolver = resolver_query_config(&cfg);
        let zone = zone_query_config(&cfg);
        assert!(!resolver.enabled && !zone.enabled);
        assert_eq!(resolver.path, PathBuf::from("resolver-query.log"));
        assert_eq!(zone.path, PathBuf::from("zone-query.log"));
        assert!(!resolver.include.allowed && !resolver.include.blocked && !resolver.include.cached && !resolver.include.errors);
        assert!(zone.include.allowed && zone.include.cached && zone.include.errors);
        assert!(cfg.validate().iter().all(|i| !i.is_error()));
    }

    #[test]
    fn rejects_same_file_when_both_loggers_are_active() {
        let mut cfg = Config::default();
        cfg.logging.resolver_query.enabled = true;
        cfg.logging.resolver_query.include.allowed = true;
        cfg.logging.zone_query.enabled = true;
        cfg.logging.zone_query.path = cfg.logging.resolver_query.path.clone();
        assert!(cfg.validate().iter().any(|i| i.path == "logging.zone_query.path" && i.is_error()));
    }
}
