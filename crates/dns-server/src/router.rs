//! Resolution routing for names that are not served from local zones.
use std::fmt::Write as _;
use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use dns_cache::{Cache, Key};
use dns_config::{Config, DefaultResolution};
use dns_core::answer::{Answer, Source};
use dns_core::ede::Ede;
use dns_core::proto::op::ResponseCode;
use dns_core::proto::rr::{LowerName, Name, RecordType};
use dns_forwarder::Pool;
use dns_policy::Acl;
use dns_recursive::Resolver;

use crate::coalesce::{Coalescer, FlightKey};

/// A conditional forwarding rule.
pub struct ForwardRule {
    pub suffix: LowerName,
    pub clients: Acl,
    pub pool: Arc<Pool>,
    pub cache_ns: u16,
    pub fallback_recursion: bool,
}

/// Resolution settings of one view (`resolution.views[]`).
pub struct ViewRoutes {
    pub recursion: Option<bool>,
    pub rules: Vec<ForwardRule>,
    pub default: Option<DefaultResolution>,
    pub pool: Option<(Arc<Pool>, u16)>,
}

pub struct Router {
    pub rules: Vec<ForwardRule>,
    pub views: std::collections::HashMap<String, ViewRoutes>,
    pub default: DefaultResolution,
    pub default_pool: Option<Arc<Pool>>,
    pub default_ns: u16,
    pub resolver: Option<Arc<Resolver>>,
    pub cache: Arc<Cache>,
    /// Identical concurrent cache misses share one upstream/recursive resolution.
    pub flights: Coalescer,
    /// Negative trust anchors: upstream resolvers are asked not to check these names either.
    pub unchecked: Vec<(Name, Option<u64>)>,
}

/// Cache namespace derived from the route definition (stable across reloads).
fn ns_for(parts: &[&str]) -> u16 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    parts.hash(&mut h);
    (h.finish() as u16) | 0x8000 // never collides with the recursion namespace 0
}

/// Domains whose DNSSEC is not checked, from the file and from the API.
pub fn negative_trust_anchors(cfg: &Config) -> Result<Vec<(Name, Option<u64>)>, String> {
    let r = &cfg.recursion;
    let listed = r.negative_trust_anchors.iter().map(|d| (d, None));
    let timed = r.api_negative_trust_anchors.iter().map(|n| (&n.domain, n.until));
    listed.chain(timed).map(|(d, u)| Ok((dns_core::names::parse_name(d).map_err(|e| format!("negative trust anchor {d}: {e}"))?, u))).collect()
}

/// Recursion cache namespace.
pub const RECURSION_NS: u16 = 0;

impl Router {
    pub fn build(cfg: &Config, cache: Arc<Cache>, resolver: Option<Arc<Resolver>>) -> Result<Self, String> {
        let timeout = cfg.upstreams.timeout.unwrap_or(Duration::from_secs(2));
        let ca = match &cfg.upstreams.tls_ca_file {
            Some(p) => {
                let p = cfg.resolve_path(p);
                Some(std::fs::read(&p).map_err(|e| format!("upstreams.tls_ca_file {}: {e}", p.display()))?)
            }
            None => None,
        };
        let build_rules = |zones: &[dns_config::ForwardZoneConfig], view: &str| -> Result<Vec<ForwardRule>, String> {
            let mut rules = Vec::new();
            for f in zones {
                let suffix = dns_core::names::parse_lower(&f.domain).map_err(|e| e.to_string())?;
                let pool = Arc::new(Pool::with_tls_roots(&f.domain, &f.upstreams, f.strategy, timeout, ca.as_deref())?);
                let mut parts: Vec<&str> = vec![view, f.domain.as_str()];
                parts.extend(f.upstreams.iter().map(String::as_str));
                rules.push(ForwardRule {
                    suffix,
                    clients: Acl(cfg.expand_acl(&f.clients)?),
                    pool,
                    cache_ns: ns_for(&parts),
                    fallback_recursion: f.fallback_recursion,
                });
            }
            // Most specific suffix first.
            rules.sort_by_key(|r| std::cmp::Reverse(r.suffix.num_labels()));
            Ok(rules)
        };
        let rules = build_rules(&cfg.forward_zones, "")?;
        let mut views = std::collections::HashMap::new();
        for v in &cfg.resolution.views {
            let pool = if v.upstreams.is_empty() {
                None
            } else {
                let mut parts: Vec<&str> = vec!["view", v.name.as_str()];
                parts.extend(v.upstreams.iter().map(String::as_str));
                let p = Pool::with_tls_roots(&format!("view {}", v.name), &v.upstreams, cfg.upstreams.strategy, timeout, ca.as_deref())?;
                Some((Arc::new(p), ns_for(&parts)))
            };
            views.insert(
                v.name.clone(),
                ViewRoutes { recursion: v.recursion, rules: build_rules(&v.forward_zones, &v.name)?, default: v.resolution, pool },
            );
        }
        let default_pool = if cfg.upstreams.servers.is_empty() {
            None
        } else {
            Some(Arc::new(Pool::with_tls_roots("default", &cfg.upstreams.servers, cfg.upstreams.strategy, timeout, ca.as_deref())?))
        };
        let parts: Vec<&str> = cfg.upstreams.servers.iter().map(String::as_str).collect();
        Ok(Self {
            rules,
            views,
            default: cfg.resolution.default,
            default_pool,
            default_ns: ns_for(&parts),
            resolver,
            cache,
            flights: Coalescer::default(),
            unchecked: negative_trust_anchors(cfg)?,
        })
    }

    fn rule_for(&self, name: &Name, client: IpAddr) -> Option<&ForwardRule> {
        let l = LowerName::new(name);
        self.rules.iter().find(|r| r.suffix.zone_of(&l) && (r.clients.is_empty() || r.clients.contains(client)))
    }

    async fn forward(&self, pool: &Arc<Pool>, ns: u16, name: &Name, qtype: RecordType, dnssec_ok: bool, cd: bool) -> Answer {
        let key = Key { ns, name: LowerName::new(name), rtype: qtype, dnssec: dnssec_ok };
        if let Some(a) = self.cache.get(&key) {
            if self.cache.prefetch_due(&key) {
                // popular entry about to expire: refresh it in the background
                let (pool, cache, name) = (Arc::clone(pool), Arc::clone(&self.cache), name.clone());
                tokio::spawn(async move {
                    let _ = forward_fetch(&pool, &cache, key, &name, qtype, dnssec_ok, cd, false).await;
                });
            }
            return a;
        }
        let flight = FlightKey { ns, name: key.name.clone(), rtype: qtype, dnssec_ok, cd };
        self.flights.run(flight, || forward_fetch(pool, &self.cache, key, name, qtype, dnssec_ok, cd, true)).await
    }

    async fn recurse(&self, name: &Name, qtype: RecordType) -> Answer {
        match &self.resolver {
            Some(r) => {
                let flight = FlightKey { ns: RECURSION_NS, name: LowerName::new(name), rtype: qtype, dnssec_ok: false, cd: false };
                let a = self.flights.run(flight, || r.resolve(name, qtype)).await;
                if a.source == Source::Cache && r.prefetch_due(name, qtype) {
                    let (r, name) = (Arc::clone(r), name.clone());
                    tokio::spawn(async move { r.refresh(&name, qtype).await });
                }
                if a.rcode == ResponseCode::ServFail {
                    let key = Key { ns: RECURSION_NS, name: LowerName::new(name), rtype: qtype, dnssec: false };
                    if let Some(s) = self.cache.get_stale(&key) {
                        return s;
                    }
                }
                a
            }
            None => Answer::servfail(Source::Recursive, "recursion is not enabled"),
        }
    }
}

/// Query a forwarder pool and cache the answer. `stale_on_error`: answer from stale
/// cache data (or SERVFAIL) when the pool fails; a background prefetch passes `false`
/// and simply keeps the existing entry.
#[allow(clippy::too_many_arguments)]
async fn forward_fetch(
    pool: &Pool,
    cache: &Cache,
    key: Key,
    name: &Name,
    qtype: RecordType,
    dnssec_ok: bool,
    cd: bool,
    stale_on_error: bool,
) -> Answer {
    {
        match pool.query(name, qtype, dnssec_ok, cd).await {
            Ok(f) => {
                let m = f.message;
                let mut a = Answer::new(m.metadata.response_code, Source::Forward);
                a.answers = m.answers;
                a.authority = m
                    .authorities
                    .into_iter()
                    .filter(|r| r.record_type() == RecordType::SOA || (dnssec_ok && r.record_type() != RecordType::NS))
                    .collect();
                if m.metadata.authentic_data {
                    a.security = dns_core::answer::Security::Secure;
                }
                a.ede = f.ede;
                let mut note = String::with_capacity(96);
                let _ = write!(note, "upstream {} ({}, {} ms)", f.upstream, f.reason, f.elapsed.as_millis());
                a.note = Some(note);
                cache.insert_answer(key, &a);
                a
            }
            Err(e) => match if stale_on_error { cache.get_stale(&key) } else { None } {
                Some(a) => a,
                None => {
                    let mut a = Answer::servfail(Source::Forward, e.message);
                    // the address of the upstream is not for clients
                    a.ede = Some(e.ede.unwrap_or_else(|| Ede::new(dns_core::ede::NETWORK_ERROR, "no upstream resolver gave an answer")));
                    a
                }
            },
        }
    }
}

impl Router {
    /// Resolve a name for a client that is allowed to use resolution; `view` selects the
    /// view's own forwarding rules, forwarders and default.
    pub async fn resolve(&self, name: &Name, qtype: RecordType, client: IpAddr, view: Option<&str>, dnssec_ok: bool, cd: bool) -> Answer {
        let vr = view.and_then(|v| self.views.get(v));
        let l = LowerName::new(name);
        let cd = cd || !self.unchecked.is_empty() && dns_recursive::validator::excluded_by(&self.unchecked, name, dns_core::tsig::now()).is_some();
        let view_rule =
            vr.and_then(|vr| vr.rules.iter().find(|r| r.suffix.zone_of(&l) && (r.clients.is_empty() || r.clients.contains(client))));
        if let Some(rule) = view_rule.or_else(|| self.rule_for(name, client)) {
            let a = self.forward(&rule.pool, rule.cache_ns, name, qtype, dnssec_ok, cd).await;
            if a.rcode == ResponseCode::ServFail && rule.fallback_recursion && self.resolver.is_some() {
                return self.recurse(name, qtype).await;
            }
            return a;
        }
        let default = vr.and_then(|v| v.default).unwrap_or(self.default);
        let pool = match vr.and_then(|v| v.pool.as_ref()) {
            Some((p, ns)) => Some((p, *ns)),
            None => self.default_pool.as_ref().map(|p| (p, self.default_ns)),
        };
        match default {
            DefaultResolution::Recursive => self.recurse(name, qtype).await,
            DefaultResolution::Forward => match pool {
                Some((p, ns)) => self.forward(p, ns, name, qtype, dnssec_ok, cd).await,
                None => Answer::servfail(Source::Forward, "no upstreams configured"),
            },
            DefaultResolution::ForwardThenRecursive => {
                let a = match pool {
                    Some((p, ns)) => self.forward(p, ns, name, qtype, dnssec_ok, cd).await,
                    None => Answer::servfail(Source::Forward, "no upstreams configured"),
                };
                if a.rcode == ResponseCode::ServFail { self.recurse(name, qtype).await } else { a }
            }
            DefaultResolution::Refuse => Answer::new(ResponseCode::Refused, Source::Refused),
        }
    }

    /// `true` when any resolution path exists.
    pub fn can_resolve(&self) -> bool {
        !self.rules.is_empty() || self.default != DefaultResolution::Refuse
    }

    /// Whether a client of `view` (whose global permission is `acl_ok`) may resolve.
    pub fn may_resolve(&self, view: Option<&str>, acl_ok: bool) -> bool {
        let vr = view.and_then(|v| self.views.get(v));
        let allowed = vr.and_then(|v| v.recursion).unwrap_or(acl_ok);
        if !allowed {
            return false;
        }
        let default = vr.and_then(|v| v.default).unwrap_or(self.default);
        !self.rules.is_empty() || vr.is_some_and(|v| !v.rules.is_empty()) || default != DefaultResolution::Refuse
    }
}
