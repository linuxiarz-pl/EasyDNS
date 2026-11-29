//! Policies applied before resolution:
//! * [`Acl`] - address match lists,
//! * [`Views`] - split-horizon client classification,
//! * [`RateLimiter`] - per-client token buckets with a global ceiling,
//! * [`BlockPolicy`] - allow/block lists with exact, suffix, wildcard and (bounded) regex rules.
//!
//! Processing order (documented in docs/hybrid.md): rate limit -> ACL/view ->
//! hosts files -> local zones -> allowlist -> blocklist -> resolution.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use dns_config::{BlockAction, Config};
use dns_core::proto::rr::{LowerName, Name, RecordType};
use ipnet::IpNet;

/// Normalise v4-mapped v6 addresses.
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

/// An address match list.
#[derive(Debug, Clone, Default)]
pub struct Acl(pub Vec<IpNet>);

impl Acl {
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = canonical_ip(ip);
        self.0.iter().any(|n| n.contains(&ip))
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Split-horizon views: first matching view wins.
#[derive(Debug, Clone, Default)]
pub struct Views(Vec<(String, Acl)>);

impl Views {
    pub fn from_config(cfg: &Config) -> Result<Self, String> {
        let mut v = Vec::new();
        for view in &cfg.resolution.views {
            v.push((view.name.clone(), Acl(cfg.expand_acl(&view.clients)?)));
        }
        Ok(Self(v))
    }
    pub fn classify(&self, ip: IpAddr) -> Option<&str> {
        self.0.iter().find(|(_, acl)| acl.contains(ip)).map(|(n, _)| n.as_str())
    }
}

/// Result of a rate-limit check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateDecision {
    Allow,
    /// Send a truncated (TC=1) empty response so legitimate clients retry over TCP.
    Slip,
    Drop,
}

struct Bucket {
    tokens: f64,
    last: Instant,
    limited: u32,
}

/// Independently locked shards of the per-client bucket table (power of two).
const RL_SHARDS: usize = 16;

type BucketShard = Mutex<HashMap<IpAddr, Bucket>>;

/// Token-bucket limiter per client prefix (IPv4 /32, IPv6 /56) plus a global limit.
///
/// Hot-path cost: the global limit is a lock-free GCRA on one atomic, and client
/// buckets live in [`RL_SHARDS`] independently locked maps chosen by prefix hash, so
/// concurrent queries from different clients rarely touch the same lock.
pub struct RateLimiter {
    enabled: bool,
    rate: f64,
    burst: f64,
    slip: u32,
    exempt: Acl,
    shards: Box<[BucketShard]>,
    hasher: RandomState,
    /// Max tracked prefixes per shard (memory bound: ~80 bytes each).
    max_per_shard: usize,
    /// GCRA state: theoretical arrival time in ns since `epoch`.
    global_tat: AtomicU64,
    /// ns between global tokens, and the allowed burst (1 s worth of tokens) in ns.
    global_interval: u64,
    global_tolerance: u64,
    epoch: Instant,
}

fn prefix_key(ip: IpAddr) -> IpAddr {
    match canonical_ip(ip) {
        IpAddr::V6(v6) => {
            let mut o = v6.octets();
            for b in o.iter_mut().skip(7) {
                *b = 0;
            }
            IpAddr::V6(o.into())
        }
        v4 => v4,
    }
}

/// Total number of client prefixes tracked across all shards.
const MAX_TRACKED: usize = 100_000;

impl RateLimiter {
    fn build(enabled: bool, rate: f64, burst: f64, slip: u32, exempt: Acl, global_qps: u32) -> Self {
        // global_qps == 0 disables the global limit
        let interval = if global_qps == 0 { 0 } else { 1_000_000_000 / u64::from(global_qps) };
        Self {
            enabled,
            rate,
            burst,
            slip,
            exempt,
            shards: (0..RL_SHARDS).map(|_| Mutex::new(HashMap::new())).collect(),
            hasher: RandomState::new(),
            max_per_shard: MAX_TRACKED / RL_SHARDS,
            global_tat: AtomicU64::new(0),
            global_interval: interval,
            global_tolerance: interval.saturating_mul(u64::from(global_qps.max(1)).saturating_sub(1)),
            epoch: Instant::now(),
        }
    }

    pub fn from_config(cfg: &Config) -> Result<Self, String> {
        let r = &cfg.rate_limit;
        let exempt = Acl(cfg.expand_acl(&r.exempt_clients)?);
        Ok(Self::build(r.enabled, f64::from(r.per_client_qps.max(1)), f64::from(r.burst.max(1)), r.slip, exempt, r.global_qps))
    }

    pub fn disabled() -> Self {
        Self::build(false, 1.0, 1.0, 0, Acl::default(), 0)
    }

    /// Global limit (GCRA, equivalent to a token bucket holding one second of tokens).
    fn global_allow(&self, now: Instant) -> bool {
        if self.global_interval == 0 {
            return true;
        }
        let now_ns = now.duration_since(self.epoch).as_nanos() as u64;
        let mut tat = self.global_tat.load(Ordering::Relaxed);
        loop {
            let t = tat.max(now_ns);
            if t - now_ns > self.global_tolerance {
                return false;
            }
            match self.global_tat.compare_exchange_weak(tat, t + self.global_interval, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => return true,
                Err(cur) => tat = cur,
            }
        }
    }

    pub fn check(&self, ip: IpAddr) -> RateDecision {
        if !self.enabled || self.exempt.contains(ip) {
            return RateDecision::Allow;
        }
        let now = Instant::now();
        if !self.global_allow(now) {
            return RateDecision::Drop;
        }
        let key = prefix_key(ip);
        let shard = &self.shards[(self.hasher.hash_one(key) as usize) & (RL_SHARDS - 1)];
        let mut map = shard.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= self.max_per_shard && !map.contains_key(&key) {
            // Evict idle buckets (full buckets carry no state worth keeping).
            let (rate, burst) = (self.rate, self.burst);
            map.retain(|_, b| b.tokens + now.duration_since(b.last).as_secs_f64() * rate < burst);
            if map.len() >= self.max_per_shard {
                map.clear();
            }
        }
        let b = map.entry(key).or_insert(Bucket { tokens: self.burst, last: now, limited: 0 });
        let el = now.duration_since(b.last).as_secs_f64();
        b.tokens = (b.tokens + el * self.rate).min(self.burst);
        b.last = now;
        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            RateDecision::Allow
        } else {
            b.limited = b.limited.wrapping_add(1);
            if self.slip > 0 && b.limited.is_multiple_of(self.slip) { RateDecision::Slip } else { RateDecision::Drop }
        }
    }
}

/// Response rate limiting (BIND-style RRL) on encoded UDP responses.
///
/// Each (client prefix, response class, key name, query type) has a token bucket of one
/// second of responses; limited responses still consume tokens down to `-window` seconds
/// worth, so a flood keeps being limited until it has stopped for a while. Every
/// `slip`-th limited response is replaced by a truncated (TC=1) reply.
pub struct ResponseLimiter {
    enabled: bool,
    rates: [f64; 5],
    window: f64,
    slip: u32,
    v4: u8,
    v6: u8,
    exempt: Acl,
    shards: Box<[Mutex<HashMap<u64, Bucket>>]>,
    hasher: RandomState,
    pub dropped: AtomicU64,
    pub slipped: AtomicU64,
}

/// What to do with a response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RrlAction {
    Send,
    Truncate,
    Drop,
}

fn mask_ip(ip: IpAddr, v4: u8, v6: u8) -> IpAddr {
    match canonical_ip(ip) {
        IpAddr::V4(a) => {
            let bits = u32::from(a) & (!0u32).checked_shl(32 - u32::from(v4.min(32))).unwrap_or(0);
            IpAddr::V4(bits.into())
        }
        IpAddr::V6(a) => {
            let bits = u128::from(a) & (!0u128).checked_shl(128 - u32::from(v6.min(128))).unwrap_or(0);
            IpAddr::V6(bits.into())
        }
    }
}

impl ResponseLimiter {
    pub fn from_config(cfg: &Config) -> Result<Self, String> {
        let r = &cfg.rate_limit.responses;
        let base = f64::from(r.responses_per_second.max(1));
        let or = |v: u32| if v == 0 { base } else { f64::from(v) };
        Ok(Self {
            enabled: r.enabled,
            // Answer, NxDomain, NoData, Referral, Error
            rates: [base, or(r.nxdomains_per_second), or(r.nodata_per_second), or(r.referrals_per_second), or(r.errors_per_second)],
            window: f64::from(r.window.max(1)),
            slip: r.slip,
            v4: r.ipv4_prefix_length,
            v6: r.ipv6_prefix_length,
            exempt: Acl(cfg.expand_acl(&r.exempt_clients)?),
            shards: (0..RL_SHARDS).map(|_| Mutex::new(HashMap::new())).collect(),
            hasher: RandomState::new(),
            dropped: AtomicU64::new(0),
            slipped: AtomicU64::new(0),
        })
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// Decide for one encoded UDP response to `client`.
    pub fn check(&self, client: IpAddr, response: &[u8]) -> RrlAction {
        if !self.enabled || self.exempt.contains(client) {
            return RrlAction::Send;
        }
        let Some((class, name, qtype)) = dns_core::wire::rrl_info(response) else { return RrlAction::Send };
        let ci = class as usize;
        let key = self.hasher.hash_one((mask_ip(client, self.v4, self.v6), ci, name, qtype));
        let rate = self.rates[ci];
        let now = Instant::now();
        let shard = &self.shards[(key as usize) & (RL_SHARDS - 1)];
        let mut map = shard.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= MAX_TRACKED / RL_SHARDS && !map.contains_key(&key) {
            map.retain(|_, b| now.duration_since(b.last).as_secs_f64() < self.window);
            if map.len() >= MAX_TRACKED / RL_SHARDS {
                map.clear();
            }
        }
        let b = map.entry(key).or_insert(Bucket { tokens: rate, last: now, limited: 0 });
        b.tokens = (b.tokens + now.duration_since(b.last).as_secs_f64() * rate).min(rate);
        b.last = now;
        b.tokens = (b.tokens - 1.0).max(-rate * self.window);
        if b.tokens >= 0.0 {
            return RrlAction::Send;
        }
        b.limited = b.limited.wrapping_add(1);
        if self.slip > 0 && b.limited.is_multiple_of(self.slip) {
            self.slipped.fetch_add(1, Ordering::Relaxed);
            RrlAction::Truncate
        } else {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            RrlAction::Drop
        }
    }
}

/// Bit mask of block lists (bit i = list i); at most [`MAX_LISTS`] lists.
type ListMask = u64;
/// Most block lists that can be enabled at once (one bit each in a rule's mask).
pub const MAX_LISTS: usize = 64;

#[derive(Debug, Default)]
struct RuleSet {
    exact: HashMap<LowerName, ListMask>,
    suffix: HashMap<LowerName, ListMask>,
    regex: Vec<(regex::Regex, ListMask)>,
}

/// Maximum compiled regex size (resource limit).
const REGEX_SIZE_LIMIT: usize = 1 << 16;

impl RuleSet {
    /// Add a rule. Syntax: `example.com` (exact + subdomains), `=example.com` (exact only),
    /// `*.example.com` (subdomains only), `/regex/`, hosts-file lines (`0.0.0.0 example.com`).
    fn add(&mut self, line: &str, mask: ListMask) -> Result<(), String> {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('!') {
            return Ok(());
        }
        let mut parts = line.split_whitespace();
        let first = parts.next().unwrap_or("");
        let rule = if first.parse::<IpAddr>().is_ok() {
            match parts.next() {
                Some(h) if h != "localhost" && h != "localhost.localdomain" && h != "0.0.0.0" => h,
                _ => return Ok(()),
            }
        } else {
            first
        };
        if let Some(re) = rule.strip_prefix('/').and_then(|r| r.strip_suffix('/')) {
            if let Some(e) = self.regex.iter_mut().find(|(r, _)| r.as_str() == re) {
                e.1 |= mask;
                return Ok(());
            }
            let compiled = regex::RegexBuilder::new(re)
                .size_limit(REGEX_SIZE_LIMIT)
                .case_insensitive(true)
                .build()
                .map_err(|e| format!("invalid regex '{re}': {e}"))?;
            self.regex.push((compiled, mask));
        } else if let Some(exact) = rule.strip_prefix('=') {
            *self.exact.entry(dns_core::names::parse_lower(exact).map_err(|e| e.to_string())?).or_default() |= mask;
        } else if let Some(sub) = rule.strip_prefix("*.") {
            // subdomains only: store as suffix on the child level marker
            let n = dns_core::names::parse_name(sub).map_err(|e| e.to_string())?;
            let w = Name::from_ascii("*").and_then(|w| w.append_domain(&n)).map_err(|e| e.to_string())?;
            *self.suffix.entry(LowerName::new(&w)).or_default() |= mask;
        } else {
            *self.suffix.entry(dns_core::names::parse_lower(rule).map_err(|e| e.to_string())?).or_default() |= mask;
        }
        Ok(())
    }

    /// First rule matching `name` whose lists intersect `allowed`: (matching lists, rule).
    fn lookup(&self, name: &Name, allowed: ListMask) -> Option<(ListMask, String)> {
        let l = LowerName::new(name);
        if let Some(m) = self.exact.get(&l).map(|m| m & allowed).filter(|m| *m != 0) {
            return Some((m, l.to_string()));
        }
        for (i, anc) in dns_core::names::ancestors(name).enumerate() {
            if anc.is_root() {
                break;
            }
            let la = LowerName::new(&anc);
            if let Some(m) = self.suffix.get(&la).map(|m| m & allowed).filter(|m| *m != 0) {
                return Some((m, la.to_string()));
            }
            if i > 0
                && let Ok(w) = Name::from_ascii("*").and_then(|w| w.append_domain(&anc))
                && let Some(m) = self.suffix.get(&LowerName::new(&w)).map(|m| m & allowed).filter(|m| *m != 0)
            {
                return Some((m, format!("*.{la}")));
            }
        }
        if !self.regex.is_empty() {
            let s = l.to_string();
            let s = s.trim_end_matches('.');
            for (re, m) in &self.regex {
                if m & allowed != 0 && re.is_match(s) {
                    return Some((m & allowed, format!("/{}/", re.as_str())));
                }
            }
        }
        None
    }

    fn len(&self) -> usize {
        self.exact.len() + self.suffix.len() + self.regex.len()
    }
}

/// Why a name was blocked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockMatch {
    pub list: String,
    pub rule: String,
    pub category: Option<String>,
    /// Action to apply (client policy override or the global action).
    pub action: BlockAction,
}

#[derive(Debug, Clone)]
struct ListMeta {
    name: String,
    category: Option<String>,
    /// Query types this list blocks (empty = all).
    types: Vec<RecordType>,
}

#[derive(Debug)]
struct ClientPolicy {
    name: String,
    clients: Acl,
    lists: ListMask,
    block_types: Vec<RecordType>,
    action: Option<BlockAction>,
    exempt: bool,
}

fn parse_types(v: &[String], what: &str) -> Result<Vec<RecordType>, String> {
    v.iter().map(|t| t.to_ascii_uppercase().parse::<RecordType>().map_err(|_| format!("{what}: unknown record type '{t}'"))).collect()
}

/// Allow/block policy.
#[derive(Debug, Default)]
pub struct BlockPolicy {
    block: RuleSet,
    allow: RuleSet,
    lists: Vec<ListMeta>,
    clients: Vec<ClientPolicy>,
    block_types: Vec<RecordType>,
    pub action: BlockAction,
    pub v4: Option<std::net::Ipv4Addr>,
    pub v6: Option<std::net::Ipv6Addr>,
    pub ttl: u32,
    pub exempt: Acl,
    pub log: bool,
}

impl BlockPolicy {
    /// Load lists from configuration. Remote lists are read from their cached copy in
    /// `<data_dir>/blocklists/<name>.txt` (downloaded by `easydns blocklists update`).
    pub fn from_config(cfg: &Config) -> Result<Self, String> {
        let p = &cfg.policy;
        let mut bp = BlockPolicy {
            action: p.block_action,
            v4: Some(p.block_address_v4),
            v6: Some(p.block_address_v6),
            ttl: p.block_ttl,
            exempt: Acl(cfg.expand_acl(&p.exempt_clients)?),
            log: p.log_blocked,
            block_types: parse_types(&p.block_types, "policy.block_types")?,
            ..Default::default()
        };
        for a in &p.allowlist {
            bp.allow.add(a, 1)?;
        }
        let enabled: Vec<_> = p.blocklists.iter().filter(|l| l.enabled).collect();
        if enabled.len() > MAX_LISTS {
            return Err(format!("at most {MAX_LISTS} block lists can be enabled ({} are)", enabled.len()));
        }
        for list in enabled {
            let idx = bp.lists.len();
            bp.lists.push(ListMeta {
                name: list.name.clone(),
                category: list.category.clone(),
                types: parse_types(&list.types, &format!("blocklist {}", list.name))?,
            });
            let path = match (&list.file, &list.url) {
                (Some(f), _) => cfg.resolve_path(f),
                (None, Some(_)) => cfg.data_dir().join("blocklists").join(format!("{}.txt", list.name)),
                (None, None) => continue,
            };
            if !path.is_file() && list.url.is_some() {
                tracing::warn!(list = %list.name, "remote blocklist not downloaded yet; run `easydns blocklists update`");
                continue;
            }
            bp.load_file(&path, 1 << idx).map_err(|e| format!("blocklist {}: {e}", list.name))?;
        }
        for c in &p.client_policies {
            let mut lists: ListMask = 0;
            for name in &c.blocklists {
                let i = bp
                    .lists
                    .iter()
                    .position(|l| &l.name == name)
                    .ok_or_else(|| format!("client policy {}: unknown block list {name}", c.name))?;
                lists |= 1 << i;
            }
            bp.clients.push(ClientPolicy {
                name: c.name.clone(),
                clients: Acl(cfg.expand_acl(&c.clients)?),
                lists: if c.blocklists.is_empty() { ListMask::MAX } else { lists },
                block_types: parse_types(&c.block_types, &format!("client policy {}", c.name))?,
                action: c.action,
                exempt: c.exempt,
            });
        }
        Ok(bp)
    }

    fn load_file(&mut self, path: &Path, mask: ListMask) -> Result<(), String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut bad = 0usize;
        for line in text.lines() {
            if self.block.add(line, mask).is_err() {
                bad += 1;
            }
        }
        if bad > 0 {
            tracing::warn!(file = %path.display(), skipped = bad, "ignored invalid blocklist lines");
        }
        Ok(())
    }

    /// Add a single block rule at runtime (API).
    pub fn add_rule(&mut self, list: &str, rule: &str) -> Result<(), String> {
        let idx = match self.lists.iter().position(|l| l.name == list) {
            Some(i) => i,
            None if self.lists.len() < MAX_LISTS => {
                self.lists.push(ListMeta { name: list.to_string(), category: None, types: Vec::new() });
                self.lists.len() - 1
            }
            None => return Err(format!("at most {MAX_LISTS} block lists")),
        };
        self.block.add(rule, 1 << idx)
    }

    pub fn rule_count(&self) -> usize {
        self.block.len()
    }
    pub fn list_names(&self) -> Vec<String> {
        self.lists.iter().map(|l| l.name.clone()).collect()
    }

    /// Index of the client policy that applies to `client` (also part of the
    /// encoded-answer cache key: answers differ between client groups).
    pub fn client_group(&self, client: IpAddr) -> Option<usize> {
        self.clients.iter().position(|c| c.clients.contains(client))
    }

    /// Check a query for `client`; `None` = not blocked.
    pub fn check(&self, name: &Name, qtype: RecordType, client: IpAddr) -> Option<BlockMatch> {
        if self.exempt.contains(client) {
            return None;
        }
        let group = self.client_group(client).map(|i| &self.clients[i]);
        if group.is_some_and(|g| g.exempt) {
            return None;
        }
        let action = group.and_then(|g| g.action).unwrap_or(self.action);
        if self.block_types.contains(&qtype) || group.is_some_and(|g| g.block_types.contains(&qtype)) {
            let list = group.map(|g| format!("types:{}", g.name)).unwrap_or_else(|| "types".into());
            return Some(BlockMatch { list, rule: qtype.to_string(), category: None, action });
        }
        if self.block.len() == 0 || self.allow.lookup(name, ListMask::MAX).is_some() {
            return None;
        }
        // lists applying to this client and this query type
        let mut allowed = group.map_or(ListMask::MAX, |g| g.lists);
        for (i, l) in self.lists.iter().enumerate() {
            if !l.types.is_empty() && !l.types.contains(&qtype) {
                allowed &= !(1 << i);
            }
        }
        if allowed == 0 {
            return None;
        }
        let (mask, rule) = self.block.lookup(name, allowed)?;
        let l = self.lists.get(mask.trailing_zeros() as usize).cloned();
        Some(BlockMatch {
            list: l.as_ref().map(|l| l.name.clone()).unwrap_or_default(),
            rule,
            category: l.and_then(|l| l.category),
            action,
        })
    }
}

/// Names that must never be sent to the Internet (RFC 6761, RFC 6303, RFC 8375, RFC 6762).
pub fn default_local_only() -> Vec<LowerName> {
    let mut v = vec![
        "localhost.",
        "invalid.",
        "test.",
        "local.",
        "home.arpa.",
        "onion.",
        "10.in-addr.arpa.",
        "168.192.in-addr.arpa.",
        "127.in-addr.arpa.",
        "254.169.in-addr.arpa.",
        "0.in-addr.arpa.",
        "d.f.ip6.arpa.",
        "8.e.f.ip6.arpa.",
        "9.e.f.ip6.arpa.",
        "a.e.f.ip6.arpa.",
        "b.e.f.ip6.arpa.",
        "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa.",
    ]
    .into_iter()
    .filter_map(|s| dns_core::names::parse_lower(s).ok())
    .collect::<Vec<_>>();
    for i in 16..32 {
        if let Ok(n) = dns_core::names::parse_lower(&format!("{i}.172.in-addr.arpa.")) {
            v.push(n);
        }
    }
    v
}

/// Suffix matcher for local-only names.
#[derive(Debug, Clone, Default)]
pub struct SuffixSet(HashSet<LowerName>);

impl SuffixSet {
    pub fn new(items: impl IntoIterator<Item = LowerName>) -> Self {
        Self(items.into_iter().collect())
    }
    pub fn matches(&self, name: &Name) -> bool {
        dns_core::names::ancestors(name).take_while(|a| !a.is_root()).any(|a| self.0.contains(&LowerName::new(&a)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(s: &str) -> Name {
        Name::from_ascii(s).unwrap()
    }

    #[test]
    fn rules() {
        let mut r = RuleSet::default();
        for l in
            ["ads.example", "=only.example", "*.sub.example", "0.0.0.0 tracker.example # comment", "/^bad[0-9]+\\.example$/", "# x", ""]
        {
            r.add(l, 1).unwrap();
        }
        assert!(r.lookup(&n("ads.example."), ListMask::MAX).is_some());
        assert!(r.lookup(&n("x.ads.example."), ListMask::MAX).is_some());
        assert!(r.lookup(&n("only.example."), ListMask::MAX).is_some());
        assert!(r.lookup(&n("x.only.example."), ListMask::MAX).is_none());
        assert!(r.lookup(&n("sub.example."), ListMask::MAX).is_none());
        assert!(r.lookup(&n("a.sub.example."), ListMask::MAX).is_some());
        assert!(r.lookup(&n("TRACKER.example."), ListMask::MAX).is_some());
        assert!(r.lookup(&n("bad42.example."), ListMask::MAX).is_some());
        assert!(r.lookup(&n("good.example."), ListMask::MAX).is_none());
        assert!(r.add("/(a+)+$/", 1).is_ok()); // regex crate guarantees linear time
        assert!(r.add("/(/", 1).is_err());
    }

    #[test]
    fn client_policies_and_types() {
        let dir = std::env::temp_dir().join(format!("edns-pol-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("ads.txt"), "ads.example\nshared.example\n").unwrap();
        std::fs::write(dir.join("adult.txt"), "adult.example\nshared.example\n").unwrap();
        std::fs::write(dir.join("v6.txt"), "nov6.example\n").unwrap();
        let yaml = format!(
            r#"
policy:
  block_types: [ANY]
  blocklists:
    - {{ name: ads, file: "{d}/ads.txt" }}
    - {{ name: adult, file: "{d}/adult.txt", category: adult }}
    - {{ name: v6, file: "{d}/v6.txt", types: [AAAA] }}
  client_policies:
    - {{ name: kids, clients: ["192.168.50.0/24"], blocklists: [ads, adult], block_types: [HINFO], action: nodata }}
    - {{ name: admin, clients: ["10.9.9.9/32"], exempt: true }}
    - {{ name: servers, clients: ["10.0.0.0/8"], blocklists: [ads] }}
"#,
            d = dir.display()
        );
        let cfg = Config::from_str_any(&yaml, "t").unwrap();
        let p = BlockPolicy::from_config(&cfg).unwrap();
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let (kid, srv, other) = (ip("192.168.50.7"), ip("10.1.2.3"), ip("203.0.113.9"));
        // servers only get the ads list; adult is not applied to them
        assert!(p.check(&n("adult.example."), RecordType::A, srv).is_none());
        assert_eq!(p.check(&n("adult.example."), RecordType::A, kid).unwrap().action, BlockAction::Nodata);
        assert_eq!(p.check(&n("adult.example."), RecordType::A, other).unwrap().category.as_deref(), Some("adult"));
        // a name on two lists matches for a client that only has one of them
        assert_eq!(p.check(&n("shared.example."), RecordType::A, srv).unwrap().list, "ads");
        // per-type lists and blocked types
        assert!(p.check(&n("nov6.example."), RecordType::A, other).is_none());
        assert!(p.check(&n("nov6.example."), RecordType::AAAA, other).is_some());
        assert!(p.check(&n("nov6.example."), RecordType::AAAA, kid).is_none(), "kids do not have list v6");
        assert_eq!(p.check(&n("anything.example."), RecordType::ANY, other).unwrap().list, "types");
        assert!(p.check(&n("anything.example."), RecordType::HINFO, kid).is_some());
        assert!(p.check(&n("anything.example."), RecordType::HINFO, other).is_none());
        // exempt group; different groups give different cache profiles
        assert!(p.check(&n("ads.example."), RecordType::A, ip("10.9.9.9")).is_none());
        assert_ne!(p.client_group(kid), p.client_group(srv));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn allow_overrides_block() {
        let mut p = BlockPolicy::default();
        p.add_rule("ads", "ads.example").unwrap();
        p.allow.add("good.ads.example", 1).unwrap();
        let c: IpAddr = "192.0.2.1".parse().unwrap();
        assert!(p.check(&n("x.ads.example."), RecordType::A, c).is_some());
        assert!(p.check(&n("good.ads.example."), RecordType::A, c).is_none());
    }

    #[test]
    fn rate_limit() {
        let cfg = Config::from_str_any("rate_limit: { per_client_qps: 1, burst: 3, slip: 2, exempt_clients: [] }", "t").unwrap();
        let rl = RateLimiter::from_config(&cfg).unwrap();
        let ip: IpAddr = "198.51.100.7".parse().unwrap();
        let d: Vec<_> = (0..6).map(|_| rl.check(ip)).collect();
        assert_eq!(&d[..3], &[RateDecision::Allow; 3]);
        assert!(d[3..].contains(&RateDecision::Slip));
        assert!(d[3..].contains(&RateDecision::Drop));
        // a different client is unaffected
        assert_eq!(rl.check("198.51.100.8".parse().unwrap()), RateDecision::Allow);
        // IPv6 clients in the same /56 share a bucket
        let a: IpAddr = "2001:db8:0:1::1".parse().unwrap();
        let b: IpAddr = "2001:db8:0:2::1".parse().unwrap();
        assert_eq!(prefix_key(a), prefix_key(b));
    }

    #[test]
    fn global_limit_and_bounded_tracking() {
        let cfg = Config::from_str_any("rate_limit: { per_client_qps: 1000, burst: 1000, global_qps: 50 }", "t").unwrap();
        let rl = RateLimiter::from_config(&cfg).unwrap();
        // one second of global tokens, spread over many clients, then drops
        let allowed = (0..200u32).filter(|i| rl.check(IpAddr::from([10, 0, (i >> 8) as u8, *i as u8])) == RateDecision::Allow).count();
        assert!((49..=51).contains(&allowed), "allowed {allowed}");
        // tracking table stays bounded under a flood of distinct sources
        let cfg = Config::from_str_any("rate_limit: { per_client_qps: 1, burst: 1, global_qps: 1000000000 }", "t").unwrap();
        let rl = RateLimiter::from_config(&cfg).unwrap();
        for i in 0..300_000u32 {
            rl.check(IpAddr::from(i.to_be_bytes()));
        }
        let tracked: usize = rl.shards.iter().map(|s| s.lock().unwrap().len()).sum();
        assert!(tracked <= MAX_TRACKED, "tracked {tracked}");
    }

    #[test]
    fn local_only_and_views() {
        let s = SuffixSet::new(default_local_only());
        assert!(s.matches(&n("printer.local.")));
        assert!(s.matches(&n("1.1.168.192.in-addr.arpa.")));
        assert!(s.matches(&n("5.20.172.in-addr.arpa.")));
        assert!(!s.matches(&n("example.com.")));
        assert!(!s.matches(&n("5.15.172.in-addr.arpa.")));
        let cfg =
            Config::from_str_any("resolution: { views: [ {name: lan, clients: [\"10.0.0.0/8\"]}, {name: world, clients: [any]} ] }", "t")
                .unwrap();
        let v = Views::from_config(&cfg).unwrap();
        assert_eq!(v.classify("10.1.2.3".parse().unwrap()), Some("lan"));
        assert_eq!(v.classify("::ffff:10.1.2.3".parse().unwrap()), Some("lan"));
        assert_eq!(v.classify("8.8.8.8".parse().unwrap()), Some("world"));
    }
}
