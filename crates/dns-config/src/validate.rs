//! Offline validation with precise locations.
use std::collections::HashSet;
use std::fmt;

use crate::{Config, DefaultResolution, Mode, ZoneType, upstream::UpstreamAddr};

/// Error loading a configuration file.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("{file}: {message}")]
    Io { file: String, message: String },
    #[error("{file}{}: {message}", line.map(|l| format!(":{l}")).unwrap_or_default())]
    Parse { file: String, line: Option<usize>, message: String },
    #[error("environment variable {var}: {message}")]
    Env { var: String, message: String },
    #[error("configuration is invalid ({0} error(s))")]
    Invalid(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Error,
    Warning,
}

/// A single validation finding, e.g. `zones[1].primaries: ...`.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ValidationIssue {
    pub severity: Severity,
    pub path: String,
    pub message: String,
}

impl fmt::Display for ValidationIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
        };
        write!(f, "{s}: {}: {}", self.path, self.message)
    }
}

impl ValidationIssue {
    pub fn is_error(&self) -> bool {
        self.severity == Severity::Error
    }
}

struct V(Vec<ValidationIssue>);

impl V {
    fn err(&mut self, path: impl Into<String>, msg: impl Into<String>) {
        self.0.push(ValidationIssue { severity: Severity::Error, path: path.into(), message: msg.into() });
    }
    fn warn(&mut self, path: impl Into<String>, msg: impl Into<String>) {
        self.0.push(ValidationIssue { severity: Severity::Warning, path: path.into(), message: msg.into() });
    }
}

fn is_open(nets: &[ipnet::IpNet]) -> bool {
    nets.iter().any(|n| n.prefix_len() == 0)
}

pub(crate) fn validate(c: &Config) -> Vec<ValidationIssue> {
    let mut v = V(Vec::new());

    // Two simultaneously active loggers must never append to one file. This
    // would mix streams and break cursor pagination / rotation semantics.
    {
        let zone = &c.logging.zone_query;
        let resolver = &c.logging.resolver_query;
        let resolver_active = resolver.enabled
            && (resolver.include.allowed || resolver.include.blocked || resolver.include.cached
                || resolver.include.errors);
        let zone_active = zone.enabled
            && (zone.include.allowed || zone.include.blocked || zone.include.cached || zone.include.errors);
        if resolver_active && zone_active {
            let data_dir = c.data_dir();
            let absolute = |p: &std::path::Path| {
                let full = if p.is_absolute() { p.to_path_buf() } else { data_dir.join(p) };
                std::fs::canonicalize(&full).unwrap_or(full)
            };
            if absolute(&resolver.path) == absolute(&zone.path) {
                v.err("logging.zone_query.path", "zone and resolver query logs must use different files");
            }
        }
    }

    // server
    if !c.server.udp && !c.server.tcp {
        v.err("server", "at least one of udp/tcp must be enabled");
    }
    if c.server.listen.is_empty() {
        v.err("server.listen", "no listen addresses");
    }
    if c.server.max_udp_payload < 512 {
        v.err("server.max_udp_payload", "must be >= 512");
    }
    if c.server.max_udp_payload > 4096 {
        v.warn("server.max_udp_payload", "values above 1232 risk IP fragmentation");
    }
    match c.cookie_secrets() {
        Err(e) => v.err("server.cookies", e),
        Ok(_) if c.server.cookies.secret.is_none() && !c.server.cookies.previous_secrets.is_empty() => {
            v.err("server.cookies.previous_secrets", "needs a current secret")
        }
        Ok(_) => {}
    }
    if let Err(e) = c.alias.resolver_addrs() {
        v.err("alias.resolvers", e);
    }
    if c.alias.min_interval < std::time::Duration::from_secs(5) || c.alias.max_interval < c.alias.min_interval {
        v.err("alias", "min_interval must be at least 5s and at most max_interval");
    }
    if c.server.max_tcp_connections == 0 || c.server.max_inflight == 0 {
        v.err("server", "max_tcp_connections and max_inflight must be > 0");
    }
    if !["error", "warn", "info", "debug", "trace"].contains(&c.logging.level.as_str()) && !c.logging.level.contains('=') {
        v.err("logging.level", format!("unknown level '{}'", c.logging.level));
    }

    if c.logging.audit_path.as_os_str().is_empty() {
        v.err("logging.audit_path", "audit path must not be empty");
    }
    let q = &c.logging.resolver_query;
    if !(1..=65536).contains(&q.queue_capacity) {
        v.err("logging.resolver_query.queue_capacity", "must be 1..65536");
    }
    if q.batch_size == 0 || q.batch_size > 8192 || q.batch_size > q.queue_capacity {
        v.err("logging.resolver_query.batch_size", "must be 1..8192 and at most queue_capacity");
    }
    if q.flush_interval < std::time::Duration::from_millis(100) || q.flush_interval > std::time::Duration::from_secs(60) {
        v.err("logging.resolver_query.flush_interval", "must be 100ms..60s");
    }
    if !(1..=10_000).contains(&q.sample_every) {
        v.err("logging.resolver_query.sample_every", "must be 1..10000");
    }
    if q.path.as_os_str().is_empty() {
        v.err("logging.resolver_query.path", "query path is required");
    }
    let z = &c.logging.zone_query;
    if !(1..=65536).contains(&z.queue_capacity) {
        v.err("logging.zone_query.queue_capacity", "must be 1..65536");
    }
    if z.batch_size == 0 || z.batch_size > 8192 || z.batch_size > z.queue_capacity {
        v.err("logging.zone_query.batch_size", "must be 1..8192 and at most queue_capacity");
    }
    if z.flush_interval < std::time::Duration::from_millis(100) || z.flush_interval > std::time::Duration::from_secs(60) {
        v.err("logging.zone_query.flush_interval", "must be 100ms..60s");
    }
    if !(1..=10_000).contains(&z.sample_every) {
        v.err("logging.zone_query.sample_every", "must be 1..10000");
    }
    if z.path.as_os_str().is_empty() {
        v.err("logging.zone_query.path", "query path is required");
    }
    let mut list_ids = HashSet::new();
    for (i, b) in c.policy.blocklists.iter().enumerate() {
        let key = b.key();
        let path = format!("policy.blocklists[{i}]");
        if key.is_empty() || key.len() > 63 || !key.bytes().all(|ch| ch.is_ascii_alphanumeric() || ch == b'-' || ch == b'_') {
            v.err(&path, "id/name must be 1..63 ASCII letters, digits, - or _");
        }
        if !list_ids.insert(key.to_string()) {
            v.err(&path, format!("duplicate blocklist id '{key}'"));
        }
        if b.name.trim().is_empty() || b.name.len() > 128 {
            v.err(&path, "name must contain 1..128 characters");
        }
        if b.file.is_some() == b.url.is_some() {
            v.err(&path, "specify exactly one source: file or url");
        }
        if let Some(url) = &b.url {
            if !url.starts_with("https://") {
                v.err(&path, "URL must use https:// (the downloader does not support plain HTTP)");
            }
            if url.len() > 2048 || url.contains('@') || url.contains('#') {
                v.err(&path, "URL may not contain embedded credentials, a fragment or exceed 2048 characters");
            }
        }
    }

    // keys
    let mut key_names = HashSet::new();
    for (i, k) in c.keys.iter().enumerate() {
        let p = format!("keys[{i}]");
        if !key_names.insert(k.name.to_ascii_lowercase().trim_end_matches('.').to_string()) {
            v.err(&p, format!("duplicate key name '{}'", k.name));
        }
        if dns_core::tsig::is_md5(&k.algorithm) {
            if k.allow_md5 {
                v.warn(format!("{p}.algorithm"), "HMAC-MD5 is outdated; limit what this key may change (update_policy) and where from (update_acl)");
            } else {
                v.err(
                    format!("{p}.algorithm"),
                    "HMAC-MD5 is off; for a client that knows nothing else, define the key under `keys` in YAML, or make it through the API, with `allow_md5: true`",
                );
            }
        } else if let Err(e) = dns_core::tsig::parse_algorithm(&k.algorithm) {
            v.err(format!("{p}.algorithm"), e.to_string());
        } else if k.allow_md5 {
            v.warn(format!("{p}.allow_md5"), "has no effect: the key is not for HMAC-MD5");
        }
        match c.resolve_secret(&k.secret) {
            Ok(s) => {
                if dns_core::tsig::is_md5(&k.algorithm) && !k.allow_md5 {
                    // said above
                } else if let Err(e) = k.build(&s) {
                    v.err(format!("{p}.secret"), e.to_string());
                }
            }
            Err(e) if k.secret.starts_with("env:") => v.warn(format!("{p}.secret"), e),
            Err(e) => v.err(format!("{p}.secret"), e),
        }
        match &k.imported_from {
            // BIND key files hold the secret by design; they must not be world-readable
            Some(f) =>
            {
                #[cfg(unix)]
                if let Ok(m) = std::fs::metadata(f) {
                    use std::os::unix::fs::PermissionsExt;
                    if m.permissions().mode() & 0o004 != 0 {
                        v.warn(format!("{p} ({f})"), "key file is world-readable; use chmod 640 and group easydns");
                    }
                }
            }
            None if k.secret.starts_with("base64:") => {
                v.warn(format!("{p}.secret"), "inline secret in config file; prefer env: or file:");
            }
            None => {}
        }
    }
    let key_exists = |n: &str| key_names.contains(n.to_ascii_lowercase().trim_end_matches('.'));

    for (name, list) in &c.acls {
        if let Err(e) = c.expand_acl(list) {
            v.err(format!("acls.{name}"), e);
        }
    }

    // recursion
    let rec_acl = c.expand_acl(&c.recursion.allowed_clients);
    match &rec_acl {
        Err(e) => v.err("recursion.allowed_clients", e.clone()),
        Ok(n) if is_open(n) && c.recursion.enabled => {
            v.warn("recursion.allowed_clients", "recursion is open to ANY client (open resolver) - this enables DNS amplification abuse")
        }
        _ => {}
    }
    if c.recursion.enabled {
        if let Some(h) = &c.recursion.root_hints
            && !c.resolve_path(h).is_file()
        {
            v.err("recursion.root_hints", format!("file not found: {}", c.resolve_path(h).display()));
        }
        if let Some(t) = &c.recursion.trust_anchors
            && !c.resolve_path(t).is_file()
        {
            v.err("recursion.trust_anchors", format!("file not found: {}", c.resolve_path(t).display()));
        }
        if c.recursion.max_queries == 0 || c.recursion.max_depth == 0 {
            v.err("recursion", "max_queries and max_depth must be > 0");
        }
    } else if c.recursion.dnssec_validation {
        v.warn("recursion.dnssec_validation", "has no effect while recursion is disabled");
    }
    for (i, s) in c.recursion.local_only_suffixes.iter().enumerate() {
        if dns_core::names::parse_name(s).is_err() {
            v.err(format!("recursion.local_only_suffixes[{i}]"), format!("invalid name '{s}'"));
        }
    }

    // zones
    let mut zone_names = HashSet::new();
    let view_names: HashSet<&str> = c.resolution.views.iter().map(|v| v.name.as_str()).collect();
    for (i, z) in c.zones.iter().enumerate() {
        let p = match &z.source {
            Some(src) => format!("zones[{i}] '{}' ({src})", z.name),
            None => format!("zones[{i}]"),
        };
        match dns_core::names::parse_name(&z.name) {
            Ok(n) => {
                let key = (n.to_string(), z.views.clone());
                if !zone_names.insert(key) {
                    v.err(&p, format!("duplicate zone '{}'", z.name));
                }
            }
            Err(e) => v.err(format!("{p}.name"), e.to_string()),
        }
        for (field, list) in [("transfer_acl", &z.transfer_acl), ("allow_notify", &z.allow_notify), ("update_acl", &z.update_acl)] {
            match c.expand_acl(list) {
                Err(e) => v.err(format!("{p}.{field}"), e),
                Ok(n) if is_open(&n) && field == "transfer_acl" && z.transfer_tsig_key.is_none() => {
                    v.warn(format!("{p}.transfer_acl"), "zone transfers open to any address without TSIG")
                }
                _ => {}
            }
        }
        for (field, k) in [
            ("transfer_tsig_key", &z.transfer_tsig_key),
            ("notify_tsig_key", &z.notify_tsig_key),
            ("transfer.tsig_key", &z.transfer.tsig_key),
        ] {
            if let Some(k) = k
                && !key_exists(k)
            {
                v.err(format!("{p}.{field}"), format!("unknown key '{k}'"));
            }
        }
        if !z.update_policy.is_empty() && !z.update_keys.is_empty() {
            v.err(
                format!("{p}.update_policy"),
                "use either update_policy or update_keys, not both (like BIND's update-policy vs allow-update)",
            );
        }
        if z.update_policy.is_empty() && z.update_keys.is_empty() && !z.update_acl.is_empty() {
            let open = c.expand_acl(&z.update_acl).map(|n| is_open(&n)).unwrap_or(false);
            if open {
                v.err(format!("{p}.update_acl"), "unsigned updates from any address would let anyone change the zone");
            } else {
                v.warn(
                    format!("{p}.update_acl"),
                    "updates authorised by source IP only (no TSIG); spoofed UDP sources are possible - keep the list narrow",
                );
            }
        }
        for (j, r) in z.update_policy.iter().enumerate() {
            if r.identity != "*" && !key_exists(&r.identity) {
                v.err(format!("{p}.update_policy[{j}]"), format!("unknown key '{}'", r.identity));
            }
            if let Some(n) = &r.name {
                let n = n.trim_start_matches("*.").trim_end_matches('.').to_ascii_lowercase();
                let zn = z.name.trim_end_matches('.').to_ascii_lowercase();
                if n != zn && !n.ends_with(&format!(".{zn}")) {
                    v.warn(format!("{p}.update_policy[{j}]"), format!("name {n} is outside zone {zn}; the rule never matches"));
                }
            }
        }
        for (j, k) in z.update_keys.iter().enumerate() {
            if !key_exists(k) {
                v.err(format!("{p}.update_keys[{j}]"), format!("unknown key '{k}'"));
            }
        }
        for view in &z.views {
            if !view_names.contains(view.as_str()) {
                v.err(format!("{p}.views"), format!("unknown view '{view}'"));
            }
        }
        if let Some(d) = &z.dnssec {
            if z.zone_type != ZoneType::Primary {
                v.err(format!("{p}.dnssec"), "signing is only supported on primary zones (secondaries transfer signed data)");
            }
            if d.resign_before >= d.signature_validity {
                v.err(format!("{p}.dnssec.resign_before"), "must be shorter than signature_validity");
            }
            if d.signature_validity.as_secs() < 3600 {
                v.err(format!("{p}.dnssec.signature_validity"), "must be at least 1h");
            }
        }
        if z.transfer_require_tls && c.tls.dot_listen.is_empty() && c.tls.doq_listen.is_empty() {
            v.err(format!("{p}.transfer_require_tls"), "needs tls.dot_listen or tls.doq_listen: nobody could transfer the zone");
        }
        if let Some(t) = &z.transfer.tls {
            if z.zone_type != ZoneType::Secondary {
                v.err(format!("{p}.transfer.tls"), "only valid for secondary zones; a primary uses transfer_require_tls");
            }
            if t.name.parse::<std::net::IpAddr>().is_err() && dns_core::names::parse_name(&t.name).is_err() {
                v.err(format!("{p}.transfer.tls.name"), format!("invalid name '{}'", t.name));
            }
            if let Some(f) = t.ca_file.as_ref().map(|f| c.resolve_path(f)).filter(|f| !f.is_file()) {
                v.err(format!("{p}.transfer.tls.ca_file"), format!("file not found: {}", f.display()));
            }
            for x in &t.pin_sha256 {
                if let Err(e) = dns_core::pin::parse_pin(x) {
                    v.err(format!("{p}.transfer.tls.pin_sha256"), e);
                }
            }
            if z.primaries.iter().any(|a| a.port() == 53) {
                v.warn(format!("{p}.primaries"), "port 53 with transfer.tls: TLS listeners use port 853");
            }
        }
        match (z.catalog, z.zone_type) {
            (Some(crate::CatalogRole::Producer), ZoneType::Secondary) => {
                v.err(format!("{p}.catalog"), "a producer catalog must be a primary zone")
            }
            (Some(crate::CatalogRole::Consumer), ZoneType::Primary) => {
                v.err(format!("{p}.catalog"), "a consumer catalog must be a secondary zone")
            }
            _ => {}
        }
        if let Some(cat) = &z.catalog_member {
            let ok = c.zones.iter().any(|o| {
                o.catalog == Some(crate::CatalogRole::Producer)
                    && o.name.trim_end_matches('.').eq_ignore_ascii_case(cat.trim_end_matches('.'))
            });
            if !ok {
                v.err(format!("{p}.catalog_member"), format!("{cat} is not a producer catalog zone of this server"));
            }
        }
        match z.zone_type {
            ZoneType::Primary if z.catalog == Some(crate::CatalogRole::Producer) && z.file.is_none() => {} // generated
            ZoneType::Primary => {
                match &z.file {
                    None => v.err(format!("{p}.file"), "primary zone requires a zone file"),
                    Some(f) if !c.zone_file_path(f).is_file() => {
                        v.err(format!("{p}.file"), format!("file not found: {}", c.zone_file_path(f).display()))
                    }
                    _ => {}
                }
                if !z.primaries.is_empty() {
                    v.err(format!("{p}.primaries"), "only valid for secondary zones");
                }
            }
            ZoneType::Secondary => {
                if z.primaries.is_empty() {
                    v.err(format!("{p}.primaries"), "secondary zone requires at least one primary");
                }
                if !z.notify.is_empty() {
                    v.warn(format!("{p}.notify"), "secondary will also NOTIFY these servers after updates");
                }
                if !z.update_keys.is_empty() || !z.update_policy.is_empty() || !z.update_acl.is_empty() {
                    v.err(format!("{p}.update_*"), "dynamic updates are only supported on primary zones");
                }
                // No TSIG is a supported, documented setup (IP-based transfers); see
                // docs/zone-transfer-variants.md. The key is optional.
            }
        }
    }

    // forwarding
    for (i, f) in c.forward_zones.iter().enumerate() {
        let p = format!("forward_zones[{i}]");
        if dns_core::names::parse_name(&f.domain).is_err() {
            v.err(format!("{p}.domain"), format!("invalid domain '{}'", f.domain));
        }
        if f.upstreams.is_empty() {
            v.err(format!("{p}.upstreams"), "at least one upstream required");
        }
        for (j, u) in f.upstreams.iter().enumerate() {
            if let Err(e) = UpstreamAddr::parse(u) {
                v.err(format!("{p}.upstreams[{j}]"), e);
            }
        }
        if let Err(e) = c.expand_acl(&f.clients) {
            v.err(format!("{p}.clients"), e);
        }
        if f.fallback_recursion && !c.recursion.enabled {
            v.err(format!("{p}.fallback_recursion"), "requires recursion.enabled");
        }
    }
    for (j, u) in c.upstreams.servers.iter().enumerate() {
        if let Err(e) = UpstreamAddr::parse(u) {
            v.err(format!("upstreams.servers[{j}]"), e);
        }
    }

    match c.resolution.default {
        DefaultResolution::Recursive if !c.recursion.enabled => v.err("resolution.default", "'recursive' requires recursion.enabled: true"),
        DefaultResolution::Forward | DefaultResolution::ForwardThenRecursive if c.upstreams.servers.is_empty() => {
            v.err("resolution.default", "forwarding requires upstreams.servers")
        }
        DefaultResolution::ForwardThenRecursive if !c.recursion.enabled => {
            v.err("resolution.default", "'forwardthenrecursive' requires recursion.enabled: true")
        }
        _ => {}
    }
    for (i, view) in c.resolution.views.iter().enumerate() {
        if let Err(e) = c.expand_acl(&view.clients) {
            v.err(format!("resolution.views[{i}].clients"), e);
        }
    }

    // mode consistency
    let has_primary = c.zones.iter().any(|z| z.zone_type == ZoneType::Primary);
    let has_secondary = c.zones.iter().any(|z| z.zone_type == ZoneType::Secondary);
    match c.server.mode {
        Mode::Primary if !has_primary => v.err("server.mode", "mode 'primary' but no primary zones"),
        Mode::Secondary if !has_secondary => v.err("server.mode", "mode 'secondary' but no secondary zones"),
        Mode::Recursive if !c.recursion.enabled => v.err("server.mode", "mode 'recursive' requires recursion.enabled"),
        Mode::Recursive if c.resolution.default != DefaultResolution::Recursive => {
            v.err("server.mode", "mode 'recursive' requires resolution.default: recursive")
        }
        Mode::Forwarder if c.upstreams.servers.is_empty() && c.forward_zones.is_empty() => {
            v.err("server.mode", "mode 'forwarder' requires upstreams or forward_zones")
        }
        Mode::CacheOnly if !c.zones.is_empty() => v.err("server.mode", "mode 'cache-only' must not define zones"),
        Mode::CacheOnly if c.resolution.default == DefaultResolution::Refuse => {
            v.err("server.mode", "mode 'cache-only' requires a recursive or forward default")
        }
        _ => {}
    }

    // cache / policy / ratelimit
    if c.cache.min_ttl > c.cache.max_ttl {
        v.err("cache", "min_ttl must be <= max_ttl");
    }
    if c.cache.min_ttl > 300 {
        v.warn("cache.min_ttl", "large minimum TTL extends records beyond their published TTL");
    }
    for (i, b) in c.policy.blocklists.iter().enumerate() {
        let p = format!("policy.blocklists[{i}]");
        match (&b.file, &b.url) {
            (None, None) => v.err(&p, "requires file or url"),
            (Some(f), _) if b.enabled && b.url.is_none() && !c.resolve_path(f).is_file() => {
                v.err(format!("{p}.file"), format!("file not found: {}", c.resolve_path(f).display()))
            }
            _ => {}
        }
        if let Some(u) = &b.url
            && !u.starts_with("https://")
        {
            v.err(format!("{p}.url"), "only https:// URLs are allowed");
        }
        if b.url.as_ref().is_some_and(|u| !u.bytes().all(|c| c.is_ascii_graphic())) {
            v.err(format!("{p}.url"), "spaces, control and non-ASCII characters must be percent-encoded");
        }
    }
    if c.hosts.enabled() {
        let (_, missing) = c.hosts_file_paths();
        for m in missing {
            v.warn("hosts.files", format!("file not found: {} (it is read once it exists)", m.display()));
        }
        if let Some(d) = &c.hosts.domain
            && dns_core::names::parse_lower(d).is_err()
        {
            v.err("hosts.domain", format!("invalid domain name '{d}'"));
        }
        if !c.hosts.reload_interval.is_zero() && c.hosts.reload_interval < std::time::Duration::from_secs(1) {
            v.warn("hosts.reload_interval", "intervals below 1s only add load; 1s or more is plenty");
        }
    }
    if let Err(e) = c.expand_acl(&c.policy.exempt_clients) {
        v.err("policy.exempt_clients", e);
    }
    if c.rate_limit.enabled && (c.rate_limit.per_client_qps == 0 || c.rate_limit.burst == 0) {
        v.err("rate_limit", "per_client_qps and burst must be > 0 when enabled");
    }
    if let Err(e) = c.expand_acl(&c.rate_limit.exempt_clients) {
        v.err("rate_limit.exempt_clients", e);
    }

    for (i, d) in c.dns64.iter().enumerate() {
        let p = format!("dns64[{i}]");
        if !matches!(d.prefix.prefix_len(), 32 | 40 | 48 | 56 | 64 | 96) {
            v.err(format!("{p}.prefix"), "the length must be 32, 40, 48, 56, 64 or 96 (RFC 6052)");
        } else if d.prefix.trunc() != d.prefix {
            v.err(format!("{p}.prefix"), format!("bits outside the prefix are set; did you mean {}?", d.prefix.trunc()));
        } else if d.prefix.addr().octets()[8] != 0 {
            v.err(format!("{p}.prefix"), "bits 64 to 71 must be zero (RFC 6052)");
        }
        match c.expand_acl(&d.clients) {
            Err(e) => v.err(format!("{p}.clients"), e),
            Ok(n) if n.is_empty() => v.warn(format!("{p}.clients"), "empty: nobody gets these addresses"),
            Ok(_) => {}
        }
    }
    for (i, n) in c.recursion.negative_trust_anchors.iter().enumerate() {
        match dns_core::names::parse_name(n) {
            Err(e) => v.err(format!("recursion.negative_trust_anchors[{i}]"), e.to_string()),
            Ok(n) if n.is_root() => v.err(
                format!("recursion.negative_trust_anchors[{i}]"),
                "the root means no validation at all; use dnssec_validation: false",
            ),
            Ok(_) => {}
        }
    }

    // TLS
    let needs_tls = !c.tls.dot_listen.is_empty()
        || (!c.tls.doh_listen.is_empty() && !c.tls.doh_plaintext_behind_proxy)
        || !c.tls.doq_listen.is_empty()
        || !c.tls.doh3_listen.is_empty();
    if needs_tls {
        for (f, val) in [("tls.cert_file", &c.tls.cert_file), ("tls.key_file", &c.tls.key_file)] {
            match val {
                None => v.err(f, "required when DoT/DoH/DoQ/DoH3 listeners are configured"),
                Some(p) if !c.resolve_path(p).is_file() => v.err(f, format!("file not found: {}", c.resolve_path(p).display())),
                _ => {}
            }
        }
    }
    match c.expand_acl(&c.tls.doh_trusted_proxies) {
        Err(e) => v.err("tls.doh_trusted_proxies", e),
        Ok(n) if is_open(&n) => v.err("tls.doh_trusted_proxies", "anybody could claim any address; list the proxies"),
        Ok(_) => {}
    }
    if c.tls.doh_plaintext_behind_proxy {
        if !c.tls.doh_listen.is_empty() && c.tls.doh_trusted_proxies.is_empty() {
            v.warn(
                "tls.doh_trusted_proxies",
                "empty: every DoH client has the address of the proxy, and with it the proxy's permissions and rate limit",
            );
        }
        for a in &c.tls.doh_listen {
            if !a.ip().is_loopback() {
                v.warn("tls.doh_listen", format!("{a}: plaintext DoH on a non-loopback address"));
            }
        }
    }

    // API
    if let Some(p) = c.control_socket_path() {
        // sockaddr_un.sun_path is 108 bytes including the terminating NUL
        if p.as_os_str().len() > 107 {
            v.err("api.socket", format!("{}: path longer than 107 bytes (UNIX socket limit)", p.display()));
        }
    }
    if c.api.enabled && !c.api.tcp && c.api.socket.is_none() {
        v.warn("api", "neither api.tcp nor api.socket is enabled: the API is not reachable");
    }
    if c.api.enabled && c.api.tcp {
        if !c.api.listen.ip().is_loopback() {
            if !c.api.auth_required {
                v.err("api.auth_required", "API on a non-loopback address must require authentication");
            } else {
                v.warn("api.listen", "API is reachable from the network; protect it with a firewall/TLS proxy");
            }
        }
        if c.api.auth_required && c.api.tokens.is_empty() && !c.api.local_token {
            v.warn("api.tokens", "no API tokens defined: every authenticated endpoint will be refused");
        }
        for (i, t) in c.api.tokens.iter().enumerate() {
            if !(t.token.starts_with("env:") || t.token.starts_with("file:") || t.token.starts_with("sha256:")) {
                v.err(format!("api.tokens[{i}].token"), "token must be env:, file: or sha256:<hex>");
            }
        }
        if let Err(e) = c.expand_acl(&c.api.allowed_clients) {
            v.err("api.allowed_clients", e);
        }
    }
    if c.metrics.enabled && !c.metrics.listen.ip().is_loopback() {
        v.warn("metrics.listen", "metrics exposed on a non-loopback address");
    }
    v.0
}
