//! EasyDNS configuration: schema, loading (YAML/JSON), ENV overrides and validation.
//!
//! Precedence: CLI > ENV > config file > defaults. CLI overrides are applied by the
//! binaries through [`Config::apply_overrides`]; ENV overrides by [`Config::apply_env`].
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

mod bindconf;
mod bindzones;
pub mod duration;
mod include;
pub mod update_policy;
pub mod upstream;
mod validate;

pub use validate::{ConfigError, ValidationIssue};

/// Root configuration document.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    /// Additional files with zone definitions (and keys, ACLs, forward zones), like BIND's
    /// `include "named.conf.zones";`. Paths and `*`/`?` globs in the last path component,
    /// relative to this file's directory, e.g. `["zones.d/*.yaml"]`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<String>,
    /// Untranslated options found in included BIND files (reported by check-config).
    #[serde(skip)]
    pub import_warnings: Vec<String>,
    pub server: ServerConfig,
    pub logging: LoggingConfig,
    /// Named TSIG keys (`keys:` in BIND).
    pub keys: Vec<KeyConfig>,
    /// Named address match lists that can be referenced as `acl:<name>`.
    pub acls: std::collections::BTreeMap<String, Vec<String>>,
    /// Resource names defined by config files before applying the API overlay.
    /// API writes must not report success when file-owned entries shadow them.
    #[serde(skip)]
    pub file_acls: std::collections::BTreeSet<String>,
    #[serde(skip)]
    pub file_views: std::collections::BTreeSet<String>,
    pub recursion: RecursionConfig,
    pub zones: Vec<ZoneConfig>,
    pub forward_zones: Vec<ForwardZoneConfig>,
    pub upstreams: UpstreamsConfig,
    pub resolution: ResolutionConfig,
    pub cache: CacheConfig,
    pub policy: PolicyConfig,
    /// Addresses for clients that have only IPv6 (RFC 6147); first match wins.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub dns64: Vec<Dns64Config>,
    /// ANAME (ALIAS) records of primary zones.
    pub alias: AliasConfig,
    /// Names answered from hosts files (`/etc/hosts` format) before anything else, like dnsmasq.
    pub hosts: HostsConfig,
    pub rate_limit: RateLimitConfig,
    pub tls: TlsConfig,
    pub api: ApiConfig,
    pub metrics: MetricsConfig,
}

/// Declared operating mode. Roles are actually defined by zones/recursion/upstreams;
/// the mode is validated against them so mistakes are caught early.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    #[serde(alias = "master")]
    Primary,
    #[serde(alias = "slave")]
    Secondary,
    #[serde(alias = "resolver")]
    Recursive,
    Forwarder,
    #[default]
    #[serde(alias = "mixed")]
    Hybrid,
    CacheOnly,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ServerConfig {
    pub mode: Mode,
    pub listen: Vec<SocketAddr>,
    pub udp: bool,
    pub tcp: bool,
    /// Directory for persistent state (secondary snapshots, IXFR journals, audit log).
    pub data_dir: PathBuf,
    pub max_tcp_connections: usize,
    #[serde(with = "duration")]
    pub tcp_idle_timeout: Duration,
    /// Largest UDP response we send (EDNS). 1232 avoids IP fragmentation.
    pub max_udp_payload: u16,
    /// Answer plain queries to local zones without full message decoding (on by default;
    /// off only to compare behaviour).
    pub authoritative_fast_path: bool,
    /// Max in-flight queries handled concurrently (backpressure).
    pub max_inflight: usize,
    /// UDP sockets per listen address, bound with SO_REUSEPORT so the kernel spreads
    /// queries over them and each gets its own receive loop. 0 = one per CPU (max 16).
    /// Platforms without SO_REUSEPORT fall back to one socket.
    pub udp_sockets: usize,
    /// Base directory used to resolve relative paths (defaults to the config file's dir).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_dir: Option<PathBuf>,
    /// NSID / version.bind answers are disabled unless set.
    pub identity: Option<String>,
    /// DNS Cookies (RFC 7873, RFC 9018).
    pub cookies: CookiesConfig,
    /// Tell clients why a query was refused, blocked or failed (RFC 8914).
    pub extended_errors: bool,
}

/// DNS Cookies: proof that a UDP client receives what is sent to its address.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct CookiesConfig {
    /// Answer queries that carry a cookie with a server cookie.
    pub enabled: bool,
    /// Secret shared by servers that answer on one address or one name: a reference to 32
    /// hex digits (as BIND's `cookie-secret`) or base64 of 16 bytes. Unset: a random one
    /// per start.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    /// Former secrets, still accepted during a change.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub previous_secrets: Vec<String>,
    /// Answer a UDP client that knows cookies only once it shows a valid one (BADCOOKIE).
    pub require: bool,
    /// Send cookies to upstream and authoritative servers.
    pub upstream: bool,
}

impl Default for CookiesConfig {
    fn default() -> Self {
        Self { enabled: true, secret: None, previous_secrets: Vec::new(), require: false, upstream: true }
    }
}

/// How the targets of ANAME (ALIAS) records in primary zones are looked up.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AliasConfig {
    /// Resolvers asked for the targets, `IP` or `IP:port`. Empty: this server's own
    /// resolution (recursion or upstreams).
    pub resolvers: Vec<String>,
    /// Targets are looked up again when their TTL runs out, but not more often than this...
    #[serde(with = "duration")]
    pub min_interval: Duration,
    /// ...and at least this often.
    #[serde(with = "duration")]
    pub max_interval: Duration,
}

impl Default for AliasConfig {
    fn default() -> Self {
        Self { resolvers: Vec::new(), min_interval: Duration::from_secs(60), max_interval: Duration::from_secs(3600) }
    }
}

impl AliasConfig {
    /// The resolvers with port 53 filled in.
    pub fn resolver_addrs(&self) -> Result<Vec<SocketAddr>, String> {
        self.resolvers
            .iter()
            .map(|s| {
                s.parse::<SocketAddr>()
                    .or_else(|_| s.parse::<std::net::IpAddr>().map(|ip| SocketAddr::new(ip, 53)))
                    .map_err(|_| format!("'{s}' is not an address"))
            })
            .collect()
    }
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            mode: Mode::Hybrid,
            // IPv4 on all interfaces, IPv6 loopback; recursion is limited by `recursion.allowed_clients`
            listen: vec![SocketAddr::from(([0, 0, 0, 0], 53)), SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 53))],
            udp: true,
            tcp: true,
            data_dir: PathBuf::from("data"),
            max_tcp_connections: 1024,
            tcp_idle_timeout: Duration::from_secs(10),
            max_udp_payload: 1232,
            authoritative_fast_path: true,
            max_inflight: 10_000,
            udp_sockets: 0,
            base_dir: None,
            identity: None,
            cookies: CookiesConfig::default(),
            extended_errors: true,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    #[default]
    Text,
    Json,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LoggingConfig {
    pub level: String,
    pub format: LogFormat,
    /// Path to the audit trail (relative paths live under server.data_dir).
    pub audit_path: PathBuf,
    /// Resolver/forwarder events; authoritative-zone answers never enter this stream.
    pub resolver_query: QueryLoggingConfig,
    /// Authoritative-zone answers (from any client IP), including cache hits.
    #[serde(default = "default_zone_query_config", deserialize_with = "deserialize_zone_query_config")]
    pub zone_query: QueryLoggingConfig,
    /// Count the most asked names and clients of the last hour, in memory only. Clients
    /// are kept as networks while `resolver_query.anonymize_clients` is on.
    #[serde(default = "enabled")]
    pub top_queries: bool,
}

fn enabled() -> bool {
    true
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self { level: "info".into(), format: LogFormat::Text, audit_path: PathBuf::from("audit.log"), resolver_query: QueryLoggingConfig::default(), zone_query: default_zone_query_config(), top_queries: true }
    }
}


/// Zone defaults are deliberately separate from resolver defaults.
fn default_zone_query_config() -> QueryLoggingConfig {
    let mut config = QueryLoggingConfig::default();
    config.path = PathBuf::from("zone-query.log");
    config.include.allowed = true;
    config.include.cached = true;
    config.include.errors = true;
    config
}

/// Keep zone-specific file and category defaults for partial YAML mappings.
/// An explicit include map replaces the defaults, instead of merging categories.
fn deserialize_zone_query_config<'de, D>(deserializer: D) -> Result<QueryLoggingConfig, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::Error as _;
    let input = serde_json::Value::deserialize(deserializer)?;
    let fields = input.as_object().ok_or_else(|| D::Error::custom("zone_query must be a mapping"))?;
    let mut defaults = serde_json::to_value(default_zone_query_config()).map_err(D::Error::custom)?;
    let config = defaults.as_object_mut().ok_or_else(|| D::Error::custom("invalid zone query defaults"))?;
    for (name, value) in fields {
        config.insert(name.clone(), value.clone());
    }
    serde_json::from_value(defaults).map_err(D::Error::custom)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum QueryLogFormat {
    #[default]
    Jsonl,
    Text,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct QueryLogInclude {
    pub allowed: bool,
    pub blocked: bool,
    pub cached: bool,
    pub errors: bool,
}
impl Default for QueryLogInclude {
    // Zero categories is a true no-op even if an operator enables query logging.
    // Each event category requires explicit opt-in (privacy and QPS first).
    fn default() -> Self {
        Self { allowed: false, blocked: false, cached: false, errors: false }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct QueryLoggingConfig {
    pub enabled: bool,
    /// Relative paths resolve under server.data_dir.
    pub path: PathBuf,
    pub format: QueryLogFormat,
    pub anonymize_clients: bool,
    pub include: QueryLogInclude,
    pub queue_capacity: usize,
    pub batch_size: usize,
    /// Keep every Nth allowed/cache event (blocked/errors are never sampled out).
    pub sample_every: u32,
    #[serde(with = "duration")]
    pub flush_interval: Duration,
}
impl Default for QueryLoggingConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            path: PathBuf::from("resolver-query.log"),
            format: QueryLogFormat::Jsonl,
            anonymize_clients: true,
            include: QueryLogInclude::default(),
            queue_capacity: 8192,
            batch_size: 256,
            sample_every: 1,
            flush_interval: Duration::from_secs(1),
        }
    }
}

/// A TSIG key. `secret` is a reference: `env:VAR`, `file:/path` or `base64:...`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyConfig {
    pub name: String,
    #[serde(default = "default_tsig_alg")]
    pub algorithm: String,
    pub secret: String,
    /// Accept HMAC-MD5 for this key: only for clients that cannot do better, such as
    /// RouterOS `/tool dns-update`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_md5: bool,
    /// Set when the key was read from a BIND-format key file (`include: [keys.conf]`).
    #[serde(skip)]
    pub imported_from: Option<String>,
    /// Created through the API.
    #[serde(skip)]
    pub from_api: bool,
}

impl KeyConfig {
    /// The key with its secret (base64) looked up.
    pub fn build(&self, secret: &str) -> dns_core::CoreResult<dns_core::tsig::TsigKey> {
        if self.allow_md5 {
            dns_core::tsig::TsigKey::new_allowing_md5(&self.name, &self.algorithm, secret)
        } else {
            dns_core::tsig::TsigKey::new(&self.name, &self.algorithm, secret)
        }
    }
}

/// The same DNS name, whatever its case and final dot.
pub fn same_name(a: &str, b: &str) -> bool {
    a.trim_end_matches('.').eq_ignore_ascii_case(b.trim_end_matches('.'))
}

fn default_tsig_alg() -> String {
    "hmac-sha256".into()
}

/// Remove `.` and resolve `..` components without touching the file system.
fn normalize(p: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push("..");
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// File name of the local control token inside `data_dir`.
pub const CONTROL_TOKEN_FILE: &str = "control.token";
/// Default control socket, relative to the data directory.
pub const CONTROL_SOCKET_FILE: &str = "control.sock";

/// Default recursion clients: the usual home/office LAN ranges and loopback.
/// (172.16.0.0/12 is not included; add it to `acls.lan` if your network uses it.)
pub const DEFAULT_LAN: &[&str] = &["192.168.0.0/16", "10.0.0.0/8", "127.0.0.1/32", "::1/128"];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct RecursionConfig {
    pub enabled: bool,
    pub root_hints: Option<PathBuf>,
    /// Clients allowed to use recursion/forwarding (default: private LAN ranges + loopback,
    /// see [`DEFAULT_LAN`]).
    pub allowed_clients: Vec<String>,
    pub qname_minimization: bool,
    pub dnssec_validation: bool,
    /// Trust anchor file (DS or DNSKEY records, zone-file format). Built-in root KSK used if unset.
    pub trust_anchors: Option<PathBuf>,
    /// Update DNSKEY trust anchors automatically (RFC 5011); state in `<data_dir>/managed-keys.json`.
    pub rfc5011: bool,
    /// Domains whose DNSSEC is not checked (RFC 7646), for as long as they stand here; ones
    /// for a limited time are set through the API or `easydns dnssec nta`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub negative_trust_anchors: Vec<String>,
    /// The ones set through the API.
    #[serde(skip)]
    pub api_negative_trust_anchors: Vec<NegativeTrustAnchor>,
    /// Answer from validated NSEC/NSEC3 records in the cache (RFC 8198); needs validation.
    pub aggressive_nsec: bool,
    pub max_depth: u32,
    pub max_queries: u32,
    pub max_cname_chain: u32,
    #[serde(with = "duration")]
    pub query_timeout: Duration,
    #[serde(with = "duration")]
    pub total_timeout: Duration,
    /// Port used to reach authoritative servers (53; changeable only for test fixtures).
    pub authority_port: u16,
    /// Never send queries for these suffixes to the Internet (RFC 6761/6303 + private).
    pub local_only_suffixes: Vec<String>,
    pub use_ipv6_transport: bool,
}

impl Default for RecursionConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            root_hints: None,
            allowed_clients: DEFAULT_LAN.iter().map(|s| (*s).to_string()).collect(),
            qname_minimization: true,
            dnssec_validation: false,
            trust_anchors: None,
            rfc5011: true,
            negative_trust_anchors: Vec::new(),
            api_negative_trust_anchors: Vec::new(),
            aggressive_nsec: true,
            max_depth: 30,
            max_queries: 100,
            max_cname_chain: 8,
            query_timeout: Duration::from_millis(1500),
            total_timeout: Duration::from_secs(10),
            authority_port: 53,
            local_only_suffixes: Vec::new(),
            use_ipv6_transport: false,
        }
    }
}

/// A domain whose DNSSEC is not checked, usually until its owner has repaired it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NegativeTrustAnchor {
    pub domain: String,
    /// Unix time; `None` = until it is removed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default)]
    pub created: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ZoneType {
    #[serde(alias = "master")]
    Primary,
    #[serde(alias = "slave")]
    Secondary,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum TransferPreference {
    #[default]
    Ixfr,
    Axfr,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct TransferClientConfig {
    pub prefer: TransferPreference,
    pub fallback_axfr: bool,
    /// Name of a key from `keys:` used to sign SOA/IXFR/AXFR requests.
    pub tsig_key: Option<String>,
    #[serde(with = "duration")]
    pub timeout: Duration,
    pub max_records: usize,
    /// Ask the primaries and transfer over TLS (RFC 9103). `primaries` then need the port
    /// of their TLS listener, normally 853.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls: Option<TransferTlsConfig>,
}

/// How a secondary checks the certificate of its primaries.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TransferTlsConfig {
    /// Name in the certificate of the primary.
    pub name: String,
    /// Private CA, or the self-signed certificate itself (PEM). Public CAs are built in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<PathBuf>,
    /// Keys accepted, `sha256` of the SPKI in base64 (as `pin-sha256` of upstreams).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pin_sha256: Vec<String>,
}

impl Default for TransferClientConfig {
    fn default() -> Self {
        Self {
            prefer: TransferPreference::Ixfr,
            fallback_axfr: true,
            tsig_key: None,
            timeout: Duration::from_secs(120),
            max_records: 2_000_000,
            tls: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZoneConfig {
    /// File this zone was defined in (set by the loader, for error messages).
    #[serde(skip)]
    pub source: Option<String>,
    pub name: String,
    #[serde(rename = "type")]
    pub zone_type: ZoneType,
    /// Zone file. A relative path is relative to `server.data_dir` (e.g. `zones/primary/example.com.zone`
    /// = `<data_dir>/zones/primary/example.com.zone`). Primary: required. Secondary: optional; defaults to
    /// `<data_dir>/zones/secondary/<zone>.zone`.
    #[serde(default)]
    pub file: Option<PathBuf>,
    /// Clients allowed to AXFR/IXFR this zone (default: nobody).
    #[serde(default)]
    pub transfer_acl: Vec<String>,
    /// Require this TSIG key for transfers (in addition to `transfer_acl`).
    #[serde(default)]
    pub transfer_tsig_key: Option<String>,
    /// Give this zone away only over TLS or QUIC (RFC 9103), never over plain TCP.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub transfer_require_tls: bool,
    /// Secondaries to NOTIFY after a change (primary only).
    #[serde(default)]
    pub notify: Vec<SocketAddr>,
    /// Key used to sign outgoing NOTIFY (primary).
    #[serde(default)]
    pub notify_tsig_key: Option<String>,
    /// Primary servers to synchronise from (secondary only).
    #[serde(default)]
    pub primaries: Vec<SocketAddr>,
    #[serde(default)]
    pub transfer: TransferClientConfig,
    /// Sources allowed to send NOTIFY (secondary). Defaults to the `primaries` addresses.
    #[serde(default)]
    pub allow_notify: Vec<String>,
    /// RFC 2136 dynamic updates. Exactly one model is used, chosen by what is set:
    /// * `update_policy` - per-record rules by TSIG key (BIND `update-policy`);
    /// * `update_keys` - any of these keys may change the whole zone;
    /// * only `update_acl` - unsigned updates from these addresses (BIND `allow-update { IPs; }`).
    ///
    /// `update_acl`, when set together with keys or a policy, additionally restricts the
    /// source addresses. Nothing set = updates refused.
    #[serde(default)]
    pub update_keys: Vec<String>,
    /// Source addresses allowed to send updates (alias: `allow_update`).
    #[serde(default, alias = "allow_update")]
    pub update_acl: Vec<String>,
    #[serde(default)]
    pub update_policy: Vec<update_policy::UpdateRule>,
    /// Secondary: clients whose UPDATE messages are relayed unchanged to the primaries
    /// (BIND `allow-update-forwarding`); the primary authenticates them. Empty = NOTIMP.
    #[serde(default)]
    pub allow_update_forwarding: Vec<String>,
    #[serde(default)]
    pub serial_strategy: dns_core::serial::SerialStrategy,
    /// Views (by name) in which this zone is visible; empty = all.
    #[serde(default)]
    pub views: Vec<String>,
    /// Number of IXFR journal entries to keep.
    #[serde(default = "default_journal")]
    pub journal_size: usize,
    /// Online DNSSEC signing (primary zones only).
    #[serde(default)]
    pub dnssec: Option<DnssecZoneConfig>,
    /// Catalog zone (RFC 9432): `producer` (primary; contents generated from the zones with
    /// `catalog_member` naming it) or `consumer` (secondary; its members become secondaries).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalog: Option<CatalogRole>,
    /// Primary zone listed in this producer catalog.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalog_member: Option<String>,
    /// `dnssec` was switched on through the API, not in a file.
    #[serde(skip)]
    pub api_dnssec: bool,
    /// How many of the last `update_policy` rules come from the API.
    #[serde(skip)]
    pub api_update_rules: usize,
}

/// What the API adds to a primary zone, also to one that is defined in a file.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ZoneAddition {
    /// Used when the zone's own definition has no `dnssec`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dnssec: Option<DnssecZoneConfig>,
    /// `update_policy` rules (BIND syntax), after the zone's own.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub update_policy: Vec<String>,
}

impl ZoneConfig {
    /// Why `update_policy` rules cannot be added to this zone, if so.
    pub fn update_rules_conflict(&self) -> Option<&'static str> {
        if self.zone_type != ZoneType::Primary {
            Some("the zone is a secondary; changes belong on its primary")
        } else if !self.update_keys.is_empty() {
            Some("the zone has update_keys, whose holders may change all of it; replace them by update_policy first")
        } else if self.update_policy.is_empty() && !self.update_acl.is_empty() {
            Some("the zone takes unsigned updates by address (update_acl alone); a rule would end that")
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum CatalogRole {
    Producer,
    Consumer,
}

/// DNSSEC signing settings for a primary zone.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct DnssecZoneConfig {
    /// Directory with private keys (`<zone>.<tag>.<ksk|zsk|csk>.key`), mode 0700.
    pub keys_dir: PathBuf,
    pub algorithm: dns_core::dnssec::KeyAlgorithm,
    /// Bring existing keys to `algorithm` automatically when it is changed (RFC 6781
    /// section 4.1.4). Off = `algorithm` only applies to the first key.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub algorithm_rollover: bool,
    /// Generate a combined signing key (CSK) when the directory holds none.
    pub auto_generate: bool,
    #[serde(with = "duration")]
    pub signature_validity: Duration,
    /// Re-sign when signatures expire sooner than this.
    #[serde(with = "duration")]
    pub resign_before: Duration,
    /// Authenticated denial of existence: `nsec` or `nsec3` (RFC 5155).
    pub denial: DenialMethod,
    /// NSEC3 extra iterations; RFC 9276 recommends 0.
    pub nsec3_iterations: u16,
    /// NSEC3 salt as hex; empty (recommended by RFC 9276) or `-` for none.
    pub nsec3_salt: String,
    /// NSEC3 opt-out: unsigned delegations get no NSEC3 record (large delegation-only zones).
    pub nsec3_opt_out: bool,
    /// Generate a KSK + ZSK pair instead of one CSK when the key directory is empty.
    pub split_keys: bool,
    /// Automatic ZSK rollover period (pre-publication); 0 = manual.
    #[serde(with = "duration")]
    pub zsk_lifetime: Duration,
    /// Automatic KSK/CSK rollover period (double-KSK with CDS); 0 = manual.
    #[serde(with = "duration")]
    pub ksk_lifetime: Duration,
    /// Time for a change to reach all secondaries (added to every rollover wait).
    #[serde(with = "duration")]
    pub propagation_delay: Duration,
    /// TTL of the DS RRset in the parent zone.
    #[serde(with = "duration")]
    pub parent_ds_ttl: Duration,
    /// Publish CDS/CDNSKEY (RFC 7344) for the KSK the parent should have a DS for.
    pub publish_cds: bool,
    /// Parent zone servers asked whether the new DS is published (KSK rollover).
    pub parental_agents: Vec<std::net::SocketAddr>,
}

/// Denial-of-existence method of a signed zone.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum DenialMethod {
    #[default]
    Nsec,
    Nsec3,
}

impl Default for DnssecZoneConfig {
    fn default() -> Self {
        Self {
            keys_dir: PathBuf::from("keys"),
            algorithm: dns_core::dnssec::KeyAlgorithm::Ed25519,
            algorithm_rollover: false,
            auto_generate: true,
            signature_validity: Duration::from_secs(14 * 86_400),
            resign_before: Duration::from_secs(7 * 86_400),
            denial: DenialMethod::Nsec,
            nsec3_iterations: 0,
            nsec3_salt: String::new(),
            nsec3_opt_out: false,
            split_keys: false,
            zsk_lifetime: Duration::ZERO,
            ksk_lifetime: Duration::ZERO,
            propagation_delay: Duration::from_secs(3600),
            parent_ds_ttl: Duration::from_secs(86_400),
            publish_cds: true,
            parental_agents: Vec::new(),
        }
    }
}

fn default_journal() -> usize {
    100
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum Strategy {
    RoundRobin,
    Fastest,
    #[default]
    Failover,
    Random,
    Priority,
}

/// An upstream address: `1.1.1.1:53`, `tcp://1.1.1.1:53`, `tls://1.1.1.1:853#cloudflare-dns.com`,
/// `https://dns.example/dns-query`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForwardZoneConfig {
    pub domain: String,
    pub upstreams: Vec<String>,
    #[serde(default)]
    pub strategy: Strategy,
    /// Optional client networks this rule applies to (empty = all).
    #[serde(default)]
    pub clients: Vec<String>,
    /// Fall back to local recursion if all upstreams fail.
    #[serde(default)]
    pub fallback_recursion: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct UpstreamsConfig {
    pub strategy: Strategy,
    /// `IP[:port]` (UDP+TCP), `tcp://IP`, `tls://IP[:853]#name` (DoT), `https://IP/path#name` (DoH).
    pub servers: Vec<String>,
    /// Extra CA certificates (PEM) trusted for DoT/DoH upstreams, e.g. a private CA of an
    /// internal resolver. Public resolvers need nothing: the Mozilla root store is built in.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_ca_file: Option<PathBuf>,
    #[serde(with = "duration::option", skip_serializing_if = "Option::is_none")]
    pub timeout: Option<Duration>,
    #[serde(with = "duration::option", skip_serializing_if = "Option::is_none")]
    pub health_check_interval: Option<Duration>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum DefaultResolution {
    /// Iterative resolution from the root.
    Recursive,
    /// Send to `upstreams`.
    Forward,
    /// Forward first, fall back to recursion when all upstreams fail.
    ForwardThenRecursive,
    /// No resolution beyond local zones (authoritative-only).
    #[default]
    Refuse,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct ResolutionConfig {
    pub default: DefaultResolution,
    /// Split-horizon views, evaluated in order; first matching view wins.
    pub views: Vec<ViewConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViewConfig {
    pub name: String,
    pub clients: Vec<String>,
    /// Resolution for this view's clients: `true` allows it (whatever
    /// `recursion.allowed_clients` says), `false` refuses it; unset = global rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recursion: Option<bool>,
    /// Default resolution of this view (else `resolution.default`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution: Option<DefaultResolution>,
    /// Forwarders of this view (else `upstreams.servers`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub upstreams: Vec<String>,
    /// Conditional forwarding of this view, checked before the global `forward_zones`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forward_zones: Vec<ForwardZoneConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct CacheConfig {
    pub enabled: bool,
    pub max_entries: usize,
    pub min_ttl: u32,
    pub max_ttl: u32,
    pub max_negative_ttl: u32,
    /// Serve expired data (RFC 8767) when upstreams fail. Off by default.
    pub serve_stale: bool,
    pub stale_ttl: u32,
    /// Cache of complete encoded answers (packet cache) answering repeated queries without
    /// parsing or lookup; 0 disables it. Bounded memory: about 0.3-1 KiB per entry.
    pub answer_entries: usize,
    /// How long an answer from a local zone is reused. Zone changes invalidate it at once;
    /// this only bounds the age. Resolved answers use their TTL (max 60 s).
    #[serde(with = "duration")]
    pub answer_max_age: Duration,
    /// Refresh popular entries in the background shortly before they expire.
    pub prefetch: bool,
    /// Keep the resolver/forwarder cache across restarts (`<data_dir>/cache.snapshot`).
    pub persist: bool,
    /// How often the snapshot is written while running (it is also written at shutdown);
    /// 0 = only at shutdown.
    #[serde(with = "duration")]
    pub persist_interval: Duration,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_entries: 100_000,
            min_ttl: 0,
            max_ttl: 86_400,
            max_negative_ttl: 3_600,
            serve_stale: false,
            stale_ttl: 30,
            answer_entries: 100_000,
            answer_max_age: Duration::from_secs(30),
            prefetch: true,
            persist: false,
            persist_interval: Duration::from_secs(600),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum BlockAction {
    #[default]
    Nxdomain,
    Refused,
    /// 0.0.0.0 / :: for A/AAAA, NODATA for other types.
    Null,
    /// Configured `block_address_v4/v6` for A/AAAA, NODATA otherwise.
    Address,
    /// NOERROR without data.
    Nodata,
}

/// Blocking rules for a group of clients (first matching entry wins).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ClientPolicyConfig {
    pub name: String,
    /// Addresses, networks or `acl:` names.
    pub clients: Vec<String>,
    /// Stable blocklist source IDs (or legacy names); empty = all lists.
    #[serde(default)]
    pub blocklists: Vec<String>,
    /// Query types answered with the block action for these clients (e.g. `ANY`, `AAAA`).
    #[serde(default)]
    pub block_types: Vec<String>,
    /// Override of `policy.block_action`.
    #[serde(default)]
    pub action: Option<BlockAction>,
    /// No blocking at all for these clients.
    #[serde(default)]
    pub exempt: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlocklistConfig {
    /// Stable source identifier (ASCII letters, digits, dash, underscore); empty for legacy YAML lists.
    #[serde(default)]
    pub id: String,
    pub name: String,
    /// Input grammar, independent from blocking semantics.
    #[serde(default)]
    pub format: BlocklistFormat,
    /// DNS blocking is the only supported source type. RPZ and hosts-map are separate subsystems.
    #[serde(default, rename = "type")]
    pub kind: BlocklistType,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    /// Local file (hosts format or one domain per line, `*.` for wildcard, `/re/` regex).
    #[serde(default)]
    pub file: Option<PathBuf>,
    /// Remote list URL (fetched by `easydns blocklists update`; cached to data_dir).
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Only queries of these types are blocked by this list (empty = all types).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub types: Vec<String>,
    /// Download interval of this list (overrides `policy.update_interval`).
    #[serde(default, with = "duration::option", skip_serializing_if = "Option::is_none")]
    #[serde(alias = "refresh_interval")]
    pub update_interval: Option<Duration>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum BlocklistFormat {
    #[default]
    Auto,
    DomainList,
    Hosts,
    AdguardFilter,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum BlocklistType {
    #[default]
    DomainList,
}

impl BlocklistConfig {
    pub fn key(&self) -> &str {
        if self.id.is_empty() { &self.name } else { &self.id }
    }
}

fn yes() -> bool {
    true
}

/// Hosts files answered locally (dnsmasq `addn-hosts` / reading `/etc/hosts`).
///
/// Every `address name [alias...]` line yields A/AAAA records for the names and a PTR
/// record for the address (first name). Names found here are answered before local
/// zones, forwarding and recursion, to clients allowed to resolve
/// (`recursion.allowed_clients`). Off while `files` is empty.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct HostsConfig {
    /// Files in hosts format, e.g. `["/etc/hosts", "/etc/hosts.d/*.hosts"]`. Relative paths
    /// are resolved against the configuration directory; `*`/`?` globs are allowed in the
    /// file name. A missing file is a warning, not an error (it is picked up once it appears).
    pub files: Vec<String>,
    /// TTL of the answers (dnsmasq `local-ttl`, default 0: clients do not cache them).
    pub ttl: u32,
    /// Domain appended to names without a dot (dnsmasq `expand-hosts` + `domain=`):
    /// with `domain: lan` the line `192.168.1.10 nas` answers both `nas` and `nas.lan`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// How often the files are checked for changes (modification time and size); changed
    /// files are re-read without a reload. `0s` turns it off (then only `easydns reload`).
    #[serde(with = "duration")]
    pub reload_interval: Duration,
}

impl Default for HostsConfig {
    fn default() -> Self {
        Self { files: Vec::new(), ttl: 0, domain: None, reload_interval: Duration::from_secs(5) }
    }
}

impl HostsConfig {
    pub fn enabled(&self) -> bool {
        !self.files.is_empty()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PolicyConfig {
    #[serde(default = "yes")]
    pub enabled: bool,
    pub blocklists: Vec<BlocklistConfig>,
    pub allowlist: Vec<String>,
    pub block_action: BlockAction,
    pub block_address_v4: std::net::Ipv4Addr,
    pub block_address_v6: std::net::Ipv6Addr,
    pub block_ttl: u32,
    /// Clients exempt from blocking.
    pub exempt_clients: Vec<String>,
    pub log_blocked: bool,
    /// Built-in scheduler: download remote lists (`url`) this often; 0 = off (use
    /// `easydns blocklists update` from a timer instead).
    #[serde(with = "duration")]
    pub update_interval: Duration,
    /// Extra CA certificate(s) trusted for list downloads (private list servers).
    pub update_ca_file: Option<PathBuf>,
    /// Query types blocked for every client (e.g. `ANY`).
    pub block_types: Vec<String>,
    /// Per-subnet rules (lists, types, action); first match wins.
    pub client_policies: Vec<ClientPolicyConfig>,
    /// Response policy zones, checked in this order before block lists.
    pub rpz: Vec<RpzConfig>,
}

/// A response policy zone (a zone from `zones:`, primary file or secondary feed).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RpzConfig {
    pub zone: String,
    /// `given` (the zone's own actions), or override: `nxdomain`, `nodata`, `passthru`,
    /// `drop`, `tcp-only`, `cname` (with `cname_target`), `disabled` (log only).
    #[serde(default)]
    pub policy: RpzPolicy,
    #[serde(default)]
    pub cname_target: Option<String>,
    #[serde(default = "yes")]
    pub log: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum RpzPolicy {
    #[default]
    Given,
    Nxdomain,
    Nodata,
    Passthru,
    Drop,
    TcpOnly,
    Cname,
    Disabled,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            blocklists: Vec::new(),
            allowlist: Vec::new(),
            block_action: BlockAction::Nxdomain,
            block_address_v4: std::net::Ipv4Addr::UNSPECIFIED,
            block_address_v6: std::net::Ipv6Addr::UNSPECIFIED,
            block_ttl: 60,
            exempt_clients: Vec::new(),
            log_blocked: true,
            update_interval: Duration::ZERO,
            update_ca_file: None,
            block_types: Vec::new(),
            client_policies: Vec::new(),
            rpz: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct RateLimitConfig {
    pub enabled: bool,
    /// Sustained queries/second per client IP (IPv4 /32, IPv6 /56).
    pub per_client_qps: u32,
    pub burst: u32,
    /// Server-wide UDP query ceiling; 0 (default) = no global limit, only per-client limits.
    pub global_qps: u32,
    /// Every Nth limited UDP query gets a truncated answer (RRL "slip"), others dropped.
    pub slip: u32,
    pub exempt_clients: Vec<String>,
    /// Response rate limiting (BIND RRL): limits identical responses per client prefix,
    /// against reflection/amplification with spoofed sources. Off by default.
    pub responses: ResponseRateLimitConfig,
}

/// Response rate limiting (UDP only), per (client prefix, response class, name, type).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct ResponseRateLimitConfig {
    pub enabled: bool,
    /// Positive answers per second for one name/type to one prefix.
    pub responses_per_second: u32,
    /// NXDOMAIN per second per zone and prefix (0 = as `responses_per_second`).
    pub nxdomains_per_second: u32,
    /// NODATA per second per zone, type and prefix (0 = as `responses_per_second`).
    pub nodata_per_second: u32,
    /// Referrals per second per delegation and prefix (0 = as `responses_per_second`).
    pub referrals_per_second: u32,
    /// SERVFAIL/REFUSED/FORMERR per second per prefix (0 = as `responses_per_second`).
    pub errors_per_second: u32,
    /// Seconds over which excess is remembered (a limited prefix recovers after this long).
    pub window: u32,
    /// Every Nth limited response is sent truncated (TC=1) instead of dropped; 0 = drop all.
    pub slip: u32,
    pub ipv4_prefix_length: u8,
    pub ipv6_prefix_length: u8,
    pub exempt_clients: Vec<String>,
}

impl Default for ResponseRateLimitConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            responses_per_second: 10,
            nxdomains_per_second: 0,
            nodata_per_second: 0,
            referrals_per_second: 0,
            errors_per_second: 0,
            window: 15,
            slip: 2,
            ipv4_prefix_length: 24,
            ipv6_prefix_length: 56,
            exempt_clients: vec!["127.0.0.0/8".into(), "::1/128".into()],
        }
    }
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            per_client_qps: 200,
            burst: 400,
            global_qps: 0,
            slip: 2,
            exempt_clients: vec!["127.0.0.0/8".into(), "::1/128".into()],
            responses: ResponseRateLimitConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct TlsConfig {
    pub cert_file: Option<PathBuf>,
    pub key_file: Option<PathBuf>,
    /// DNS-over-TLS listeners (e.g. `0.0.0.0:853`).
    pub dot_listen: Vec<SocketAddr>,
    /// DNS-over-HTTPS listeners (e.g. `0.0.0.0:443`).
    pub doh_listen: Vec<SocketAddr>,
    /// Serve DoH over plain HTTP (only behind a TLS-terminating reverse proxy!).
    pub doh_plaintext_behind_proxy: bool,
    /// Reverse proxies (addresses, networks, `acl:<name>`) whose `doh_client_header` is
    /// believed; empty = the client is whoever is connected.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub doh_trusted_proxies: Vec<String>,
    /// Header with the address of the client.
    pub doh_client_header: ClientHeader,
    /// DNS-over-QUIC listeners (RFC 9250, UDP, e.g. `0.0.0.0:853`).
    pub doq_listen: Vec<SocketAddr>,
    /// DNS-over-HTTP/3 listeners (UDP, e.g. `0.0.0.0:443`).
    pub doh3_listen: Vec<SocketAddr>,
}

/// Where a trusted proxy puts the address of its client.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum ClientHeader {
    #[default]
    XForwardedFor,
    XRealIp,
}

/// DNS64: AAAA records made from A records.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Dns64Config {
    /// The prefix the NAT64 gateway translates: /32, /40, /48, /56, /64 or /96.
    #[serde(default = "default_dns64_prefix")]
    pub prefix: ipnet::Ipv6Net,
    /// Clients that get such addresses.
    pub clients: Vec<String>,
    /// Real AAAA records in these networks do not count.
    #[serde(default = "default_dns64_exclude")]
    pub exclude: Vec<ipnet::Ipv6Net>,
    /// IPv4 addresses that are not translated.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_ipv4: Vec<ipnet::Ipv4Net>,
    /// Also for answers proven by DNSSEC to clients that ask for the proof (they will take
    /// the made-up address for a forgery).
    #[serde(default)]
    pub break_dnssec: bool,
}

fn default_dns64_prefix() -> ipnet::Ipv6Net {
    ipnet::Ipv6Net::new_assert(std::net::Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0), 96)
}

fn default_dns64_exclude() -> Vec<ipnet::Ipv6Net> {
    vec![ipnet::Ipv6Net::new_assert(std::net::Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0), 96)]
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ApiRole {
    Admin,
    ReadOnly,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiTokenConfig {
    pub name: String,
    pub role: ApiRole,
    /// `env:VAR`, `file:/path` or `sha256:<hex>` (hash of the token).
    pub token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ApiConfig {
    pub enabled: bool,
    /// Serve the API over TCP on `listen` (for the web panel, scripts, remote access).
    pub tcp: bool,
    /// Default 127.0.0.1:9953 (loopback, non-standard port).
    pub listen: SocketAddr,
    /// Local control socket (UNIX domain), relative to `data_dir`; `null` = none. Access is
    /// granted by the socket's file permissions (mode 0660: the server's user and group,
    /// and root); callers need no token and get the admin role. The `easydns` CLI uses it
    /// when it exists.
    pub socket: Option<PathBuf>,
    pub auth_required: bool,
    /// Create `<data_dir>/control.token` (mode 0640) on start and accept it as an admin
    /// token. The `easydns` CLI reads it automatically, so local administration works
    /// after installation without generating or passing a key; access is controlled by
    /// file permissions (root and the `easydns` group).
    pub local_token: bool,
    pub tokens: Vec<ApiTokenConfig>,
    pub allowed_clients: Vec<String>,
    pub requests_per_minute: u32,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            tcp: true,
            listen: SocketAddr::from(([127, 0, 0, 1], 9953)),
            socket: Some(PathBuf::from(CONTROL_SOCKET_FILE)),
            auth_required: true,
            local_token: true,
            tokens: Vec::new(),
            allowed_clients: vec!["127.0.0.0/8".into(), "::1/128".into()],
            requests_per_minute: 600,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct MetricsConfig {
    pub enabled: bool,
    pub listen: SocketAddr,
}

impl Default for MetricsConfig {
    fn default() -> Self {
        Self { enabled: true, listen: SocketAddr::from(([127, 0, 0, 1], 9090)) }
    }
}

/// Changes made through the REST API, persisted in `<data_dir>/api-overlay.yaml`.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ApiOverlay {
    pub zones: Vec<ZoneConfig>,
    pub upstreams: Vec<String>,
    pub allowlist: Option<Vec<String>>,
    pub block_action: Option<BlockAction>,
    pub block_rules: Vec<String>,
    /// API-owned feeds; YAML-owned sources are immutable via API.
    pub blocklist_sources: Vec<BlocklistConfig>,
    pub policy_enabled: Option<bool>,
    pub client_policies: Option<Vec<ClientPolicyConfig>>,
    #[serde(default, with = "duration::option", skip_serializing_if = "Option::is_none")]
    pub policy_update_interval: Option<Duration>,
    /// Runtime query logging configuration updated by API/CLI.
    pub resolver_query_logging: Option<QueryLoggingConfig>,
    /// Explicit split of authoritative-zone events into their own log.
    pub zone_query_logging: Option<QueryLoggingConfig>,
    /// API-owned named ACLs. File-owned definitions cannot be overwritten by REST.
    pub acls: std::collections::BTreeMap<String, Vec<String>>,
    /// API-owned views, appended after file-defined views (ordering is significant).
    pub views: Vec<ViewConfig>,
    /// Optional complete rate-limit override; DELETE restores file configuration.
    pub rate_limit: Option<RateLimitConfig>,
    /// TSIG keys made through the API; the secrets are in files of their own.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<KeyConfig>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub negative_trust_anchors: Vec<NegativeTrustAnchor>,
    /// By zone name (lower case, with the final dot).
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub zone_additions: std::collections::BTreeMap<String, ZoneAddition>,
}

/// CLI-level overrides (highest precedence).
#[derive(Debug, Clone, Default)]
pub struct Overrides {
    pub listen: Vec<SocketAddr>,
    pub log_level: Option<String>,
    pub data_dir: Option<PathBuf>,
    pub api_listen: Option<SocketAddr>,
}

impl Config {
    /// Parse a configuration document (YAML is a superset of JSON).
    pub fn from_str_any(text: &str, origin: &str) -> Result<Self, ConfigError> {
        let trimmed = text.trim_start();
        let cfg: Config = if trimmed.starts_with('{') {
            serde_json::from_str(text).map_err(|e| ConfigError::Parse {
                file: origin.into(),
                line: Some(e.line()),
                message: e.to_string(),
            })?
        } else {
            serde_norway::from_str(text).map_err(|e| ConfigError::Parse {
                file: origin.into(),
                line: e.location().map(|l| l.line()),
                message: e.to_string(),
            })?
        };
        Ok(cfg)
    }

    /// Load from a file, apply ENV overrides, resolve relative paths, validate.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text =
            std::fs::read_to_string(path).map_err(|e| ConfigError::Io { file: path.display().to_string(), message: e.to_string() })?;
        let mut cfg = Self::from_str_any(&text, &path.display().to_string())?;
        if cfg.server.base_dir.is_none() {
            cfg.server.base_dir = path.parent().map(Path::to_path_buf);
        }
        cfg.expand_includes(path)?;
        cfg.apply_env(|k| std::env::var(k).ok())?;
        cfg.merge_api_overlay()?;
        Ok(cfg)
    }

    /// Load with full precedence: file < ENV < CLI overrides, then the API overlay
    /// (which lives in the effective data directory).
    pub fn load_with(path: &Path, overrides: &Overrides) -> Result<Self, ConfigError> {
        let text =
            std::fs::read_to_string(path).map_err(|e| ConfigError::Io { file: path.display().to_string(), message: e.to_string() })?;
        let mut cfg = Self::from_str_any(&text, &path.display().to_string())?;
        if cfg.server.base_dir.is_none() {
            cfg.server.base_dir = path.parent().map(Path::to_path_buf);
        }
        cfg.expand_includes(path)?;
        cfg.apply_env(|k| std::env::var(k).ok())?;
        cfg.apply_overrides(overrides);
        cfg.merge_api_overlay()?;
        Ok(cfg)
    }

    /// Read every `include:` file (recursively, max depth 8) and merge its zones, keys,
    /// ACLs and forward zones into this configuration. Zones remember their source file.
    pub fn expand_includes(&mut self, main: &Path) -> Result<(), ConfigError> {
        let main_s = main.display().to_string();
        for z in &mut self.zones {
            z.source.get_or_insert_with(|| main_s.clone());
        }
        let base = main.parent().map(Path::to_path_buf).unwrap_or_default();
        let patterns = std::mem::take(&mut self.include);
        let mut seen = std::collections::HashSet::new();
        if let Ok(c) = std::fs::canonicalize(main) {
            seen.insert(c);
        }
        self.include_patterns(&patterns, &base, &main_s, 0, &mut seen)?;
        self.include = patterns;
        Ok(())
    }

    fn include_patterns(
        &mut self,
        patterns: &[String],
        base: &Path,
        from: &str,
        depth: u32,
        seen: &mut std::collections::HashSet<PathBuf>,
    ) -> Result<(), ConfigError> {
        if depth > 8 {
            return Err(ConfigError::Io { file: from.into(), message: "include nesting deeper than 8 levels".into() });
        }
        for pat in patterns {
            for file in include::expand(base, pat).map_err(|m| ConfigError::Io { file: from.into(), message: m })? {
                let canon = std::fs::canonicalize(&file).unwrap_or_else(|_| file.clone());
                if !seen.insert(canon) {
                    return Err(ConfigError::Io {
                        file: from.into(),
                        message: format!("{} is included twice (or recursively)", file.display()),
                    });
                }
                let fname = file.display().to_string();
                let text = std::fs::read_to_string(&file).map_err(|e| ConfigError::Io { file: fname.clone(), message: e.to_string() })?;
                let inc = include::parse(&text, &fname)?;
                for mut z in inc.zones {
                    z.source = Some(fname.clone());
                    self.zones.push(z);
                }
                self.keys.extend(inc.keys);
                self.forward_zones.extend(inc.forward_zones);
                self.import_warnings.extend(inc.warnings);
                for (name, list) in inc.acls {
                    if self.acls.contains_key(&name) {
                        return Err(ConfigError::Io { file: fname.clone(), message: format!("ACL '{name}' is already defined") });
                    }
                    self.acls.insert(name, list);
                }
                let nested_base = file.parent().map(Path::to_path_buf).unwrap_or_default();
                self.include_patterns(&inc.include, &nested_base, &fname, depth + 1, seen)?;
            }
        }
        Ok(())
    }

    /// Path of the overlay file holding changes made through the REST API.
    pub fn overlay_path(&self) -> PathBuf {
        self.data_dir().join("api-overlay.yaml")
    }

    /// Load the API overlay (empty when absent).
    pub fn load_overlay(&self) -> Result<ApiOverlay, ConfigError> {
        let p = self.overlay_path();
        // Only a missing overlay means an empty API configuration. Permission,
        // disk and encoding errors must not be interpreted as an empty overlay:
        // doing so could erase API-managed resources on the next write.
        let text = match std::fs::read_to_string(&p) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(ApiOverlay::default()),
            Err(e) => return Err(ConfigError::Io { file: p.display().to_string(), message: e.to_string() }),
        };
        serde_norway::from_str(&text).map_err(|e| ConfigError::Parse {
            file: p.display().to_string(),
            line: e.location().map(|l| l.line()),
            message: e.to_string(),
        })
    }

    /// Merge changes made through the API (`<data_dir>/api-overlay.yaml`).
    pub fn merge_api_overlay(&mut self) -> Result<(), ConfigError> {
        // Capture ownership from the file/includes *before* merging overlay data.
        self.file_acls = self.acls.keys().cloned().collect();
        self.file_views = self.resolution.views.iter().map(|v| v.name.clone()).collect();
        let o = self.load_overlay()?;
        for z in o.zones {
            if !self.zones.iter().any(|c| c.name.trim_end_matches('.').eq_ignore_ascii_case(z.name.trim_end_matches('.'))) {
                self.zones.push(z);
            }
        }
        for mut k in o.keys {
            if !self.keys.iter().any(|c| same_name(&c.name, &k.name)) {
                k.from_api = true;
                self.keys.push(k);
            }
        }
        self.recursion.api_negative_trust_anchors = o.negative_trust_anchors;
        for (name, add) in o.zone_additions {
            for z in self.zones.iter_mut().filter(|z| same_name(&z.name, &name) && z.zone_type == ZoneType::Primary) {
                if z.dnssec.is_none() && add.dnssec.is_some() {
                    z.dnssec = add.dnssec.clone();
                    z.api_dnssec = true;
                }
                if add.update_policy.is_empty() {
                    continue;
                }
                if let Some(why) = z.update_rules_conflict() {
                    self.import_warnings.push(format!("zone {name}: update rules set through the API are not used: {why}"));
                    continue;
                }
                for r in &add.update_policy {
                    let rule = update_policy::UpdateRule::parse(r)
                        .map_err(|message| ConfigError::Parse { file: "api-overlay.yaml".into(), line: None, message })?;
                    z.update_policy.push(rule);
                    z.api_update_rules += 1;
                }
            }
        }
        for u in o.upstreams {
            if !self.upstreams.servers.contains(&u) {
                self.upstreams.servers.push(u);
            }
        }
        // Preserve the separation between file-owned and API-owned resources.
        for (name, clients) in o.acls {
            if !self.acls.contains_key(&name) {
                self.acls.insert(name, clients);
            }
        }
        for view in o.views {
            if !self.resolution.views.iter().any(|v| v.name == view.name) {
                self.resolution.views.push(view);
            }
        }
        if let Some(rate) = o.rate_limit {
            self.rate_limit = rate;
        }
        if let Some(a) = o.allowlist {
            self.policy.allowlist = a;
        }
        if let Some(v) = o.policy_enabled {
            self.policy.enabled = v;
        }
        if let Some(v) = o.client_policies {
            self.policy.client_policies = v;
        }
        if let Some(v) = o.policy_update_interval {
            self.policy.update_interval = v;
        }
        if let Some(v) = o.resolver_query_logging {
            self.logging.resolver_query = v;
        }
        if let Some(v) = o.zone_query_logging {
            self.logging.zone_query = v;
        }
        for source in o.blocklist_sources {
            if !self.policy.blocklists.iter().any(|b| b.key() == source.key()) {
                self.policy.blocklists.push(source);
            }
        }
        if let Some(a) = o.block_action {
            self.policy.block_action = a;
        }
        if !o.block_rules.is_empty() {
            self.policy.blocklists.push(BlocklistConfig {
                name: "api".into(),
                id: "api".into(),
                format: BlocklistFormat::DomainList,
                kind: BlocklistType::DomainList,
                description: None,
                tags: Vec::new(),
                file: Some(self.data_dir().join("blocklists").join("api.txt")),
                url: None,
                category: Some("api".into()),
                enabled: true,
                types: Vec::new(),
                update_interval: None,
            });
        }
        Ok(())
    }

    /// Apply `EASYDNS_*` environment overrides.
    pub fn apply_env(&mut self, get: impl Fn(&str) -> Option<String>) -> Result<(), ConfigError> {
        if let Some(v) = get("EASYDNS_LISTEN") {
            let mut out = Vec::new();
            for a in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                out.push(
                    a.parse()
                        .map_err(|_| ConfigError::Env { var: "EASYDNS_LISTEN".into(), message: format!("invalid socket address '{a}'") })?,
                );
            }
            self.server.listen = out;
        }
        if let Some(v) = get("EASYDNS_LOG_LEVEL") {
            self.logging.level = v;
        }
        if let Some(v) = get("EASYDNS_DATA_DIR") {
            self.server.data_dir = v.into();
        }
        if let Some(v) = get("EASYDNS_API_LISTEN") {
            self.api.listen = v
                .parse()
                .map_err(|_| ConfigError::Env { var: "EASYDNS_API_LISTEN".into(), message: format!("invalid socket address '{v}'") })?;
        }
        Ok(())
    }

    /// Apply CLI overrides.
    pub fn apply_overrides(&mut self, o: &Overrides) {
        if !o.listen.is_empty() {
            self.server.listen = o.listen.clone();
        }
        if let Some(l) = &o.log_level {
            self.logging.level = l.clone();
        }
        if let Some(d) = &o.data_dir {
            self.server.data_dir = d.clone();
        }
        if let Some(a) = o.api_listen {
            self.api.listen = a;
        }
    }

    /// Expand `hosts.files` (paths relative to the config directory, `*`/`?` globs in the
    /// file name). Returns the existing files (sorted per pattern, without duplicates) and
    /// the literal paths that do not exist.
    pub fn hosts_file_paths(&self) -> (Vec<PathBuf>, Vec<PathBuf>) {
        let base = self.server.base_dir.clone().unwrap_or_default();
        let (mut found, mut missing) = (Vec::new(), Vec::new());
        for pat in &self.hosts.files {
            match include::expand(&base, pat) {
                Ok(v) => {
                    for f in v {
                        if !found.contains(&f) {
                            found.push(f);
                        }
                    }
                }
                Err(_) => missing.push(self.resolve_path(Path::new(pat))),
            }
        }
        (found, missing)
    }

    /// Resolve a path relative to the config file directory.
    pub fn resolve_path(&self, p: &Path) -> PathBuf {
        if p.is_absolute() {
            return p.to_path_buf();
        }
        match &self.server.base_dir {
            Some(b) => b.join(p),
            None => p.to_path_buf(),
        }
    }

    /// Local control token file used by the CLI (`api.local_token`).
    pub fn control_token_path(&self) -> PathBuf {
        self.data_dir().join(CONTROL_TOKEN_FILE)
    }

    /// Path of the local control socket, if enabled (relative paths are under `data_dir`).
    pub fn control_socket_path(&self) -> Option<PathBuf> {
        if !self.api.enabled {
            return None;
        }
        self.api.socket.as_ref().map(|p| if p.is_absolute() { p.clone() } else { self.data_dir().join(p) })
    }

    /// Data directory (resolved).
    pub fn data_dir(&self) -> PathBuf {
        self.resolve_path(&self.server.data_dir)
    }

    /// Resolve a zone `file:`. Relative paths are relative to the data directory
    /// (`zones/primary/example.com.zone` -> `<data_dir>/zones/primary/example.com.zone`). For configurations
    /// written before this rule, a relative path that exists only relative to the config
    /// directory is still accepted.
    pub fn zone_file_path(&self, p: &Path) -> PathBuf {
        if p.is_absolute() {
            return p.to_path_buf();
        }
        // lexical normalisation: `../x` must work before the data directory exists
        let in_data = normalize(&self.data_dir().join(p));
        if !in_data.exists() {
            let legacy = self.resolve_path(p);
            if legacy.is_file() {
                return legacy;
            }
        }
        in_data
    }

    /// Expand an ACL list (CIDRs, bare IPs, `acl:<name>`, `any`, `none`) into networks.
    pub fn expand_acl(&self, items: &[String]) -> Result<Vec<IpNet>, String> {
        let mut out = Vec::new();
        self.expand_acl_inner(items, &mut out, 0)?;
        Ok(out)
    }

    fn expand_acl_inner(&self, items: &[String], out: &mut Vec<IpNet>, depth: u32) -> Result<(), String> {
        if depth > 8 {
            return Err("ACL references nested too deeply (loop?)".into());
        }
        for it in items {
            let s = it.trim();
            if let Some(name) = s.strip_prefix("acl:") {
                let list = self.acls.get(name).ok_or_else(|| format!("unknown ACL '{name}'"))?;
                self.expand_acl_inner(list, out, depth + 1)?;
            } else if s == "any" {
                out.push("0.0.0.0/0".parse().map_err(|_| "acl")?);
                out.push("::/0".parse().map_err(|_| "acl")?);
            } else if s == "none" {
            } else if let Ok(n) = s.parse::<IpNet>() {
                out.push(n.trunc());
            } else if let Ok(ip) = s.parse::<std::net::IpAddr>() {
                out.push(IpNet::from(ip));
            } else {
                return Err(format!("invalid ACL entry '{s}'"));
            }
        }
        Ok(())
    }

    /// Resolve a secret reference (`env:`, `file:`, `base64:`).
    pub fn resolve_secret(&self, reference: &str) -> Result<String, String> {
        if let Some(var) = reference.strip_prefix("env:") {
            std::env::var(var).map_err(|_| format!("environment variable {var} is not set"))
        } else if let Some(p) = reference.strip_prefix("file:") {
            let path = self.resolve_path(Path::new(p));
            std::fs::read_to_string(&path)
                .map(|s| s.trim().to_string())
                .map_err(|e| format!("cannot read secret file {}: {e}", path.display()))
        } else if let Some(v) = reference.strip_prefix("base64:") {
            Ok(v.to_string())
        } else {
            Err("secret must be a reference: env:VAR, file:/path or base64:<value>".into())
        }
    }

    /// Build the TSIG key ring.
    pub fn key_ring(&self) -> Result<dns_core::tsig::KeyRing, String> {
        let mut ring = dns_core::tsig::KeyRing::default();
        for k in &self.keys {
            let secret = self.resolve_secret(&k.secret).map_err(|e| format!("key {}: {e}", k.name))?;
            let key = k.build(&secret).map_err(|e| e.to_string())?;
            ring.insert(key);
        }
        Ok(ring)
    }

    /// Secrets of server cookies, the signing one first; empty = none configured.
    pub fn cookie_secrets(&self) -> Result<Vec<dns_core::cookie::Secret>, String> {
        let c = &self.server.cookies;
        c.secret.iter().chain(&c.previous_secrets).map(|r| dns_core::cookie::Secret::parse(&self.resolve_secret(r)?)).collect()
    }

    /// Validate; returns all issues found (errors and warnings).
    pub fn validate(&self) -> Vec<ValidationIssue> {
        validate::validate(self)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn default_query_categories_are_zero_and_explicit_categories_survive_roundtrip() {
        let mut cfg = Config::default();
        assert!(!cfg.logging.resolver_query.enabled);
        assert!(!cfg.logging.resolver_query.include.allowed);
        assert!(!cfg.logging.resolver_query.include.blocked);
        assert!(!cfg.logging.resolver_query.include.cached);
        assert!(!cfg.logging.resolver_query.include.errors);
        cfg.logging.resolver_query.enabled = true;
        cfg.logging.resolver_query.include.blocked = true;
        cfg.logging.resolver_query.include.errors = true;
        let text = serde_norway::to_string(&cfg.logging).unwrap();
        let parsed: LoggingConfig = serde_norway::from_str(&text).unwrap();
        assert!(parsed.resolver_query.enabled && parsed.resolver_query.include.blocked && parsed.resolver_query.include.errors);
        assert!(!parsed.resolver_query.include.allowed && !parsed.resolver_query.include.cached);
    }

    #[test]
    fn logging_uses_only_resolver_query_and_zone_query() {
        let cfg: super::Config = serde_norway::from_str("logging:\n  resolver_query:\n    enabled: true\n    include: { blocked: true }\n  zone_query:\n    enabled: true\n    path: zone-query.log\n    include: { allowed: true }\n").unwrap();
        assert!(cfg.logging.resolver_query.enabled);
        assert!(cfg.logging.resolver_query.include.blocked);
        assert!(cfg.logging.zone_query.enabled);
        assert!(cfg.logging.zone_query.include.allowed);
        assert_ne!(cfg.logging.resolver_query.path, cfg.logging.zone_query.path);
        let minimal: super::Config = serde_norway::from_str("logging:\n  zone_query: { enabled: true }\n").unwrap();
        assert_eq!(minimal.logging.zone_query.path, std::path::PathBuf::from("zone-query.log"));
        assert!(minimal.logging.zone_query.enabled && minimal.logging.zone_query.include.allowed);
        assert!(minimal.logging.zone_query.include.cached);
        let only_blocked: super::Config = serde_norway::from_str("logging:\n  zone_query:\n    enabled: true\n    include: { blocked: true }\n").unwrap();
        assert!(only_blocked.logging.zone_query.include.blocked);
        assert!(!only_blocked.logging.zone_query.include.allowed);
        assert!(serde_norway::from_str::<super::Config>("logging:\n  query: { enabled: true }\n").is_err());
        assert!(serde_norway::from_str::<super::Config>("logging:\n  query_log: true\n").is_err());
    }

    #[test]
    fn hosts_section_parses_and_validates() {
        let c: super::Config =
            serde_norway::from_str("hosts: { files: [/etc/hosts, /nonexistent/x.hosts], ttl: 60, domain: lan, reload_interval: 2s }\n")
                .unwrap();
        assert!(c.hosts.enabled());
        assert_eq!(c.hosts.ttl, 60);
        assert_eq!(c.hosts.reload_interval, std::time::Duration::from_secs(2));
        let issues = c.validate();
        assert!(issues.iter().any(|i| i.path == "hosts.files" && !i.is_error()), "{issues:?}");
        let bad: super::Config = serde_norway::from_str("hosts: { files: [/etc/hosts], domain: \"a..b\" }\n").unwrap();
        assert!(bad.validate().iter().any(|i| i.path == "hosts.domain" && i.is_error()));
        assert!(!super::Config::default().hosts.enabled());
    }

    #[test]
    fn zone_path_with_parent_dir_before_data_dir_exists() {
        let d = std::env::temp_dir().join(format!("edns-zp-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("z.zone"), "x").unwrap();
        let mut c = super::Config::default();
        c.server.base_dir = Some(d.clone());
        c.server.data_dir = "not-created-yet".into();
        assert_eq!(c.zone_file_path(std::path::Path::new("../z.zone")), d.join("z.zone"));
        assert_eq!(c.zone_file_path(std::path::Path::new("zones/a.zone")), d.join("not-created-yet/zones/a.zone"));
        let _ = std::fs::remove_dir_all(&d);
    }

    use super::*;

    #[test]
    fn acl_api_overlay_roundtrips_with_missing_or_null_optional_interval() {
        let mut overlay = ApiOverlay::default();
        overlay.acls.insert("trusted".into(), vec!["192.0.2.0/24".into()]);
        let serialized = serde_norway::to_string(&overlay).unwrap();
        assert!(!serialized.contains("policy_update_interval:"), "{serialized}");
        let parsed: ApiOverlay = serde_norway::from_str(&serialized).unwrap();
        assert_eq!(parsed.acls.get("trusted").unwrap(), &vec!["192.0.2.0/24".to_string()]);
        assert!(parsed.policy_update_interval.is_none());

        // Older overlay versions have already saved this field as null.
        let legacy = format!("policy_update_interval: null\n{serialized}");
        let restored: ApiOverlay = serde_norway::from_str(&legacy).unwrap();
        assert_eq!(restored.acls.get("trusted"), parsed.acls.get("trusted"));
        assert!(restored.policy_update_interval.is_none());
    }

    #[test]
    fn overlay_io_errors_must_not_erase_api_resources() {
        use std::time::{SystemTime, UNIX_EPOCH};
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("easydns-overlay-io-{}-{nonce}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = Config::default();
        cfg.server.data_dir = dir.clone();
        // Missing overlay is the only case in which an empty overlay is safe.
        assert!(cfg.load_overlay().unwrap().zones.is_empty());
        // Invalid UTF-8 produces ErrorKind::InvalidData and must propagate.
        std::fs::write(cfg.overlay_path(), [0xffu8, 0xfe]).unwrap();
        assert!(matches!(cfg.load_overlay(), Err(ConfigError::Io { .. })));
        let _ = std::fs::remove_dir_all(&dir);
    }

    const SAMPLE: &str = r#"
server:
  mode: hybrid
  listen: ["127.0.0.1:5353"]
recursion:
  enabled: true
  allowed_clients: ["127.0.0.0/8", "acl:lan"]
acls:
  lan: ["192.168.0.0/16"]
zones:
  - name: example.net
    type: slave
    primaries: ["192.0.2.1:53"]
    transfer:
      prefer: ixfr
      timeout: 30s
forward_zones:
  - domain: corp.internal
    upstreams: ["192.168.1.1:53"]
upstreams:
  strategy: fastest
  servers: ["1.1.1.1:53", "tls://9.9.9.9#dns.quad9.net"]
resolution:
  default: recursive
"#;

    #[test]
    fn parse_sample() {
        let c = Config::from_str_any(SAMPLE, "t").unwrap();
        assert_eq!(c.zones[0].zone_type, ZoneType::Secondary);
        assert_eq!(c.zones[0].transfer.timeout.as_secs(), 30);
        let issues = c.validate();
        let errs: Vec<_> = issues.iter().filter(|i| i.is_error()).collect();
        assert!(errs.is_empty(), "{errs:?}");
        let acl = c.expand_acl(&c.recursion.allowed_clients).unwrap();
        assert_eq!(acl.len(), 2);
    }

    #[test]
    fn unknown_field_rejected_with_line() {
        let e = Config::from_str_any("server:\n  lisen: []\n", "c.yaml").unwrap_err();
        let s = e.to_string();
        assert!(s.contains("c.yaml:2"), "{s}");
        assert!(s.contains("lisen"));
    }

    #[test]
    fn detects_errors() {
        let y = r#"
server: { mode: recursive }
zones:
  - { name: "bad..name", type: primary }
  - { name: example.org, type: secondary }
resolution: { default: forward }
api: { listen: "0.0.0.0:8080", auth_required: false }
"#;
        let c = Config::from_str_any(y, "t").unwrap();
        let issues = c.validate();
        let paths: Vec<_> = issues.iter().filter(|i| i.is_error()).map(|i| i.path.clone()).collect();
        for p in ["zones[0].name", "zones[0].file", "zones[1].primaries", "resolution.default", "server.mode", "api.auth_required"] {
            assert!(paths.iter().any(|x| x == p), "missing {p} in {paths:?}");
        }
    }

    #[test]
    fn env_and_cli_precedence() {
        let mut c = Config::from_str_any(SAMPLE, "t").unwrap();
        c.apply_env(|k| (k == "EASYDNS_LISTEN").then(|| "127.0.0.1:1053".into())).unwrap();
        assert_eq!(c.server.listen[0].port(), 1053);
        c.apply_overrides(&Overrides { listen: vec!["127.0.0.1:2053".parse().unwrap()], ..Default::default() });
        assert_eq!(c.server.listen[0].port(), 2053);
        assert!(c.apply_env(|k| (k == "EASYDNS_LISTEN").then(|| "nope".into())).is_err());
    }

    #[test]
    fn open_resolver_warns() {
        let c =
            Config::from_str_any("recursion: { enabled: true, allowed_clients: [any] }\nresolution: {default: recursive}", "t").unwrap();
        assert!(c.validate().iter().any(|i| i.path == "recursion.allowed_clients" && !i.is_error()));
    }
}
