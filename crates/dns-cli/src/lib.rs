//! `easydns` (short: `edns`) - run and administer an EasyDNS server.
//!
//! Exit codes: 0 ok, 1 runtime/operation error, 2 invalid usage or configuration,
//! 3 cannot reach the local API.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

mod backup;
mod http;
mod zonecreate;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{CommandFactory, Parser, Subcommand};
use dns_config::{Config, Overrides};
use serde_json::Value;

const VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), " (commit ", env!("EASYDNS_COMMIT"), ")");

#[derive(Parser)]
#[command(name = "easydns", version = VERSION, about = "EasyDNS server and administration tool")]
struct Cli {
    /// Configuration file
    #[arg(short, long, global = true, env = "EASYDNS_CONFIG", default_value = "/etc/easydns/config.yaml")]
    config: PathBuf,
    /// API base URL for admin commands (default: from config api.listen)
    #[arg(long, global = true, env = "EASYDNS_API")]
    api: Option<String>,
    /// API bearer token
    #[arg(long, global = true, env = "EASYDNS_API_TOKEN", hide_env_values = true)]
    token: Option<String>,
    /// Output JSON
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the server
    Run {
        /// Override listen addresses (repeatable)
        #[arg(long)]
        listen: Vec<SocketAddr>,
        #[arg(long)]
        log_level: Option<String>,
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
    /// Validate configuration and zone files offline
    CheckConfig,
    /// Configuration helpers
    Config {
        #[command(subcommand)]
        cmd: ConfigCmd,
    },
    /// Server status (via API)
    Status,
    /// Print version
    Version,
    /// Query through the local server (via API)
    Query {
        name: String,
        #[arg(default_value = "A")]
        rtype: String,
    },
    /// Zone management: `zone create` writes files; the rest goes through the API
    #[command(visible_alias = "zone")]
    Zones {
        #[command(subcommand)]
        cmd: ZonesCmd,
    },
    /// Cache management (via API)
    Cache {
        #[command(subcommand)]
        cmd: CacheCmd,
    },
    /// Upstream status (via API)
    Upstreams {
        #[command(subcommand)]
        cmd: UpstreamsCmd,
    },
    /// Back up and restore configuration, zones, keys and data
    Backup {
        #[command(subcommand)]
        cmd: BackupCmd,
    },
    /// Block list maintenance
    Blocklists {
        #[command(subcommand)]
        cmd: BlocklistCmd,
    },
    /// Global and per-client DNS policy operations via the daemon API
    Policy {
        #[command(subcommand)]
        cmd: PolicyCmd,
    },
    /// Query logging operations via the daemon API
    Logging {
        #[command(subcommand)]
        cmd: LoggingCmd,
    },
    /// Root hints maintenance
    RootHints {
        #[command(subcommand)]
        cmd: RootHintsCmd,
    },
    /// TSIG keys (via API)
    Keys {
        #[command(subcommand)]
        cmd: KeysCmd,
    },
    /// DNSSEC key management
    Dnssec {
        #[command(subcommand)]
        cmd: DnssecCmd,
    },
    /// Hot-reload configuration (via API)
    Reload,
    /// List the EasyDNS diagnostic tools
    Tools,
    /// Generate shell completions
    Completions { shell: clap_complete::Shell },
    /// Generate a man page
    Man,
    /// Print the SHA-256 hash of an API token (for `token: sha256:<hex>`)
    HashToken { token: String },
}

#[derive(Subcommand)]
enum ConfigCmd {
    /// Validate (same as check-config)
    Validate,
    /// Print the effective configuration (after ENV overrides) as YAML
    Show,
}

#[derive(Subcommand)]
enum ZonesCmd {
    /// Create a new primary zone with minimal records (SOA, NS, glue) in <data_dir>/zones/primary/
    Create(zonecreate::CreateArgs),
    List,
    Show {
        zone: String,
    },
    Sync {
        zone: String,
    },
    Notify {
        zone: String,
    },
    Transfers {
        zone: String,
    },
    Records {
        zone: String,
    },
}

#[derive(Subcommand)]
enum CacheCmd {
    Clear {
        #[arg(long)]
        domain: Option<String>,
    },
    Stats,
}

#[derive(Subcommand)]
enum UpstreamsCmd {
    List,
}

#[derive(Subcommand)]
enum BackupCmd {
    /// Write an archive (default: <data_dir>/backups/easydns-<time>.tar.gz, mode 0600)
    Create {
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Leave out DNSSEC and TLS private keys
        #[arg(long)]
        no_keys: bool,
    },
    /// Check an archive (manifest, checksums, embedded configuration)
    Verify { file: PathBuf },
    /// Restore an archive (an automatic backup of the current state is written first)
    Restore {
        file: PathBuf,
        /// Only check, change nothing
        #[arg(long)]
        dry_run: bool,
        /// Extract into this directory instead of the installation
        #[arg(long)]
        to: Option<PathBuf>,
        /// Confirm overwriting the installation
        #[arg(long)]
        yes: bool,
    },
    /// List archives in <data_dir>/backups
    List,
}

#[derive(Subcommand)]
enum BlocklistCmd {
    /// Download remote (https) lists into <data_dir>/blocklists and reload
    /// (conditional requests: unchanged lists are not downloaded again)
    Update {
        /// Download every list in full, ignoring ETag / Last-Modified
        #[arg(long)]
        force: bool,
    },
    /// Show the download state of every list
    Status,
    /// List source definitions and stats from the running daemon
    List,
    /// Show one source
    Show { id: String },
    /// Register an HTTPS source or local file (via REST API)
    Add {
        #[arg(long)] id: String,
        #[arg(long)] name: Option<String>,
        #[arg(long, conflicts_with = "file")] url: Option<String>,
        #[arg(long, conflicts_with = "url")] file: Option<PathBuf>,
        #[arg(long, default_value="auto")] format: String,
        #[arg(long)] interval: Option<String>,
    },
    /// Patch one source without exposing stored URL query tokens
    Set {
        id: String,
        #[arg(long)] name: Option<String>,
        #[arg(long)] url: Option<String>,
        #[arg(long)] format: Option<String>,
        #[arg(long)] interval: Option<String>,
    },
    Enable { id: String },
    Disable { id: String },
    Remove { id: String },
    Validate { id: String },
    Stats { id: Option<String> },
    Refresh {
        id: Option<String>,
        #[arg(long, conflicts_with = "id")] all: bool,
        #[arg(long)] force: bool,
    },
    Job { id: String },
}

#[derive(Subcommand)]
enum PolicyCmd {
    Show,
    Validate,
    Test {
        #[arg(long)] name: String,
        #[arg(long="type", default_value="A")] qtype: String,
        #[arg(long)] client: std::net::IpAddr,
    },
    Enable,
    Disable,
    /// Update the global block action (nxdomain/refused/null/address/nodata)
    Action { action: String },
    Clients,
}

#[derive(Subcommand)]
enum LoggingCmd {
    Status,
    ResolverQuery {
        #[command(subcommand)] cmd: QueryCmd,
    },
    /// Dedicated authoritative-zone query log (separate file from the resolver).
    ZoneQuery {
        #[command(subcommand)] cmd: QueryCmd,
    },
}

#[derive(Subcommand)]
enum QueryCmd {
    Enable,
    Disable,
    Stats,
    Reopen,
    SetPath { path: PathBuf },
    SetFormat { format: String },
    SetAnonymization { enabled: bool },
    Tail {
        #[arg(long, default_value_t=50)] limit: usize,
        #[arg(long)] qname: Option<String>,
    },
}

#[derive(Subcommand)]
enum DnssecCmd {
    /// Generate a key for a zone (CSK by default)
    Keygen {
        #[arg(long)]
        zone: String,
        /// Keys directory (zone `dnssec.keys_dir`)
        #[arg(long)]
        dir: PathBuf,
        /// ksk | zsk | csk
        #[arg(long, default_value = "csk")]
        role: String,
        /// ed25519 | ecdsap256 | ecdsap384
        #[arg(long, default_value = "ed25519")]
        algorithm: String,
    },
    /// Print DS records (for the parent) and DNSKEYs of the keys in a directory
    Ds {
        #[arg(long)]
        zone: String,
        #[arg(long)]
        dir: PathBuf,
    },
    /// Confirm that the parent publishes the DS of a new KSK/CSK (rollover continues;
    /// not needed when the zone has `parental_agents`)
    DsSeen {
        #[arg(long)]
        zone: String,
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        tag: u16,
    },
    /// Domains whose DNSSEC the resolver does not check (via API)
    Nta {
        #[command(subcommand)]
        cmd: NtaCmd,
    },
}

#[derive(Subcommand)]
enum NtaCmd {
    List,
    /// Do not check a domain and everything below it, e.g. while its owner repairs it
    Add {
        domain: String,
        /// For how long; 0 = until removed
        #[arg(long, default_value_t = 1440)]
        minutes: u64,
        #[arg(long)]
        reason: Option<String>,
    },
    Remove { domain: String },
}

#[derive(Subcommand)]
enum KeysCmd {
    /// Names, algorithms and uses (never secrets)
    List,
    /// Make a key; the secret is printed once
    Create {
        name: String,
        #[arg(long, default_value = "hmac-sha256")]
        algorithm: String,
        /// Needed for hmac-md5, which is only for clients that know nothing better
        #[arg(long)]
        allow_md5: bool,
    },
    /// New secret for a key made through the API; it is printed once
    Rotate { name: String },
    Delete { name: String },
}

#[derive(Subcommand)]
enum RootHintsCmd {
    /// Download https://www.internic.net/domain/named.root, validate, and replace the hints file
    Update {
        #[arg(long, default_value = "https://www.internic.net/domain/named.root")]
        url: String,
    },
}

fn load_config(path: &Path) -> Result<Config, ExitCode> {
    Config::load(path).map_err(|e| {
        eprintln!("easydns: {e}");
        ExitCode::from(2)
    })
}

fn print_check(cfg: &Config, json: bool) -> ExitCode {
    let findings = dns_server::check::check_config(cfg);
    let errors = findings.iter().filter(|f| f.severity == "error").count();
    if json {
        println!("{}", serde_json::to_string_pretty(&findings).unwrap_or_default());
    } else {
        for f in &findings {
            if f.severity == "error" {
                eprintln!("{f}");
            } else {
                println!("{f}");
            }
        }
        println!("{} error(s), {} warning(s)", errors, findings.iter().filter(|f| f.severity == "warning").count());
    }
    if errors > 0 { ExitCode::from(2) } else { ExitCode::SUCCESS }
}

fn running_as_root() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| s.lines().find(|l| l.starts_with("Uid:")).map(|l| l.split_whitespace().nth(2) == Some("0")))
        .unwrap_or(false)
}

async fn run(cli: &Cli, listen: Vec<SocketAddr>, log_level: Option<String>, data_dir: Option<PathBuf>) -> ExitCode {
    let ov = Overrides { listen, log_level, data_dir, api_listen: None };
    let cfg = match Config::load_with(&cli.config, &ov) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("easydns: {e}");
            return ExitCode::from(2);
        }
    };
    dns_metrics::init_logging(&cfg.logging.level, cfg.logging.format == dns_config::LogFormat::Json);
    if running_as_root() {
        tracing::warn!("running as root is discouraged: use a dedicated user with CAP_NET_BIND_SERVICE (see deploy/systemd)");
    }
    // zone files are checked when they are loaded below; their lint warnings follow
    // after start-up (see `lint_loaded_zones`), so large zones are parsed only once
    for f in dns_server::check::check_config_with(&cfg, false) {
        match f.severity {
            "error" => tracing::error!("{f}"),
            "warning" => tracing::warn!("{f}"),
            _ => tracing::info!("{f}"),
        }
    }
    let (api_cfg, metrics_cfg) = (cfg.api.clone(), cfg.metrics.clone());
    let control_socket = cfg.control_socket_path();
    let auth = if api_cfg.enabled {
        match dns_api_auth(&cfg) {
            Ok(a) => Some(a),
            Err(e) => {
                tracing::error!("API configuration: {e}");
                return ExitCode::from(2);
            }
        }
    } else {
        None
    };
    let server = match dns_server::Server::start(cfg, Some(cli.config.clone()), ov).await {
        Ok(s) => Arc::new(s),
        Err(e) => {
            tracing::error!("startup failed: {e}");
            return ExitCode::from(1);
        }
    };
    tracing::info!(version = VERSION, "EasyDNS started");
    lint_loaded_zones(&server);
    if let Some(auth) = auth {
        let st = Arc::new(dns_api::ApiState { server: Arc::clone(&server), auth });
        #[cfg(unix)]
        if let Some(path) = control_socket {
            if let Err(e) = dns_api::serve_unix(Arc::clone(&st), path, server.shutdown_signal()).await {
                tracing::error!("{e}");
                server.shutdown().await;
                return ExitCode::from(1);
            }
        }
        #[cfg(not(unix))]
        let _ = control_socket;
        if api_cfg.tcp
            && let Err(e) = dns_api::serve_api(st, api_cfg.listen, server.shutdown_signal()).await
        {
            tracing::error!("{e}");
            server.shutdown().await;
            return ExitCode::from(1);
        }
    }
    if metrics_cfg.enabled
        && let Err(e) = dns_api::serve_metrics(Arc::clone(&server), metrics_cfg.listen, server.shutdown_signal()).await
    {
        tracing::error!("{e}");
    }
    wait_for_signals(&server).await;
    tracing::info!("shutting down");
    server.shutdown().await;
    ExitCode::SUCCESS
}

fn dns_api_auth(cfg: &Config) -> Result<dns_api::Auth, String> {
    dns_api::Auth::from_config(cfg)
}

#[cfg(unix)]
async fn wait_for_signals(server: &dns_server::ServerHandle) {
    use tokio::signal::unix::{SignalKind, signal};
    let (Ok(mut hup), Ok(mut term), Ok(mut int)) =
        (signal(SignalKind::hangup()), signal(SignalKind::terminate()), signal(SignalKind::interrupt()))
    else {
        let _ = tokio::signal::ctrl_c().await;
        return;
    };
    loop {
        tokio::select! {
            _ = hup.recv() => match server.reload() {
                Ok(r) => tracing::info!(?r, "reloaded on SIGHUP"),
                Err(e) => tracing::error!("reload failed, keeping previous configuration: {e}"),
            },
            _ = term.recv() => return,
            _ = int.recv() => return,
        }
    }
}

#[cfg(not(unix))]
async fn wait_for_signals(_server: &dns_server::ServerHandle) {
    let _ = tokio::signal::ctrl_c().await;
}

/// Write a private key: directory 0700, file created 0600 (never briefly readable).
/// When run as root, inherit the nearest non-root ancestor's ownership (normally
/// `/etc/easydns/data`, owned by `easydns`), even if `dir` already exists as root.
fn write_private_key(dir: &Path, path: &Path, contents: &[u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    let owner = if running_as_root() {
        use std::os::unix::fs::MetadataExt;
        dir.ancestors().find_map(|p| {
            let m = std::fs::metadata(p).ok()?;
            (m.uid() != 0).then(|| (p.to_path_buf(), m.uid(), m.gid()))
        })
    } else {
        None
    };
    #[cfg(unix)]
    let created_dirs: Vec<PathBuf> = dir.ancestors().take_while(|p| !p.exists()).map(Path::to_path_buf).collect();
    std::fs::create_dir_all(dir)?;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        o.mode(0o600);
        if std::fs::symlink_metadata(dir)?.file_type().is_symlink() {
            return Err(std::io::Error::other(format!("refusing symlinked DNSSEC key directory {}", dir.display())));
        }
        if let Some((ref base, uid, gid)) = owner {
            // Repair every root-owned ancestor below the service-owned data directory,
            // including an existing `keys/` directory that may have mode 0700.
            let below_base: Vec<&Path> = dir.ancestors().take_while(|p| *p != base.as_path()).collect();
            for p in below_base.into_iter().rev() {
                if std::fs::symlink_metadata(p)?.file_type().is_symlink() {
                    return Err(std::io::Error::other(format!("refusing symlinked DNSSEC key directory {}", p.display())));
                }
                std::os::unix::fs::chown(p, Some(uid), Some(gid))?;
                if created_dirs.iter().any(|created| created.as_path() == p) {
                    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700))?;
                }
            }
        }
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    let mut file = o.open(path)?;
    std::io::Write::write_all(&mut file, contents)?;
    drop(file);
    #[cfg(unix)]
    if let Some((_, uid, gid)) = owner {
        if let Err(e) = std::os::unix::fs::chown(path, Some(uid), Some(gid)) {
            let _ = std::fs::remove_file(path);
            return Err(e);
        }
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod dnssec_key_permissions_tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    #[test]
    fn keygen_keeps_private_modes_and_uses_service_owner() {
        let root = std::env::temp_dir().join(format!("easydns-key-owner-{}-{}", std::process::id(), now_secs()));
        std::fs::create_dir(&root).unwrap();
        let zone_dir = root.join("keys/example.test");
        std::fs::create_dir_all(&zone_dir).unwrap();
        // Simulate an existing, root-owned key directory below a service-owned data dir.
        if running_as_root() {
            std::os::unix::fs::chown(&root, Some(65534), Some(65534)).unwrap();
            std::fs::set_permissions(root.join("keys"), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let expected_owner = std::fs::metadata(&root).unwrap().uid();
        let path = zone_dir.join("example.test.12345.csk.key");
        write_private_key(&zone_dir, &path, b"private test key").unwrap();
        assert_eq!(std::fs::metadata(&zone_dir).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(&root.join("keys")).unwrap().uid(), expected_owner);
        assert_eq!(std::fs::metadata(&zone_dir).unwrap().uid(), expected_owner);
        assert_eq!(std::fs::metadata(&path).unwrap().uid(), expected_owner);
        std::fs::remove_dir_all(&root).unwrap();
    }
}

/// Log lint warnings (named-checkzone style) of the loaded primary zones, in the
/// background so that large zones do not delay the first answers.
fn lint_loaded_zones(server: &Arc<dns_server::ServerHandle>) {
    let zones: Vec<_> = server
        .shared
        .rt()
        .zones
        .all()
        .iter()
        .filter(|e| e.kind == dns_authoritative::ZoneKind::Primary)
        .filter_map(|e| e.current())
        .collect();
    tokio::task::spawn_blocking(move || {
        for z in zones {
            for w in dns_authoritative::zone::lint(&z) {
                tracing::warn!(zone = %z.origin(), "{w}");
            }
        }
    });
}

fn api_base(cli: &Cli) -> String {
    if let Some(a) = &cli.api {
        return a.trim_end_matches('/').to_string();
    }
    let listen = Config::load(&cli.config).map(|c| c.api.listen).unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], 9953)));
    format!("http://{listen}")
}

/// Token for admin commands: `--token`/`EASYDNS_API_TOKEN`, otherwise the server's local
/// control token (`<data_dir>/control.token`, readable by root and the `easydns` group).
fn api_token(cli: &Cli) -> Result<Option<String>, ExitCode> {
    if let Some(t) = &cli.token {
        return Ok(Some(t.clone()));
    }
    let Ok(cfg) = Config::load(&cli.config) else { return Ok(None) };
    if !cfg.api.local_token {
        return Ok(None);
    }
    let path = cfg.control_token_path();
    match std::fs::read_to_string(&path) {
        Ok(t) => Ok(Some(t.trim().to_string())),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            eprintln!(
                "easydns: cannot read {} (permission denied): run with sudo, or add your user to the 'easydns' group",
                path.display()
            );
            Err(ExitCode::from(1))
        }
        // server not started yet (token not created) - let the request report the real problem
        Err(_) => Ok(None),
    }
}

/// The control socket the CLI talks to: only without `--api`, and only if the socket exists.
fn control_socket(cli: &Cli) -> Option<PathBuf> {
    if cli.api.is_some() {
        return None;
    }
    let p = Config::load(&cli.config).ok()?.control_socket_path()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        std::fs::symlink_metadata(&p).ok().filter(|m| m.file_type().is_socket()).map(|_| p)
    }
    #[cfg(not(unix))]
    {
        let _ = p;
        None
    }
}

fn api(cli: &Cli, method: &str, path: &str, body: Option<&Value>) -> Result<Value, ExitCode> {
    if let Some(sock) = control_socket(cli) {
        // local control socket: no port, no token (file permissions decide)
        match http::request_unix(method, &sock, &format!("/api/v1{path}"), body) {
            Ok(r) => return api_result(r),
            Err(e) if e.contains("ermission denied") => {
                eprintln!(
                    "easydns: cannot open {} (permission denied): run with sudo, or add your user to the 'easydns' group",
                    sock.display()
                );
                return Err(ExitCode::from(1));
            }
            // a stale socket (server stopped): try TCP if it is enabled
            Err(e) if !Config::load(&cli.config).is_ok_and(|c| c.api.tcp) => {
                eprintln!("easydns: cannot reach the server at {}: {e}", sock.display());
                return Err(ExitCode::from(3));
            }
            Err(_) => {}
        }
    }
    let url = format!("{}/api/v1{path}", api_base(cli));
    let token = api_token(cli)?;
    match http::request(method, &url, token.as_deref(), body) {
        Ok(r) => api_result(r),
        Err(e) => {
            eprintln!("easydns: cannot reach API at {url}: {e}");
            Err(ExitCode::from(3))
        }
    }
}

fn api_result((status, v): (u16, Value)) -> Result<Value, ExitCode> {
    if (200..300).contains(&status) {
        return Ok(v);
    }
    let msg = v.pointer("/error/message").and_then(Value::as_str).unwrap_or("request failed");
    eprintln!("easydns: API error {status}: {msg}");
    Err(ExitCode::from(1))
}

fn show(cli: &Cli, v: &Value, human: impl Fn(&Value)) {
    if cli.json {
        println!("{}", serde_json::to_string_pretty(v).unwrap_or_default());
    } else {
        human(v);
    }
}

fn s(v: &Value, p: &str) -> String {
    match v.pointer(p) {
        Some(Value::String(x)) => x.clone(),
        Some(Value::Null) | None => "-".into(),
        Some(o) => o.to_string(),
    }
}

async fn download_blocklists(cli: &Cli, force: bool) -> ExitCode {
    let cfg = match load_config(&cli.config) {
        Ok(c) => c,
        Err(e) => return e,
    };
    let mut rc = ExitCode::SUCCESS;
    let mut changed = false;
    for b in cfg.policy.blocklists.iter().filter(|b| b.enabled && b.url.is_some()) {
        let o = dns_server::blocklists::update_list(&cfg, b, force).await;
        changed |= o.changed;
        if o.ok {
            println!("{}: {}", o.name, o.message);
        } else {
            eprintln!("{}: {}", o.name, o.message);
            rc = ExitCode::from(1);
        }
    }
    if changed {
        if let Err(e) = api(cli, "POST", "/config/reload", None) {
            eprintln!("block lists updated, but server reload failed ({e:?})");
            rc = ExitCode::from(1);
        }
    }
    rc
}

fn blocklist_status(cli: &Cli) -> ExitCode {
    let cfg = match load_config(&cli.config) {
        Ok(c) => c,
        Err(e) => return e,
    };
    let fmt = |t: u64| if t == 0 { "never".to_string() } else { format!("{}s ago", now_secs().saturating_sub(t)) };
    println!("{:<20} {:<10} {:<12} {:<12} {:>10}  RESULT", "LIST", "EVERY", "ATTEMPT", "SUCCESS", "BYTES");
    for b in &cfg.policy.blocklists {
        let every = dns_server::blocklists::interval_of(&cfg, b).map(|d| dns_config::duration::format(&d)).unwrap_or_else(|| "-".into());
        if b.url.is_none() {
            println!("{:<20} {:<10} local file", b.name, every);
            continue;
        }
        let s = dns_server::blocklists::load_state(&cfg, &b.name);
        println!("{:<20} {:<10} {:<12} {:<12} {:>10}  {}", b.name, every, fmt(s.last_attempt), fmt(s.last_success), s.bytes, s.message);
    }
    ExitCode::SUCCESS
}

fn backup_cmd(cli: &Cli, cmd: &BackupCmd) -> ExitCode {
    let fail = |e: String| {
        eprintln!("easydns: {e}");
        ExitCode::from(1)
    };
    match cmd {
        BackupCmd::Create { output, no_keys } => {
            let cfg = match load_config(&cli.config) {
                Ok(c) => c,
                Err(e) => return e,
            };
            let roots = match backup::roots(&cli.config, &cfg) {
                Ok(r) => r,
                Err(e) => return fail(e),
            };
            let out = output.clone().unwrap_or_else(|| {
                let t = chrono_like(now_secs());
                cfg.data_dir().join("backups").join(format!("easydns-{t}.tar.gz"))
            });
            match backup::create(&roots, &cfg, &out, !no_keys) {
                Ok(m) => {
                    let bytes: u64 = m.files.iter().map(|f| f.size).sum();
                    println!(
                        "{}: {} files, {} bytes of data{}",
                        out.display(),
                        m.files.len(),
                        bytes,
                        if *no_keys { ", without private keys" } else { "" }
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            }
        }
        BackupCmd::Verify { file } => match backup::verify(file) {
            Ok(v) => {
                let staging = std::env::temp_dir().join(format!(".easydns-verify-{}", std::process::id()));
                let cfg = backup::check_config(&v, &staging);
                println!(
                    "{}: format {}, EasyDNS {}, {} files, keys {}, configuration {}",
                    file.display(),
                    v.manifest.format,
                    v.manifest.version,
                    v.manifest.files.len(),
                    if v.manifest.includes_keys { "included" } else { "not included" },
                    match &cfg {
                        Ok(()) => "valid".to_string(),
                        Err(e) => e.clone(),
                    }
                );
                if cfg.is_ok() { ExitCode::SUCCESS } else { ExitCode::from(1) }
            }
            Err(e) => fail(e),
        },
        BackupCmd::Restore { file, dry_run, to, yes } => {
            let v = match backup::verify(file) {
                Ok(v) => v,
                Err(e) => return fail(e),
            };
            let staging = std::env::temp_dir().join(format!(".easydns-restore-{}", std::process::id()));
            if let Err(e) = backup::check_config(&v, &staging) {
                return fail(e);
            }
            if let Some(dir) = to {
                return match backup::restore(
                    &v,
                    &backup::Roots { config_root: dir.clone(), config_file: String::new(), data_root: None },
                    Some(dir),
                ) {
                    Ok(n) => {
                        println!("{n} files extracted to {}", dir.display());
                        ExitCode::SUCCESS
                    }
                    Err(e) => fail(e),
                };
            }
            let cfg = match load_config(&cli.config) {
                Ok(c) => c,
                Err(e) => return e,
            };
            let roots = match backup::roots(&cli.config, &cfg) {
                Ok(r) => r,
                Err(e) => return fail(e),
            };
            println!(
                "{}: {} files from EasyDNS {} -> {}{}",
                file.display(),
                v.manifest.files.len(),
                v.manifest.version,
                roots.config_root.display(),
                roots.data_root.as_ref().map(|d| format!(" and {}", d.display())).unwrap_or_default()
            );
            if *dry_run {
                println!("dry run: archive and configuration are valid; nothing changed");
                return ExitCode::SUCCESS;
            }
            if !yes {
                eprintln!("easydns: add --yes to overwrite the installation (an automatic backup is written first)");
                return ExitCode::from(2);
            }
            let pre = cfg.data_dir().join("backups").join(format!("pre-restore-{}.tar.gz", chrono_like(now_secs())));
            if let Err(e) = backup::create(&roots, &cfg, &pre, true) {
                return fail(format!("could not back up the current state, nothing restored: {e}"));
            }
            println!("current state saved to {}", pre.display());
            match backup::restore(&v, &roots, None) {
                Ok(n) => {
                    println!("{n} files restored");
                    match api(cli, "POST", "/config/reload", None) {
                        Ok(_) => {
                            println!("running server reloaded");
                            ExitCode::SUCCESS
                        }
                        Err(code) => {
                            eprintln!("easydns: restore completed, but reloading the server failed ({code:?}); check the server logs");
                            code
                        }
                    }
                }
                Err(e) => fail(format!("{e}; the previous state is in {}", pre.display())),
            }
        }
        BackupCmd::List => {
            let cfg = match load_config(&cli.config) {
                Ok(c) => c,
                Err(e) => return e,
            };
            let dir = cfg.data_dir().join("backups");
            let entries = match std::fs::read_dir(&dir) {
                Ok(entries) => entries,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return ExitCode::SUCCESS,
                Err(e) => return fail(format!("cannot list backups in {}: {e}", dir.display())),
            };
            let mut v = Vec::new();
            for entry in entries {
                match entry {
                    Ok(entry) => v.push(entry.path()),
                    Err(e) => return fail(format!("cannot inspect backups in {}: {e}", dir.display())),
                }
            }
            v.retain(|p: &PathBuf| p.extension().is_some_and(|e| e == "gz"));
            v.sort();
            for p in v {
                let size = match std::fs::metadata(&p) {
                    Ok(m) => m.len(),
                    Err(e) => return fail(format!("cannot inspect backup {}: {e}", p.display())),
                };
                println!("{:>12}  {}", size, p.display());
            }
            ExitCode::SUCCESS
        }
    }
}

#[cfg(test)]
pub(crate) fn chrono_like_for_tests(t: u64) -> String {
    chrono_like(t)
}

/// `YYYYmmddTHHMMSS` in UTC without a date library.
fn chrono_like(t: u64) -> String {
    let (days, rem) = (t / 86_400, t % 86_400);
    // civil-from-days (H. Hinnant)
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}{m:02}{d:02}T{:02}{:02}{:02}", rem / 3600, rem % 3600 / 60, rem % 60)
}

fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

async fn update_root_hints(cli: &Cli, url: &str) -> ExitCode {
    let cfg = match load_config(&cli.config) {
        Ok(c) => c,
        Err(e) => return e,
    };
    let Some(path) = cfg.recursion.root_hints.as_ref().map(|p| cfg.resolve_path(p)) else {
        eprintln!("easydns: recursion.root_hints is not set (built-in hints are used)");
        return ExitCode::from(2);
    };
    let body = match dns_core::tls::https_get(url, Duration::from_secs(60), 1024 * 1024).await {
        Ok((200, b)) => b,
        Ok((st, _)) => {
            eprintln!("easydns: HTTP {st}");
            return ExitCode::from(1);
        }
        Err(e) => {
            eprintln!("easydns: {e}");
            return ExitCode::from(1);
        }
    };
    let text = String::from_utf8_lossy(&body).to_string();
    let servers = match dns_recursive::hints::parse(&text).and_then(|h| dns_recursive::hints::root_servers(&h)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("easydns: downloaded hints are invalid, keeping the old file: {e}");
            return ExitCode::from(1);
        }
    };
    if servers.len() < 13 {
        eprintln!("easydns: only {} root servers in download, refusing to replace hints", servers.len());
        return ExitCode::from(1);
    }
    if let Err(e) = dns_core::zonefile::atomic_write(&path, text.as_bytes()) {
        eprintln!("easydns: {e}");
        return ExitCode::from(1);
    }
    println!("root hints updated: {} servers -> {}", servers.len(), path.display());
    ExitCode::SUCCESS
}

/// Entry point shared by the `easydns` and `edns` binaries.
pub fn main() -> ExitCode {
    let cli = Cli::parse();
    // one-shot commands only: the server must never exit because of a pipe message
    if !matches!(cli.cmd, Cmd::Run { .. }) {
        dns_core::quiet_broken_pipe();
    }
    let rt = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("easydns: cannot start runtime: {e}");
            return ExitCode::from(1);
        }
    };
    rt.block_on(async_main(cli))
}

async fn async_main(cli: Cli) -> ExitCode {
    match &cli.cmd {
        Cmd::Run { listen, log_level, data_dir } => run(&cli, listen.clone(), log_level.clone(), data_dir.clone()).await,
        Cmd::CheckConfig | Cmd::Config { cmd: ConfigCmd::Validate } => match load_config(&cli.config) {
            Ok(c) => print_check(&c, cli.json),
            Err(e) => e,
        },
        Cmd::Config { cmd: ConfigCmd::Show } => match load_config(&cli.config) {
            Ok(c) => {
                println!("{}", serde_json::to_string_pretty(&c).unwrap_or_default());
                ExitCode::SUCCESS
            }
            Err(e) => e,
        },
        Cmd::Version => {
            println!("easydns {VERSION}");
            ExitCode::SUCCESS
        }
        Cmd::Status => match api(&cli, "GET", "/status", None) {
            Ok(v) => {
                show(&cli, &v, |v| {
                    println!("EasyDNS {}  mode: {}  uptime: {}s", s(v, "/version"), s(v, "/mode"), s(v, "/uptime_seconds"));
                    println!("roles: {}", v.pointer("/roles").map(|r| r.to_string()).unwrap_or_default());
                    for z in v.pointer("/zones").and_then(Value::as_array).into_iter().flatten() {
                        println!(
                            "  {:<30} {:<10} serial {:<12} {}",
                            s(z, "/name"),
                            s(z, "/kind"),
                            s(z, "/serial"),
                            if z.pointer("/expired") == Some(&Value::Bool(true)) { "EXPIRED" } else { "ok" }
                        );
                    }
                });
                ExitCode::SUCCESS
            }
            Err(e) => e,
        },
        Cmd::Query { name, rtype } => match api(&cli, "GET", &format!("/query?name={name}&type={rtype}"), None) {
            Ok(v) => {
                show(&cli, &v, |v| {
                    println!(";; rcode {} aa {} ({} ms)", s(v, "/rcode"), s(v, "/aa"), s(v, "/elapsed_ms"));
                    for a in v.pointer("/answers").and_then(Value::as_array).into_iter().flatten() {
                        println!("{}\t{}\tIN\t{}\t{}", s(a, "/name"), s(a, "/ttl"), s(a, "/type"), s(a, "/data"));
                    }
                });
                ExitCode::SUCCESS
            }
            Err(e) => e,
        },
        Cmd::Zones { cmd: ZonesCmd::Create(a) } => {
            let cfg = match Config::load(&cli.config) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("easydns: {e}");
                    return ExitCode::from(2);
                }
            };
            match zonecreate::create(&cfg, &cli.config, a) {
                Ok(c) => {
                    if a.dry_run {
                        println!("# {} (dry run)\n{}", c.zone_file.display(), c.zone_text);
                    } else {
                        println!("created {}", c.zone_file.display());
                    }
                    match &c.definition_file {
                        Some(f) if !a.dry_run => println!("created {}", f.display()),
                        Some(f) => println!("# {} (dry run)\n{}", f.display(), c.definition),
                        None => println!("\nAdd this to `zones:` in {}:\n{}", cli.config.display(), c.definition),
                    }
                    if a.reload && !a.dry_run {
                        return match api(&cli, "POST", "/config/reload", None) {
                            Ok(_) => {
                                println!("server reloaded");
                                ExitCode::SUCCESS
                            }
                            Err(code) => code,
                        };
                    }
                    if !a.dry_run {
                        println!("next: easydns check-config && easydns reload");
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("easydns: {e}");
                    ExitCode::from(1)
                }
            }
        }
        Cmd::Zones { cmd } => {
            let (m, p) = match cmd {
                ZonesCmd::Create(_) => unreachable!("handled above"),
                ZonesCmd::List => ("GET", "/zones".to_string()),
                ZonesCmd::Show { zone } => ("GET", format!("/zones/{zone}")),
                ZonesCmd::Sync { zone } => ("POST", format!("/zones/{zone}/sync")),
                ZonesCmd::Notify { zone } => ("POST", format!("/zones/{zone}/notify")),
                ZonesCmd::Transfers { zone } => ("GET", format!("/zones/{zone}/transfers")),
                ZonesCmd::Records { zone } => ("GET", format!("/zones/{zone}/records?per_page=1000")),
            };
            match api(&cli, m, &p, None) {
                Ok(v) => {
                    show(&cli, &v, |v| match v.pointer("/items").and_then(Value::as_array) {
                        Some(items) => {
                            for i in items {
                                if i.get("data").is_some() {
                                    println!(
                                        "{:<18} {}\t{}\t{}\t{}",
                                        s(i, "/id"),
                                        s(i, "/name"),
                                        s(i, "/ttl"),
                                        s(i, "/type"),
                                        s(i, "/data")
                                    );
                                } else if i.get("direction").is_some() {
                                    println!(
                                        "{} {} {} {} serial {} records {} {}",
                                        s(i, "/time_unix"),
                                        s(i, "/direction"),
                                        s(i, "/kind"),
                                        s(i, "/peer"),
                                        s(i, "/serial"),
                                        s(i, "/records"),
                                        if i["ok"] == Value::Bool(true) { "ok".into() } else { s(i, "/error") }
                                    );
                                } else {
                                    println!(
                                        "{:<30} {:<10} serial {:<12} records {}",
                                        s(i, "/name"),
                                        s(i, "/kind"),
                                        s(i, "/serial"),
                                        s(i, "/records")
                                    );
                                }
                            }
                        }
                        None => println!("{}", serde_json::to_string_pretty(v).unwrap_or_default()),
                    });
                    ExitCode::SUCCESS
                }
                Err(e) => e,
            }
        }
        Cmd::Cache { cmd } => {
            let r = match cmd {
                CacheCmd::Clear { domain } => {
                    api(&cli, "DELETE", &domain.as_ref().map(|d| format!("/cache?domain={d}")).unwrap_or_else(|| "/cache".into()), None)
                }
                CacheCmd::Stats => api(&cli, "GET", "/cache", None),
            };
            match r {
                Ok(v) => {
                    show(&cli, &v, |v| println!("{}", serde_json::to_string_pretty(v).unwrap_or_default()));
                    ExitCode::SUCCESS
                }
                Err(e) => e,
            }
        }
        Cmd::Upstreams { cmd: UpstreamsCmd::List } => match api(&cli, "GET", "/upstreams", None) {
            Ok(v) => {
                show(&cli, &v, |v| {
                    for g in v.pointer("/items").and_then(Value::as_array).into_iter().flatten() {
                        println!("[{}] strategy {}", s(g, "/group"), s(g, "/strategy"));
                        for sv in g.pointer("/servers").and_then(Value::as_array).into_iter().flatten() {
                            println!(
                                "  {:<40} healthy {:<5} rtt {:>8} ms  queries {} failures {}",
                                s(sv, "/address"),
                                s(sv, "/stats/healthy"),
                                sv.pointer("/stats/ewma_rtt_ms").and_then(Value::as_f64).map(|x| format!("{x:.1}")).unwrap_or("-".into()),
                                s(sv, "/stats/queries"),
                                s(sv, "/stats/failures")
                            );
                        }
                    }
                });
                ExitCode::SUCCESS
            }
            Err(e) => e,
        },
        Cmd::Reload => match api(&cli, "POST", "/config/reload", None) {
            Ok(v) => {
                show(&cli, &v, |v| println!("reloaded: {v}"));
                ExitCode::SUCCESS
            }
            Err(e) => e,
        },
        Cmd::Blocklists { cmd: BlocklistCmd::Update { force } } => download_blocklists(&cli, *force).await,
        Cmd::Blocklists { cmd: BlocklistCmd::Status } => blocklist_status(&cli),
        Cmd::Blocklists { cmd } => blocklist_api_cmd(&cli, cmd),
        Cmd::Policy { cmd } => policy_api_cmd(&cli, cmd),
        Cmd::Logging { cmd } => logging_api_cmd(&cli, cmd),
        Cmd::Backup { cmd } => backup_cmd(&cli, cmd),
        Cmd::RootHints { cmd: RootHintsCmd::Update { url } } => update_root_hints(&cli, url).await,
        Cmd::Keys { cmd } => keys_cmd(&cli, cmd),
        Cmd::Dnssec { cmd } => dnssec_cmd(&cli, cmd),
        Cmd::Tools => {
            for (short, long, what) in TOOLS {
                println!("{short:<8} {long:<14} {what}");
            }
            ExitCode::SUCCESS
        }
        Cmd::Completions { shell } => {
            clap_complete::generate(*shell, &mut Cli::command(), "easydns", &mut std::io::stdout());
            ExitCode::SUCCESS
        }
        Cmd::Man => match clap_mangen::Man::new(Cli::command()).render(&mut std::io::stdout()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::from(1),
        },
        Cmd::HashToken { token } => {
            println!("sha256:{}", dns_api::hash_token(token));
            ExitCode::SUCCESS
        }
    }
}


fn api_print(cli: &Cli, method: &str, path: &str, body: Option<&Value>) -> ExitCode {
    match api(cli, method, path, body) {
        Ok(result) => { show(cli, &result, |v| println!("{}", serde_json::to_string_pretty(v).unwrap_or_default())); ExitCode::SUCCESS }
        Err(e) => e,
    }
}

fn keys_cmd(cli: &Cli, cmd: &KeysCmd) -> ExitCode {
    let path = |name: &str| (!name.contains(['/', '?', '#', '%', ' '])).then(|| format!("/keys/{name}"));
    let bad = || {
        eprintln!("easydns: invalid key name");
        ExitCode::from(2)
    };
    match cmd {
        KeysCmd::List => api_print(cli, "GET", "/keys", None),
        KeysCmd::Create { name, algorithm, allow_md5 } => {
            let body = serde_json::json!({ "name": name, "algorithm": algorithm, "allow_md5": allow_md5 });
            api_print(cli, "POST", "/keys", Some(&body))
        }
        KeysCmd::Rotate { name } => path(name).map_or_else(bad, |p| api_print(cli, "POST", &format!("{p}/rotate"), None)),
        KeysCmd::Delete { name } => path(name).map_or_else(bad, |p| api_print(cli, "DELETE", &p, None)),
    }
}

fn source_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 63 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
fn blocklist_api_cmd(cli: &Cli, cmd: &BlocklistCmd) -> ExitCode {
    let bad_id = |id: &str| { if source_id(id) { false } else { eprintln!("easydns: invalid source id"); true } };
    match cmd {
        BlocklistCmd::List => api_print(cli, "GET", "/blocklists", None),
        BlocklistCmd::Show { id } if !bad_id(id) => api_print(cli, "GET", &format!("/blocklists/{id}"), None),
        BlocklistCmd::Add { id, name, url, file, format, interval } => {
            if bad_id(id) { return ExitCode::from(2); }
            if url.is_some() == file.is_some() { eprintln!("easydns: use exactly one --url or --file"); return ExitCode::from(2); }
            let mut payload = serde_json::json!({"id":id,"name":name.as_deref().unwrap_or(id),"format":format});
            if let Some(url) = url { payload["url"] = serde_json::json!(url); }
            if let Some(path) = file { payload["file"] = serde_json::json!(path); }
            if let Some(v) = interval { payload["update_interval"] = serde_json::json!(v); }
            api_print(cli, "POST", "/blocklists", Some(&payload))
        }
        BlocklistCmd::Set { id, name, url, format, interval } => {
            if bad_id(id) { return ExitCode::from(2); }
            let mut payload = serde_json::json!({});
            if let Some(v) = name { payload["name"] = serde_json::json!(v); }
            if let Some(v) = url { payload["url"] = serde_json::json!(v); payload["file"] = Value::Null; }
            if let Some(v) = format { payload["format"] = serde_json::json!(v); }
            if let Some(v) = interval { payload["update_interval"] = serde_json::json!(v); }
            if payload.as_object().is_some_and(|o| o.is_empty()) { eprintln!("easydns: no fields to update"); return ExitCode::from(2); }
            api_print(cli, "PATCH", &format!("/blocklists/{id}"), Some(&payload))
        }
        BlocklistCmd::Enable { id } if !bad_id(id) => api_print(cli, "POST", &format!("/blocklists/{id}/enable"), None),
        BlocklistCmd::Disable { id } if !bad_id(id) => api_print(cli, "POST", &format!("/blocklists/{id}/disable"), None),
        BlocklistCmd::Remove { id } if !bad_id(id) => api_print(cli, "DELETE", &format!("/blocklists/{id}"), None),
        BlocklistCmd::Validate { id } if !bad_id(id) => api_print(cli, "POST", &format!("/blocklists/{id}/validate"), None),
        BlocklistCmd::Stats { id: None } => api_print(cli, "GET", "/blocklists", None),
        BlocklistCmd::Stats { id: Some(id) } if !bad_id(id) => api_print(cli, "GET", &format!("/blocklists/{id}/stats"), None),
        BlocklistCmd::Refresh { id, all, force } => {
            if id.as_ref().is_some_and(|id| bad_id(id)) { return ExitCode::from(2); }
            if id.is_none() && !*all { eprintln!("easydns: specify an id or --all"); return ExitCode::from(2); }
            let body = serde_json::json!({"force":force});
            let path = id.as_ref().map(|id| format!("/blocklists/{id}/refresh")).unwrap_or("/blocklists/refresh".into());
            api_print(cli, "POST", &path, Some(&body))
        }
        BlocklistCmd::Job { id } if id.parse::<u64>().is_ok() => api_print(cli, "GET", &format!("/blocklists/jobs/{id}"), None),
        _ => ExitCode::from(2),
    }
}

fn policy_api_cmd(cli: &Cli, cmd: &PolicyCmd) -> ExitCode {
    match cmd {
        PolicyCmd::Show => api_print(cli, "GET", "/policies", None),
        PolicyCmd::Validate => api_print(cli, "GET", "/policies/validate", None),
        PolicyCmd::Test { name, qtype, client } => api_print(cli, "POST", "/policies/test", Some(&serde_json::json!({"name":name,"type":qtype,"client":client}))),
        PolicyCmd::Enable => api_print(cli, "POST", "/policies/enable", None),
        PolicyCmd::Disable => api_print(cli, "POST", "/policies/disable", None),
        PolicyCmd::Clients => api_print(cli, "GET", "/policies/clients", None),
        PolicyCmd::Action { action } => api_print(cli, "PUT", "/policies", Some(&serde_json::json!({"block_action":action}))),
    }
}

fn logging_api_cmd(cli: &Cli, cmd: &LoggingCmd) -> ExitCode {
    match cmd {
        LoggingCmd::Status => api_print(cli, "GET", "/logging", None),
        LoggingCmd::ResolverQuery {cmd} => query_api_cmd(cli, cmd, false),
        LoggingCmd::ZoneQuery {cmd} => query_api_cmd(cli, cmd, true),
    }
}

fn query_api_cmd(cli: &Cli, cmd: &QueryCmd, zones: bool) -> ExitCode {
    let api_base = if zones { "/logging/zone-query" } else { "/logging/resolver-query" };
    match cmd {
            QueryCmd::Enable => api_print(cli, "POST", &format!("{api_base}/enable"), None),
            QueryCmd::Disable => api_print(cli, "POST", &format!("{api_base}/disable"), None),
            QueryCmd::Stats => api_print(cli, "GET", &format!("{api_base}/status"), None),
            QueryCmd::Reopen => api_print(cli, "POST", &format!("{api_base}/reopen"), None),
            QueryCmd::Tail {limit, qname} => {
                let mut path = format!("{api_base}?limit={}", (*limit).clamp(1,200));
                if let Some(name) = qname {
                    // Escape query parameters, not path segments.
                    let escaped = name.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-.~_".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect::<String>();
                    path.push_str(&format!("&qname={escaped}"));
                }
                api_print(cli, "GET", &path, None)
            },
            QueryCmd::SetPath {path} => modify_query_config(cli, "path", serde_json::json!(path), zones),
            QueryCmd::SetFormat {format} => {
                if !["jsonl","text"].contains(&format.as_str()) { eprintln!("easydns: format must be jsonl or text"); return ExitCode::from(2); }
                modify_query_config(cli, "format", serde_json::json!(format), zones)
            }
            QueryCmd::SetAnonymization {enabled} => modify_query_config(cli, "anonymize_clients", serde_json::json!(enabled), zones),
    }
}

fn modify_query_config(cli: &Cli, key: &str, val: Value, zones: bool) -> ExitCode {
    let config = match api(cli, "GET", "/logging", None) { Ok(v) => v, Err(e) => return e };
    let config_key = if zones { "zone_query" } else { "resolver_query" };
    let Some(mut q) = config.get(config_key).cloned() else { eprintln!("easydns: logging config not returned by server"); return ExitCode::from(1) };
    q[key] = val;
    api_print(cli, "PUT", if zones { "/logging/zone-query" } else { "/logging/resolver-query" }, Some(&q))
}

fn dnssec_cmd(cli: &Cli, cmd: &DnssecCmd) -> ExitCode {
    use dns_core::dnssec::{KeyAlgorithm, ZoneKey, key_file_contents, parse_key_file};
    match cmd {
        DnssecCmd::Keygen { zone, dir, role, algorithm } => {
            let Ok(z) = dns_core::names::parse_name(zone) else { return ExitCode::from(2) };
            let alg: KeyAlgorithm = match serde_json::from_value(Value::String(algorithm.to_ascii_lowercase())) {
                Ok(a) => a,
                Err(_) => {
                    eprintln!("easydns: unknown algorithm {algorithm}");
                    return ExitCode::from(2);
                }
            };
            let ksk = role != "zsk";
            let (pk, key) = match ZoneKey::generate(alg, ksk) {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("easydns: {e}");
                    return ExitCode::from(1);
                }
            };
            let prefix = if z.is_root() { "root.".to_string() } else { z.to_ascii().to_ascii_lowercase() };
            let path = dir.join(format!("{prefix}{}.{}.key", key.tag, role));
            if let Err(e) = write_private_key(dir, &path, key_file_contents(alg, ksk, &pk).as_bytes()) {
                eprintln!("easydns: {}: {e}", path.display());
                return ExitCode::from(1);
            }
            #[cfg(unix)]
            if running_as_root() {
                use std::os::unix::fs::MetadataExt;
                if std::fs::metadata(dir).is_ok_and(|m| m.uid() == 0) {
                    eprintln!("easydns: warning: {} is owned by root; check that the server user can read this key", dir.display());
                }
            }
            println!("created {} (key tag {}, {role})", path.display(), key.tag);
            if ksk && let Ok(ds) = key.ds_record(&z, 3600) {
                println!("DS for the parent zone:\n{} {} IN DS {}", ds.name, ds.ttl, ds.data);
            }
            ExitCode::SUCCESS
        }
        DnssecCmd::Nta { cmd } => match cmd {
            NtaCmd::List => api_print(cli, "GET", "/dnssec/negative-trust-anchors", None),
            NtaCmd::Add { domain, .. } | NtaCmd::Remove { domain } if dns_core::names::parse_name(domain).is_err() || domain.contains(['/', '?', '#', '%']) => {
                eprintln!("easydns: invalid domain name");
                ExitCode::from(2)
            }
            NtaCmd::Add { domain, minutes, reason } => {
                let body = serde_json::json!({ "minutes": minutes, "reason": reason });
                api_print(cli, "PUT", &format!("/dnssec/negative-trust-anchors/{domain}"), Some(&body))
            }
            NtaCmd::Remove { domain } => api_print(cli, "DELETE", &format!("/dnssec/negative-trust-anchors/{domain}"), None),
        },
        DnssecCmd::DsSeen { zone, dir, tag } => {
            let Ok(z) = dns_core::names::parse_name(zone) else { return ExitCode::from(2) };
            let prefix = if z.is_root() { "root.".to_string() } else { z.to_ascii().to_ascii_lowercase() };
            let entries = match std::fs::read_dir(dir) {
                Ok(entries) => entries,
                Err(e) => {
                    eprintln!("easydns: cannot list DNSSEC keys in {}: {e}", dir.display());
                    return ExitCode::from(1);
                }
            };
            let mut file = None;
            for entry in entries {
                let entry = match entry {
                    Ok(entry) => entry,
                    Err(e) => {
                        eprintln!("easydns: cannot list DNSSEC keys in {}: {e}", dir.display());
                        return ExitCode::from(1);
                    }
                };
                let n = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if n.starts_with(&format!("{prefix}{tag}.")) && (n.ends_with(".ksk.key") || n.ends_with(".csk.key")) {
                    file = Some(entry.path());
                    break;
                }
            }
            let Some(file) = file else {
                eprintln!("easydns: no KSK/CSK {tag} for {z} in {}", dir.display());
                return ExitCode::from(1);
            };
            let (mut t, _) = match dns_authoritative::keymgr::load_timing(&file) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("easydns: {e}");
                    return ExitCode::from(1);
                }
            };
            if t.ds_seen.is_none() {
                t.ds_seen = Some(now_secs());
                if let Err(e) = dns_authoritative::keymgr::save_timing(&file, &t) {
                    eprintln!("easydns: {e}");
                    return ExitCode::from(1);
                }
            }
            println!("DS of key {tag} marked as published at the parent; the old key is removed after parent_ds_ttl + propagation_delay");
            ExitCode::SUCCESS
        }
        DnssecCmd::Ds { zone, dir } => {
            let Ok(z) = dns_core::names::parse_name(zone) else { return ExitCode::from(2) };
            let prefix = if z.is_root() { "root.".to_string() } else { z.to_ascii().to_ascii_lowercase() };
            let entries = match std::fs::read_dir(dir) {
                Ok(entries) => entries,
                Err(e) => {
                    eprintln!("easydns: cannot list DNSSEC keys in {}: {e}", dir.display());
                    return ExitCode::from(1);
                }
            };
            let mut found = 0;
            let mut failed = false;
            for entry in entries {
                let e = match entry {
                    Ok(entry) => entry,
                    Err(err) => {
                        eprintln!("easydns: cannot list DNSSEC keys in {}: {err}", dir.display());
                        failed = true;
                        continue;
                    }
                };
                let name = e.file_name().to_string_lossy().to_ascii_lowercase();
                if !name.starts_with(&prefix) || !name.ends_with(".key") {
                    continue;
                }
                let text = match std::fs::read_to_string(e.path()) {
                    Ok(text) => text,
                    Err(err) => {
                        eprintln!("easydns: cannot read DNSSEC key {}: {err}", e.path().display());
                        failed = true;
                        continue;
                    }
                };
                match parse_key_file(&text) {
                    Ok(k) => {
                        found += 1;
                        let dk = k.dnskey_record(&z, 3600);
                        println!("{} {} IN DNSKEY {}", dk.name, dk.ttl, dk.data);
                        if k.ksk
                            && let Ok(ds) = k.ds_record(&z, 3600)
                        {
                            println!("{} {} IN DS {}", ds.name, ds.ttl, ds.data);
                        }
                    }
                    Err(err) => {
                        eprintln!("{}: {err}", e.path().display());
                        failed = true;
                    }
                }
            }
            if found == 0 {
                eprintln!("easydns: no keys for {z} in {}", dir.display());
                return ExitCode::from(1);
            }
            if failed { ExitCode::from(1) } else { ExitCode::SUCCESS }
        }
    }
}

const TOOLS: &[(&str, &str, &str)] = &[
    ("ed", "easydig", "dig replacement"),
    ("eh", "easyhost", "host replacement"),
    ("ens", "easynslookup", "nslookup replacement (with interactive mode)"),
    ("etrace", "easytrace", "dig +trace: delegation tracing from the root"),
    ("ednssec", "easydnssec", "DNSSEC chain diagnostics (delv-like)"),
    ("eptr", "easyptr", "reverse DNS lookups"),
    ("ezone", "easyzone", "zone file validation (named-checkzone)"),
    ("econf", "easyconf", "configuration validation (named-checkconf)"),
    ("ebench", "easybench", "DNS load testing (dnsperf-like)"),
    ("ewhois", "easywhois", "RDAP/WHOIS lookups"),
    ("edoh", "easydoh", "DNS-over-HTTPS diagnostics"),
    ("edot", "easydot", "DNS-over-TLS diagnostics"),
    ("ediff", "easydiff", "compare answers of several resolvers"),
];
