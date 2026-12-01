//! `easydns zone create`: write a minimal, valid primary zone and its definition.
//!
//! Creates `<data_dir>/zones/primary/<zone>.zone` (SOA, NS, glue for in-zone name servers and
//! optional apex addresses) and `<config dir>/zones.d/<zone>.yaml`, which the default
//! configuration includes. Nothing is overwritten without `--force`, and the zone is
//! parsed and checked before anything is written.
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use dns_config::Config;
use dns_core::proto::rr::Name;

#[derive(clap::Args, Debug, Clone)]
pub struct CreateArgs {
    /// Zone name, e.g. example.com
    pub zone: String,
    /// Name server (repeatable). In-zone names need an address: `ns1.example.com=192.0.2.1`.
    /// Default: ns1.<zone>
    #[arg(long = "ns", value_name = "NAME[=IP]")]
    pub ns: Vec<String>,
    /// Address of the zone apex (`@ A`/`@ AAAA`), repeatable; also used as the glue of a
    /// default in-zone ns1 without its own address
    #[arg(long = "ip", value_name = "IP")]
    pub ip: Vec<IpAddr>,
    /// Responsible mailbox (`hostmaster@example.com`). Default: hostmaster@<zone>
    #[arg(long)]
    pub email: Option<String>,
    /// Default TTL in seconds
    #[arg(long, default_value_t = 3600)]
    pub ttl: u32,
    /// Secondary allowed to transfer the zone (IP or CIDR, repeatable). No TSIG key needed.
    #[arg(long = "allow-transfer", value_name = "IP")]
    pub allow_transfer: Vec<String>,
    /// Secondary to NOTIFY after changes (IP or IP:port, repeatable)
    #[arg(long = "notify", value_name = "IP[:PORT]")]
    pub notify: Vec<String>,
    /// Allow RFC 2136 updates from these addresses without a key (repeatable)
    #[arg(long = "allow-update", value_name = "IP")]
    pub allow_update: Vec<String>,
    /// Only write the zone file; print the zone definition instead of writing zones.d/
    #[arg(long)]
    pub no_config: bool,
    /// Overwrite existing files
    #[arg(long)]
    pub force: bool,
    /// Print what would be written, change nothing
    #[arg(long)]
    pub dry_run: bool,
    /// Reload the running server afterwards (via the local API)
    #[arg(long)]
    pub reload: bool,
}

/// Files produced by `create`.
#[derive(Debug)]
pub struct Created {
    pub zone_file: PathBuf,
    pub zone_text: String,
    pub definition_file: Option<PathBuf>,
    pub definition: String,
}

fn fqdn(s: &str) -> Result<Name, String> {
    let mut n = Name::from_utf8(s.trim()).map_err(|e| format!("invalid name '{s}': {e}"))?;
    n.set_fqdn(true);
    Ok(n)
}

fn today_serial() -> u32 {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    dns_core::serial::next_serial(0, dns_core::serial::SerialStrategy::Date, now).wrapping_add(1)
}

fn notify_addr(s: &str) -> Result<SocketAddr, String> {
    s.parse::<SocketAddr>()
        .or_else(|_| s.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, 53)))
        .map_err(|_| format!("bad --notify address '{s}'"))
}

/// Build the zone text and definition (pure; no file system access).
pub fn render(a: &CreateArgs, serial: u32) -> Result<(String, String), String> {
    let zone = fqdn(&a.zone)?;
    if zone.is_root() {
        return Err("refusing to create the root zone".into());
    }
    let zname = zone.to_ascii();
    let bare = zname.trim_end_matches('.');
    let email = a.email.clone().unwrap_or_else(|| format!("hostmaster@{bare}"));
    let (local, domain) = email.split_once('@').ok_or("--email must look like user@domain")?;
    let rname = fqdn(&format!("{}.{}", local.replace('.', "\\."), domain))?;

    let mut ns_list: Vec<(Name, Option<IpAddr>)> = Vec::new();
    for spec in if a.ns.is_empty() { vec![format!("ns1.{bare}")] } else { a.ns.clone() } {
        let (n, ip) = match spec.split_once('=') {
            Some((n, ip)) => (n, Some(ip.parse::<IpAddr>().map_err(|_| format!("bad address in --ns {spec}"))?)),
            None => (spec.as_str(), None),
        };
        ns_list.push((fqdn(n)?, ip));
    }
    let mut out = String::new();
    out.push_str(&format!("; {zname} - created by `easydns zone create`\n$ORIGIN {zname}\n$TTL {}\n", a.ttl));
    out.push_str(&format!(
        "@\tIN SOA {} {} (\n\t\t{serial} ; serial\n\t\t3600       ; refresh\n\t\t900        ; retry\n\t\t1209600    ; expire\n\t\t300 )      ; negative TTL\n",
        ns_list[0].0.to_ascii(),
        rname.to_ascii()
    ));
    for (n, _) in &ns_list {
        out.push_str(&format!("@\tIN NS  {}\n", n.to_ascii()));
    }
    let mut glue_used_apex = false;
    for (i, (n, ip)) in ns_list.iter().enumerate() {
        if !zone.zone_of(n) {
            continue;
        }
        let addrs: Vec<IpAddr> = match ip {
            Some(ip) => vec![*ip],
            None if i == 0 && !a.ip.is_empty() => {
                glue_used_apex = true;
                a.ip.clone()
            }
            None => {
                return Err(format!(
                    "name server {} is inside the zone and needs an address: --ns {}=<IP>",
                    n.to_ascii().trim_end_matches('.'),
                    n.to_ascii().trim_end_matches('.')
                ));
            }
        };
        let label = if n == &zone { "@".to_string() } else { n.to_ascii().trim_end_matches(&format!(".{zname}")).to_string() };
        for ip in addrs {
            out.push_str(&format!("{label}\tIN {} {ip}\n", if ip.is_ipv4() { "A   " } else { "AAAA" }));
        }
    }
    for ip in &a.ip {
        out.push_str(&format!("@\tIN {} {ip}\n", if ip.is_ipv4() { "A   " } else { "AAAA" }));
    }
    let _ = glue_used_apex;

    let file = format!("zones/primary/{bare}.zone");
    let mut def = format!("# {bare} - created by `easydns zone create`\n- name: {bare}\n  type: primary\n  file: {file}\n");
    let list = |v: &[String]| v.iter().map(|x| format!("\"{x}\"")).collect::<Vec<_>>().join(", ");
    if !a.allow_transfer.is_empty() {
        def.push_str(&format!("  transfer_acl: [{}]      # IP only; add transfer_tsig_key to require a key\n", list(&a.allow_transfer)));
    }
    if !a.notify.is_empty() {
        let n: Vec<String> = a.notify.iter().map(|s| notify_addr(s).map(|x| x.to_string())).collect::<Result<_, _>>()?;
        def.push_str(&format!("  notify: [{}]\n", list(&n)));
    }
    if !a.allow_update.is_empty() {
        def.push_str(&format!("  update_acl: [{}]        # RFC 2136 without a key\n", list(&a.allow_update)));
    }
    Ok((out, def))
}

fn chown_like_parent(path: &Path) {
    #[cfg(unix)]
    if let Some(meta) = path.parent().and_then(|p| std::fs::metadata(p).ok()) {
        use std::os::unix::fs::MetadataExt;
        // as root: give the file to the owner of the directory (the easydns user)
        if let Err(e) = std::os::unix::fs::chown(path, Some(meta.uid()), Some(meta.gid())) {
            eprintln!("warning: cannot set owner of {}: {e}", path.display());
        }
    }
}

fn write_new(path: &Path, text: &str, force: bool, mode: u32) -> Result<(), String> {
    if path.exists() && !force {
        return Err(format!("{} already exists (use --force to overwrite)", path.display()));
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    dns_core::zonefile::atomic_write(path, text.as_bytes()).map_err(|e| format!("{}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .map_err(|e| format!("cannot set permissions on {}: {e}", path.display()))?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    chown_like_parent(path);
    Ok(())
}

/// Create the zone for `cfg` (loaded from `config_path`).
pub fn create(cfg: &Config, config_path: &Path, a: &CreateArgs) -> Result<Created, String> {
    let zone = fqdn(&a.zone)?;
    let bare = zone.to_ascii().trim_end_matches('.').to_string();
    if cfg.zones.iter().any(|z| z.name.trim_end_matches('.').eq_ignore_ascii_case(&bare)) && !a.force {
        return Err(format!("zone {bare} is already defined in the configuration"));
    }
    let (text, def) = render(a, today_serial())?;
    // validate before writing anything
    let records = dns_core::zonefile::parse_str(&text, &zone, None).map_err(|e| format!("generated zone does not parse: {e}"))?;
    dns_authoritative::Zone::from_records(&zone, records).map_err(|e| format!("generated zone is invalid: {e}"))?;

    let zone_file = cfg.data_dir().join("zones").join("primary").join(format!("{bare}.zone"));
    let conf_dir = config_path.parent().map(Path::to_path_buf).unwrap_or_default();
    let includes_zones_d = cfg.include.iter().any(|p| p.starts_with("zones.d/"));
    let definition_file = (!a.no_config && includes_zones_d).then(|| conf_dir.join("zones.d").join(format!("{bare}.yaml")));
    if !a.dry_run {
        write_new(&zone_file, &text, a.force, 0o640)?;
        if let Some(f) = &definition_file {
            write_new(f, &def, a.force, 0o640)?;
        }
    }
    Ok(Created { zone_file, zone_text: text, definition_file, definition: def })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn args(zone: &str) -> CreateArgs {
        CreateArgs {
            zone: zone.into(),
            ns: vec![],
            ip: vec![],
            email: None,
            ttl: 3600,
            allow_transfer: vec![],
            notify: vec![],
            allow_update: vec![],
            no_config: false,
            force: false,
            dry_run: false,
            reload: false,
        }
    }

    fn valid(text: &str, zone: &str) -> usize {
        let z = fqdn(zone).unwrap();
        let r = dns_core::zonefile::parse_str(text, &z, None).unwrap();
        let n = r.len();
        dns_authoritative::Zone::from_records(&z, r).unwrap();
        n
    }

    #[test]
    fn minimal_zone_with_glue_from_ip() {
        let mut a = args("example.com");
        a.ip = vec!["192.0.2.1".parse().unwrap()];
        let (t, def) = render(&a, 2026112201).unwrap();
        assert!(t.contains("@\tIN SOA ns1.example.com. hostmaster.example.com. ("));
        assert!(t.contains("ns1\tIN A    192.0.2.1"));
        assert!(t.contains("@\tIN A    192.0.2.1"));
        assert_eq!(valid(&t, "example.com"), 4); // SOA, NS, glue, apex A
        assert!(def.contains("file: zones/primary/example.com.zone"));
    }

    #[test]
    fn external_and_in_zone_name_servers() {
        let mut a = args("example.org");
        a.ns = vec!["ns1.example.org=192.0.2.53".into(), "ns2.example.net".into(), "ns3.example.org=2001:db8::53".into()];
        a.email = Some("dns.admin@example.net".into());
        a.allow_transfer = vec!["192.0.2.20".into()];
        a.notify = vec!["192.0.2.20".into()];
        let (t, def) = render(&a, 1).unwrap();
        assert!(t.contains("dns\\.admin.example.net."));
        assert!(t.contains("ns3\tIN AAAA 2001:db8::53"));
        assert!(!t.contains("ns2\tIN"));
        assert_eq!(valid(&t, "example.org"), 6);
        assert!(def.contains("transfer_acl: [\"192.0.2.20\"]") && def.contains("notify: [\"192.0.2.20:53\"]"));
    }

    #[test]
    fn in_zone_ns_without_address_is_an_error() {
        assert!(render(&args("example.com"), 1).unwrap_err().contains("needs an address"));
        assert!(render(&args("."), 1).is_err());
    }

    #[test]
    fn writes_files_and_refuses_overwrite() {
        let d = std::env::temp_dir().join(format!("edns-zc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let cfgp = d.join("config.yaml");
        std::fs::write(&cfgp, "include: [\"zones.d/*.yaml\"]\nserver: { data_dir: data }\n").unwrap();
        let cfg = Config::load(&cfgp).unwrap();
        let mut a = args("example.com");
        a.ns = vec!["ns.example.net".into()];
        let c = create(&cfg, &cfgp, &a).unwrap();
        assert!(c.zone_file.ends_with("data/zones/primary/example.com.zone") && c.zone_file.is_file());
        assert!(d.join("zones.d/example.com.yaml").is_file());
        // the new definition is picked up and the zone loads
        let cfg2 = Config::load(&cfgp).unwrap();
        assert_eq!(cfg2.zones.len(), 1);
        assert!(cfg2.validate().iter().all(|i| !i.is_error()));
        assert!(create(&cfg, &cfgp, &a).unwrap_err().contains("already exists"));
        let _ = std::fs::remove_dir_all(&d);
    }
}
