//! Answers from hosts files (`/etc/hosts` format), like dnsmasq.
//!
//! Each line `address name [alias...]` gives A/AAAA records for every name and a PTR record
//! for the address pointing at the first name. Comments (`#`) and blank lines are ignored,
//! as are lines that do not parse (counted and logged once per load). A name that is
//! present answers authoritatively: a type the file has no data for gets NODATA, so the
//! question never leaves the host (the dnsmasq behaviour).
//!
//! The table is swapped atomically when the files change (see [`HostsStore::refresh`]);
//! lookups take a read lock only long enough to clone an `Arc`.
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::SystemTime;

use dns_config::Config;
use dns_core::proto::rr::rdata::{A, AAAA, PTR};
use dns_core::proto::rr::{LowerName, Name, RData, Record, RecordType};

#[derive(Debug, Default, Clone)]
struct Addrs {
    v4: Vec<Ipv4Addr>,
    v6: Vec<Ipv6Addr>,
}

/// One parsed set of hosts files.
#[derive(Debug, Default)]
pub struct HostsTable {
    by_name: HashMap<LowerName, Addrs>,
    by_addr: HashMap<LowerName, Name>,
    /// Lines that could not be parsed.
    pub skipped: usize,
}

impl HostsTable {
    /// Parse hosts-format text. `domain` is appended to names without a dot.
    pub fn parse_into(&mut self, text: &str, domain: Option<&Name>) {
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let mut parts = line.split_whitespace();
            let Some(addr) = parts.next() else { continue };
            // link-local zone index (`fe80::1%eth0`) is meaningless in DNS
            let addr = addr.split('%').next().unwrap_or(addr);
            let Ok(ip) = addr.parse::<IpAddr>() else {
                self.skipped += 1;
                continue;
            };
            let mut first: Option<Name> = None;
            let mut any = false;
            for raw in parts {
                let Some(name) = parse_host_name(raw) else {
                    self.skipped += 1;
                    continue;
                };
                any = true;
                let bare = name.num_labels() == 1;
                if first.is_none() {
                    // PTR prefers the qualified form when the name is bare
                    first = Some(match (bare, domain) {
                        (true, Some(d)) => name.clone().append_domain(d).unwrap_or_else(|_| name.clone()),
                        _ => name.clone(),
                    });
                }
                self.add(&name, ip);
                if bare
                    && let Some(d) = domain
                    && let Ok(q) = name.clone().append_domain(d)
                {
                    self.add(&q, ip);
                }
            }
            if !any {
                self.skipped += 1;
                continue;
            }
            if let Some(f) = first
                && !ip.is_unspecified()
            {
                // first line for an address wins, like dnsmasq / glibc
                self.by_addr.entry(LowerName::new(&dns_core::names::reverse_name(ip))).or_insert(f);
            }
        }
    }

    fn add(&mut self, name: &Name, ip: IpAddr) {
        let e = self.by_name.entry(LowerName::new(name)).or_default();
        match ip {
            IpAddr::V4(v4) if !e.v4.contains(&v4) => e.v4.push(v4),
            IpAddr::V6(v6) => {
                // v4-mapped addresses are IPv4 hosts
                match v6.to_ipv4_mapped() {
                    Some(v4) if !e.v4.contains(&v4) => e.v4.push(v4),
                    Some(_) => {}
                    None if !e.v6.contains(&v6) => e.v6.push(v6),
                    None => {}
                }
            }
            _ => {}
        }
    }

    /// Number of distinct names.
    pub fn names(&self) -> usize {
        self.by_name.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_name.is_empty() && self.by_addr.is_empty()
    }

    /// Records for `qname`/`qtype`. `None`: the name is not in the files (continue normally);
    /// `Some(empty)`: the name is known but has no data of this type (NODATA).
    pub fn lookup(&self, qname: &Name, qtype: RecordType, ttl: u32) -> Option<Vec<Record>> {
        let key = LowerName::new(qname);
        if let Some(e) = self.by_name.get(&key) {
            let mut out = Vec::new();
            if matches!(qtype, RecordType::A | RecordType::ANY) {
                out.extend(e.v4.iter().map(|a| Record::from_rdata(qname.clone(), ttl, RData::A(A::from(*a)))));
            }
            if matches!(qtype, RecordType::AAAA | RecordType::ANY) {
                out.extend(e.v6.iter().map(|a| Record::from_rdata(qname.clone(), ttl, RData::AAAA(AAAA::from(*a)))));
            }
            return Some(out);
        }
        if let Some(target) = self.by_addr.get(&key) {
            let mut out = Vec::new();
            if matches!(qtype, RecordType::PTR | RecordType::ANY) {
                out.push(Record::from_rdata(qname.clone(), ttl, RData::PTR(PTR(target.clone()))));
            }
            return Some(out);
        }
        None
    }
}

/// Host names in hosts files are plain ASCII/IDN labels; anything else is skipped.
fn parse_host_name(raw: &str) -> Option<Name> {
    if raw.is_empty() || raw.starts_with('.') || raw.contains("..") {
        return None;
    }
    dns_core::names::parse_name(raw).ok().filter(|n| !n.is_root())
}

/// Modification time and size of every file: a change in either triggers a re-read.
type Stamp = Vec<(PathBuf, Option<SystemTime>, u64)>;

fn stamp(files: &[PathBuf]) -> Stamp {
    files
        .iter()
        .map(|f| match std::fs::metadata(f) {
            Ok(m) => (f.clone(), m.modified().ok(), m.len()),
            Err(_) => (f.clone(), None, 0),
        })
        .collect()
}

/// Hosts data of one runtime: the configuration plus the current table.
pub struct HostsStore {
    cfg: Arc<Config>,
    domain: Option<Name>,
    pub ttl: u32,
    table: RwLock<Arc<HostsTable>>,
    last: Mutex<Stamp>,
}

impl HostsStore {
    /// Read the configured files. Unreadable files are logged and skipped; the server
    /// still starts (dnsmasq does the same).
    pub fn build(cfg: Arc<Config>) -> Result<Self, String> {
        let domain = match &cfg.hosts.domain {
            Some(d) => Some(dns_core::names::parse_name(d).map_err(|e| format!("hosts.domain: {e}"))?),
            None => None,
        };
        let s = Self { ttl: cfg.hosts.ttl, cfg, domain, table: RwLock::new(Arc::new(HostsTable::default())), last: Mutex::new(Vec::new()) };
        if s.enabled() {
            s.refresh(true);
        }
        Ok(s)
    }

    pub fn enabled(&self) -> bool {
        self.cfg.hosts.enabled()
    }

    pub fn table(&self) -> Arc<HostsTable> {
        self.table.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Re-read the files if the set of files, a modification time or a size changed (or
    /// always with `force`). Returns true when the table was replaced.
    pub fn refresh(&self, force: bool) -> bool {
        if !self.enabled() {
            return false;
        }
        let (files, _missing) = self.cfg.hosts_file_paths();
        let now = stamp(&files);
        {
            let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
            if !force && *last == now {
                return false;
            }
            *last = now;
        }
        let table = load(&files, self.domain.as_ref());
        tracing::info!(files = files.len(), names = table.names(), skipped_lines = table.skipped, "hosts files loaded");
        *self.table.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(table);
        true
    }
}

fn load(files: &[PathBuf], domain: Option<&Name>) -> HostsTable {
    let mut t = HostsTable::default();
    for f in files {
        match read(f) {
            Ok(text) => t.parse_into(&text, domain),
            Err(e) => tracing::warn!(file = %f.display(), error = %e, "hosts file not readable"),
        }
    }
    t
}

/// Hosts files are small; refuse absurd sizes instead of exhausting memory.
const MAX_FILE: u64 = 64 << 20;

fn read(p: &Path) -> std::io::Result<String> {
    let len = std::fs::metadata(p)?.len();
    if len > MAX_FILE {
        return Err(std::io::Error::other(format!("larger than {} MiB", MAX_FILE >> 20)));
    }
    let bytes = std::fs::read(p)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(s: &str) -> Name {
        dns_core::names::parse_name(s).unwrap()
    }

    const HOSTS: &str = "\
127.0.0.1\tlocalhost
::1     localhost ip6-localhost ip6-loopback
# comment line
192.168.1.10  nas  nas.home   # trailing comment
192.168.1.11  NAS              # second address for the same name
fd00::10      nas
fe80::1%eth0  router
0.0.0.0       ads.example.com
not-an-ip     broken
10.0.0.1
";

    #[test]
    fn parses_names_aliases_and_comments() {
        let mut t = HostsTable::default();
        t.parse_into(HOSTS, None);
        let a = t.lookup(&n("nas"), RecordType::A, 0).unwrap();
        assert_eq!(a.len(), 2);
        let aaaa = t.lookup(&n("NAS."), RecordType::AAAA, 0).unwrap();
        assert_eq!(aaaa.len(), 1);
        assert_eq!(t.lookup(&n("nas.home"), RecordType::A, 0).unwrap().len(), 1);
        assert_eq!(t.lookup(&n("ip6-localhost"), RecordType::AAAA, 0).unwrap().len(), 1);
        assert_eq!(t.lookup(&n("router"), RecordType::AAAA, 0).unwrap().len(), 1);
        assert_eq!(t.lookup(&n("ads.example.com"), RecordType::A, 0).unwrap().len(), 1);
        assert_eq!(t.skipped, 2);
        assert!(t.lookup(&n("example.com"), RecordType::A, 0).is_none());
    }

    #[test]
    fn known_name_without_data_is_nodata() {
        let mut t = HostsTable::default();
        t.parse_into("192.168.1.10 printer\n", None);
        assert_eq!(t.lookup(&n("printer"), RecordType::AAAA, 0), Some(vec![]));
        assert_eq!(t.lookup(&n("printer"), RecordType::MX, 0), Some(vec![]));
        assert_eq!(t.lookup(&n("printer"), RecordType::ANY, 0).unwrap().len(), 1);
    }

    #[test]
    fn ptr_uses_first_name_and_first_line() {
        let mut t = HostsTable::default();
        t.parse_into("192.168.1.10 nas nas.home\n192.168.1.10 other\n0.0.0.0 blocked\n", None);
        let r = t.lookup(&n("10.1.168.192.in-addr.arpa"), RecordType::PTR, 0).unwrap();
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].data, RData::PTR(PTR(n("nas"))));
        assert!(t.lookup(&dns_core::names::reverse_name("0.0.0.0".parse().unwrap()), RecordType::PTR, 0).is_none());
        let v6 = dns_core::names::reverse_name("fd00::10".parse().unwrap());
        assert!(t.lookup(&v6, RecordType::PTR, 0).is_none());
    }

    #[test]
    fn domain_expands_bare_names() {
        let mut t = HostsTable::default();
        t.parse_into("192.168.1.10 nas\n192.168.1.20 tv.other\n", Some(&n("lan")));
        assert!(t.lookup(&n("nas"), RecordType::A, 0).is_some());
        assert!(t.lookup(&n("nas.lan"), RecordType::A, 0).is_some());
        assert!(t.lookup(&n("tv.other.lan"), RecordType::A, 0).is_none());
        let r = t.lookup(&n("10.1.168.192.in-addr.arpa"), RecordType::PTR, 0).unwrap();
        assert_eq!(r[0].data, RData::PTR(PTR(n("nas.lan"))));
    }

    #[test]
    fn ttl_is_applied() {
        let mut t = HostsTable::default();
        t.parse_into("192.168.1.10 nas\n", None);
        assert_eq!(t.lookup(&n("nas"), RecordType::A, 42).unwrap()[0].ttl, 42);
    }

    #[test]
    fn store_reloads_on_change() {
        let d = std::env::temp_dir().join(format!("edns-hosts-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("hosts");
        std::fs::write(&f, "192.168.1.10 nas\n").unwrap();
        let mut cfg = Config::default();
        cfg.hosts.files = vec![f.display().to_string(), d.join("missing").display().to_string()];
        let s = HostsStore::build(Arc::new(cfg)).unwrap();
        assert!(s.table().lookup(&n("nas"), RecordType::A, 0).is_some());
        assert!(!s.refresh(false), "unchanged files are not re-read");
        std::fs::write(&f, "192.168.1.10 nas\n192.168.1.11 tv\n").unwrap();
        assert!(s.refresh(false));
        assert!(s.table().lookup(&n("tv"), RecordType::A, 0).is_some());
        let _ = std::fs::remove_dir_all(&d);
    }
}
