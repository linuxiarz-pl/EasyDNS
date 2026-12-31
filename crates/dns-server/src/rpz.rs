//! Response Policy Zones (RPZ, draft-vixie-dnsop-dns-rpz) for resolved answers.
//!
//! An RPZ is an ordinary zone (a local file or a feed transferred by AXFR/IXFR) whose
//! records are rules. Supported triggers, in this order per zone:
//!
//! * **client IP** - `<prefix>.<reversed address>.rpz-client-ip.<zone>`,
//! * **QNAME** - `<name>.<zone>` and `*.<name>.<zone>` (subdomains),
//! * **response IP** - `<prefix>.<reversed address>.rpz-ip.<zone>` (A/AAAA in the answer),
//! * **name server name** - `<name>.rpz-nsdname.<zone>`, `*.<name>.rpz-nsdname.<zone>`,
//! * **name server IP** - `<prefix>.<reversed address>.rpz-nsip.<zone>`.
//!
//! The last two look at the name servers of the zone the name is in and of the zones above
//! it (not of top-level domains). Finding them costs extra queries, cached like any other,
//! and only happens when such rules exist.
//!
//! Actions (the RDATA of the rule): `CNAME .` NXDOMAIN, `CNAME *.` NODATA,
//! `CNAME rpz-passthru.` allow, `CNAME rpz-drop.` no answer, `CNAME rpz-tcp-only.` TC=1 over
//! UDP, any other records are returned instead of the real data ("local data"; `CNAME
//! *.target.` puts the query name in front of `target`).
//!
//! Zones are checked in configuration order; the first match wins. Indexes are rebuilt in
//! the background when a zone's serial changes, never in the query path.
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};

use dns_authoritative::ZoneEntry;
use dns_config::{RpzConfig, RpzPolicy};
use dns_core::proto::rr::rdata::CNAME;
use dns_core::proto::rr::{LowerName, Name, RData, Record, RecordType};
use ipnet::IpNet;

/// What a rule does.
#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    NxDomain,
    NoData,
    Passthru,
    Drop,
    TcpOnly,
    /// Records to answer with (owner names are replaced by the query name).
    Local(Vec<Record>),
    /// Log only (`policy: disabled`).
    Log,
}

/// A rule that fired.
#[derive(Debug, Clone)]
pub struct Hit {
    pub zone: String,
    pub trigger: String,
    pub action: Action,
    pub log: bool,
}

/// Rules for names and for everything below names.
#[derive(Debug, Default)]
struct Names {
    exact: HashMap<LowerName, Action>,
    wildcard: HashMap<LowerName, Action>,
}

impl Names {
    /// Add the rule written as `labels`; false if that is not a name.
    fn add(&mut self, labels: &[String], action: Action) -> bool {
        let Ok(mut name) = Name::from_labels(labels.iter().map(String::as_bytes)) else { return false };
        name.set_fqdn(true);
        if labels.first().is_some_and(|l| l == "*") {
            self.wildcard.insert(LowerName::new(&name.base_name()), action);
        } else {
            self.exact.insert(LowerName::new(&name), action);
        }
        true
    }

    fn len(&self) -> usize {
        self.exact.len() + self.wildcard.len()
    }

    fn find(&self, name: &Name) -> Option<(&Action, String)> {
        let l = LowerName::new(name);
        if let Some(a) = self.exact.get(&l) {
            return Some((a, l.to_string()));
        }
        let mut cur = name.base_name();
        while cur.num_labels() > 0 {
            if let Some(a) = self.wildcard.get(&LowerName::new(&cur)) {
                return Some((a, format!("*.{cur}")));
            }
            cur = cur.base_name();
        }
        // `*.` at the zone apex would be `*` alone: matches everything
        self.wildcard.get(&LowerName::new(&Name::root())).map(|a| (a, "*".into()))
    }
}

#[derive(Debug, Default)]
struct Index {
    serial: Option<u32>,
    qname: Names,
    nsdname: Names,
    /// Longest prefix first.
    client_ip: Vec<(IpNet, Action)>,
    resp_ip: Vec<(IpNet, Action)>,
    ns_ip: Vec<(IpNet, Action)>,
    skipped: usize,
}

fn special(target: &Name, origin: &Name) -> Option<Action> {
    if target.is_root() {
        return Some(Action::NxDomain);
    }
    let first = target.iter().next().map(|l| String::from_utf8_lossy(l).to_ascii_lowercase()).unwrap_or_default();
    // `rpz-passthru.` or, written relatively, `rpz-passthru.<zone>`
    let single = target.num_labels() == 1 || (target.num_labels() == origin.num_labels() + 1 && origin.zone_of(target));
    if target.is_wildcard() && (target.num_labels() == 0 || target.base_name() == *origin) {
        return Some(Action::NoData);
    }
    if !single {
        return None;
    }
    match first.as_str() {
        "rpz-passthru" => Some(Action::Passthru),
        "rpz-drop" => Some(Action::Drop),
        "rpz-tcp-only" => Some(Action::TcpOnly),
        _ => None,
    }
}

/// `32.1.2.0.192` -> 192.0.2.1/32; `128.zz.1.db8.2001` -> 2001:db8:1::/128.
fn parse_ip_trigger(labels: &[String]) -> Option<IpNet> {
    let (len, rest) = labels.split_first()?;
    let len: u8 = len.parse().ok()?;
    let rev: Vec<&str> = rest.iter().rev().map(String::as_str).collect();
    if rev.len() == 4 && rev.iter().all(|l| l.parse::<u8>().is_ok()) {
        let ip: std::net::Ipv4Addr = rev.join(".").parse().ok()?;
        return IpNet::new(IpAddr::V4(ip), len).ok().map(|n| n.trunc());
    }
    let groups: Vec<String> = rev.iter().map(|l| if *l == "zz" { String::new() } else { (*l).to_string() }).collect();
    let mut text = groups.join(":");
    if groups.first().is_some_and(String::is_empty) {
        text.insert(0, ':');
    }
    if groups.last().is_some_and(String::is_empty) {
        text.push(':');
    }
    let ip: std::net::Ipv6Addr = text.parse().ok()?;
    IpNet::new(IpAddr::V6(ip), len).ok().map(|n| n.trunc())
}

impl Index {
    fn build(origin: &Name, records: &[Record], serial: u32) -> Self {
        let mut by_owner: HashMap<Name, Vec<Record>> = HashMap::new();
        for r in records {
            if matches!(r.record_type(), RecordType::SOA | RecordType::RRSIG | RecordType::NSEC | RecordType::NSEC3 | RecordType::DNSKEY)
                || (r.record_type() == RecordType::NS && r.name.eq_ignore_root(origin))
            {
                continue;
            }
            by_owner.entry(r.name.to_lowercase()).or_default().push(r.clone());
        }
        let mut ix = Index { serial: Some(serial), ..Default::default() };
        let olabels = origin.num_labels() as usize;
        for (owner, recs) in by_owner {
            if !origin.zone_of(&owner) || owner.num_labels() as usize <= olabels && !owner.is_wildcard() {
                continue;
            }
            let labels: Vec<String> = owner.iter().map(|l| String::from_utf8_lossy(l).to_ascii_lowercase()).collect();
            let rel = &labels[..labels.len() - olabels];
            let action = match recs.iter().find_map(|r| match &r.data {
                RData::CNAME(c) => special(&c.0, origin),
                _ => None,
            }) {
                Some(a) => a,
                None => Action::Local(recs),
            };
            match rel.last().map(String::as_str) {
                Some("rpz-ip") => match parse_ip_trigger(&rel[..rel.len() - 1]) {
                    Some(n) => ix.resp_ip.push((n, action)),
                    None => ix.skipped += 1,
                },
                Some("rpz-client-ip") => match parse_ip_trigger(&rel[..rel.len() - 1]) {
                    Some(n) => ix.client_ip.push((n, action)),
                    None => ix.skipped += 1,
                },
                Some("rpz-nsip") => match parse_ip_trigger(&rel[..rel.len() - 1]) {
                    Some(n) => ix.ns_ip.push((n, action)),
                    None => ix.skipped += 1,
                },
                Some("rpz-nsdname") => {
                    if rel.len() < 2 || !ix.nsdname.add(&rel[..rel.len() - 1], action) {
                        ix.skipped += 1;
                    }
                }
                _ => {
                    if !ix.qname.add(rel, action) {
                        ix.skipped += 1;
                    }
                }
            }
        }
        ix.client_ip.sort_by_key(|(n, _)| std::cmp::Reverse(n.prefix_len()));
        ix.resp_ip.sort_by_key(|(n, _)| std::cmp::Reverse(n.prefix_len()));
        ix.ns_ip.sort_by_key(|(n, _)| std::cmp::Reverse(n.prefix_len()));
        ix
    }
}

fn ip_match(list: &[(IpNet, Action)], ip: IpAddr) -> Option<(&Action, String)> {
    let ip = dns_policy::canonical_ip(ip);
    list.iter().find(|(n, _)| n.contains(&ip)).map(|(n, a)| (a, n.to_string()))
}

struct Entry {
    cfg: RpzConfig,
    zone: Arc<ZoneEntry>,
    index: RwLock<Arc<Index>>,
}

/// All configured RPZs of a runtime.
#[derive(Default)]
pub struct RpzSet {
    zones: Vec<Entry>,
}

impl std::fmt::Debug for RpzSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.zones.iter().map(|z| &z.cfg.zone)).finish()
    }
}

impl RpzSet {
    pub fn build(cfg: &[RpzConfig], zones: &dns_authoritative::ZoneStore) -> Result<Self, String> {
        let mut out = Vec::new();
        for c in cfg {
            let name = dns_core::names::parse_name(&c.zone).map_err(|e| format!("rpz {}: {e}", c.zone))?;
            let zone = zones.get(&name).ok_or_else(|| format!("rpz {}: not a configured zone", c.zone))?;
            if c.policy == RpzPolicy::Cname && c.cname_target.is_none() {
                return Err(format!("rpz {}: policy cname needs cname_target", c.zone));
            }
            out.push(Entry { cfg: c.clone(), zone, index: RwLock::new(Arc::new(Index::default())) });
        }
        let s = Self { zones: out };
        s.refresh();
        Ok(s)
    }

    pub fn is_empty(&self) -> bool {
        self.zones.is_empty()
    }

    /// Rebuild indexes of zones whose serial changed. Returns true when something changed.
    pub fn refresh(&self) -> bool {
        let mut changed = false;
        for e in &self.zones {
            let Some(z) = e.zone.current() else { continue };
            let cur = e.index.read().unwrap_or_else(|p| p.into_inner()).serial;
            if cur == Some(z.serial()) {
                continue;
            }
            let ix = Index::build(z.origin(), &z.all_records(), z.serial());
            tracing::info!(rpz = %e.cfg.zone, serial = z.serial(), qname = ix.qname.len(), ns = ix.nsdname.len() + ix.ns_ip.len(),
                ip = ix.resp_ip.len(), client_ip = ix.client_ip.len(), unsupported = ix.skipped, "response policy zone loaded");
            *e.index.write().unwrap_or_else(|p| p.into_inner()) = Arc::new(ix);
            changed = true;
        }
        changed
    }

    fn index(e: &Entry) -> Arc<Index> {
        Arc::clone(&e.index.read().unwrap_or_else(|p| p.into_inner()))
    }

    fn hit(e: &Entry, action: &Action, trigger: String) -> Hit {
        let action = match e.cfg.policy {
            RpzPolicy::Given => action.clone(),
            RpzPolicy::Nxdomain => Action::NxDomain,
            RpzPolicy::Nodata => Action::NoData,
            RpzPolicy::Passthru => Action::Passthru,
            RpzPolicy::Drop => Action::Drop,
            RpzPolicy::TcpOnly => Action::TcpOnly,
            RpzPolicy::Disabled => Action::Log,
            RpzPolicy::Cname => {
                let t = e.cfg.cname_target.as_deref().and_then(|t| dns_core::names::parse_name(t).ok()).unwrap_or_else(Name::root);
                Action::Local(vec![Record::from_rdata(Name::root(), 60, RData::CNAME(CNAME(t)))])
            }
        };
        Hit { zone: e.cfg.zone.clone(), trigger, action, log: e.cfg.log }
    }

    /// Client-IP and QNAME triggers.
    pub fn check_query(&self, qname: &Name, client: IpAddr) -> Option<Hit> {
        for e in &self.zones {
            let ix = Self::index(e);
            if let Some((a, t)) = ip_match(&ix.client_ip, client) {
                return Some(Self::hit(e, a, format!("client-ip {t}")));
            }
            if let Some((a, t)) = ix.qname.find(qname) {
                return Some(Self::hit(e, a, format!("qname {t}")));
            }
        }
        None
    }

    /// Response-IP triggers for the addresses in an answer, with the position of the zone.
    pub fn check_answer(&self, answers: &[Record]) -> Option<(usize, Hit)> {
        for (i, e) in self.zones.iter().enumerate() {
            let ix = Self::index(e);
            if ix.resp_ip.is_empty() {
                continue;
            }
            for r in answers {
                let ip = match &r.data {
                    RData::A(a) => IpAddr::V4(a.0),
                    RData::AAAA(a) => IpAddr::V6(a.0),
                    _ => continue,
                };
                if let Some((a, t)) = ip_match(&ix.resp_ip, ip) {
                    return Some((i, Self::hit(e, a, format!("ip {t}"))));
                }
            }
        }
        None
    }

    /// Which rules about name servers exist in the zones before position `end`: (by name,
    /// by address).
    pub fn ns_rules(&self, end: usize) -> (bool, bool) {
        self.zones.iter().take(end).map(Self::index).fold((false, false), |(n, i), ix| (n || ix.nsdname.len() > 0, i || !ix.ns_ip.is_empty()))
    }

    /// Name-server triggers, in the zones before position `end`.
    pub fn check_servers(&self, names: &[Name], addresses: &[IpAddr], end: usize) -> Option<Hit> {
        for e in self.zones.iter().take(end) {
            let ix = Self::index(e);
            if let Some((a, t)) = names.iter().find_map(|n| ix.nsdname.find(n)) {
                return Some(Self::hit(e, a, format!("nsdname {t}")));
            }
            if let Some((a, t)) = addresses.iter().find_map(|ip| ip_match(&ix.ns_ip, *ip)) {
                return Some(Self::hit(e, a, format!("nsip {t}")));
            }
        }
        None
    }

    /// Cache-profile component: which client-IP rule (if any) applies to `client`.
    pub fn client_key(&self, client: IpAddr) -> Option<(usize, String)> {
        self.zones.iter().enumerate().find_map(|(i, e)| ip_match(&Self::index(e).client_ip, client).map(|(_, t)| (i, t)))
    }
}

/// Local-data answer for `qname`/`qtype`: records of that type (owner = qname), or the
/// CNAME (with `*.` expanded) the caller resolves further.
pub fn local_answer(records: &[Record], qname: &Name, qtype: RecordType) -> (Vec<Record>, Option<Name>) {
    if let Some(c) = records.iter().find_map(|r| match &r.data {
        RData::CNAME(c) => Some((c.0.clone(), r.ttl)),
        _ => None,
    }) {
        let (target, ttl) = c;
        let target = if target.is_wildcard() {
            // `*.walled.example.` -> `<qname>.walled.example.`
            let mut labels: Vec<Vec<u8>> = qname.iter().map(<[u8]>::to_vec).collect();
            labels.extend(target.base_name().iter().map(<[u8]>::to_vec));
            Name::from_labels(labels)
                .map(|mut n| {
                    n.set_fqdn(true);
                    n
                })
                .unwrap_or(target)
        } else {
            target
        };
        let rec = Record::from_rdata(qname.clone(), ttl, RData::CNAME(CNAME(target.clone())));
        return (vec![rec], Some(target));
    }
    let out = records
        .iter()
        .filter(|r| qtype == RecordType::ANY || r.record_type() == qtype)
        .map(|r| {
            let mut r = r.clone();
            r.name = qname.clone();
            r
        })
        .collect();
    (out, None)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn n(s: &str) -> Name {
        Name::from_ascii(s).unwrap()
    }

    #[test]
    fn index_triggers_and_actions() {
        let origin = n("rpz.local.");
        let text = "$TTL 60\n@ SOA ns hm 1 1 1 1 1\n@ NS ns\nbad.example CNAME .\n*.bad.example CNAME .\nempty.example CNAME *.\n\
                    ok.bad.example CNAME rpz-passthru.\nrel.example CNAME rpz-drop\ntcp.example CNAME rpz-tcp-only.\n\
                    walled.example A 192.0.2.66\nwalled.example TXT \"blocked\"\nredir.example CNAME *.garden.example.net.\n\
                    32.66.2.0.192.rpz-ip CNAME .\n24.0.113.0.203.rpz-client-ip CNAME rpz-drop.\n48.zz.1.db8.2001.rpz-ip CNAME *.\n\
                    ns.bad.example.rpz-nsdname CNAME .\n*.evil.example.rpz-nsdname CNAME *.\n\
                    24.0.100.51.198.rpz-nsip CNAME rpz-drop.\nx.rpz-nsip CNAME .\n";
        let recs = dns_core::zonefile::parse_str(text, &origin, None).unwrap();
        let ix = Index::build(&origin, &recs, 1);
        assert_eq!(ix.qname.find(&n("bad.example.")).unwrap().0, &Action::NxDomain);
        assert_eq!(ix.qname.find(&n("deep.x.bad.example.")).unwrap().0, &Action::NxDomain);
        assert_eq!(ix.qname.find(&n("ok.bad.example.")).unwrap().0, &Action::Passthru);
        assert_eq!(ix.qname.find(&n("empty.example.")).unwrap().0, &Action::NoData);
        assert_eq!(ix.qname.find(&n("rel.example.")).unwrap().0, &Action::Drop);
        assert_eq!(ix.qname.find(&n("tcp.example.")).unwrap().0, &Action::TcpOnly);
        assert!(ix.qname.find(&n("good.example.")).is_none());
        let Action::Local(l) = ix.qname.find(&n("WALLED.example.")).unwrap().0 else { panic!() };
        let (a, _) = local_answer(l, &n("walled.example."), RecordType::A);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].name, n("walled.example."));
        assert!(local_answer(l, &n("walled.example."), RecordType::MX).0.is_empty());
        let Action::Local(l) = ix.qname.find(&n("redir.example.")).unwrap().0 else { panic!() };
        assert_eq!(local_answer(l, &n("redir.example."), RecordType::A).1.unwrap(), n("redir.example.garden.example.net."));
        assert!(ip_match(&ix.resp_ip, "192.0.2.66".parse().unwrap()).is_some());
        assert!(ip_match(&ix.resp_ip, "192.0.2.67".parse().unwrap()).is_none());
        assert!(ip_match(&ix.resp_ip, "2001:db8:1::5".parse().unwrap()).is_some());
        assert!(ip_match(&ix.client_ip, "203.0.113.77".parse().unwrap()).is_some());
        assert!(ip_match(&ix.client_ip, "::ffff:203.0.113.77".parse().unwrap()).is_some(), "mapped IPv4");
        assert_eq!(ix.nsdname.find(&n("NS.bad.example.")).unwrap().0, &Action::NxDomain);
        assert_eq!(ix.nsdname.find(&n("a.b.evil.example.")).unwrap().0, &Action::NoData);
        assert!(ix.nsdname.find(&n("evil.example.")).is_none() && ix.qname.find(&n("ns.bad.example.rpz-nsdname.")).is_none());
        assert_eq!(ip_match(&ix.ns_ip, "198.51.100.7".parse().unwrap()).unwrap().0, &Action::Drop);
        assert_eq!(ix.skipped, 1);
    }
}
