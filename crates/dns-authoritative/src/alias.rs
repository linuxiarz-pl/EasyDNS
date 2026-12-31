//! ANAME (ALIAS) records: a name, usually the zone apex, that has the addresses of another
//! name (draft-ietf-dnsop-aname).
//!
//! The zone file and the editor keep the ANAME record. What is published (answers,
//! transfers, DNSSEC signatures) has A and AAAA records in its place, so resolvers and
//! secondaries of any make need no support for it. The server looks the targets up and
//! publishes a new version of the zone when their addresses change.
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::Path;

use dns_core::proto::rr::rdata::{A, AAAA};
use dns_core::proto::rr::{LowerName, Name, RData, Record, RecordType};
use serde::{Deserialize, Serialize};

use crate::zone::{Zone, ZoneError};

/// Addresses taken from one target; more would not fit in ordinary answers.
pub const MAX_ADDRESSES: usize = 32;

/// What is known about one target.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Target {
    pub addresses: BTreeSet<IpAddr>,
    /// Last lookup, successful or not.
    pub checked_unix: Option<u64>,
    /// Last time the addresses became different.
    pub changed_unix: Option<u64>,
    #[serde(default)]
    pub error: Option<String>,
    /// Next lookup; not kept over a restart.
    #[serde(skip)]
    pub next_unix: u64,
}

/// Result of looking up one target. A family that could not be looked up is `None` and
/// keeps the addresses it had; an empty set means that there are none.
#[derive(Debug, Clone, Default)]
pub struct Found {
    pub v4: Option<BTreeSet<IpAddr>>,
    pub v6: Option<BTreeSet<IpAddr>>,
    pub error: Option<String>,
    pub next_unix: u64,
}

/// One ANAME record with the state of its target (API).
#[derive(Debug, Clone, Serialize)]
pub struct AliasStatus {
    pub name: String,
    pub target: String,
    pub ttl: u32,
    pub addresses: BTreeSet<IpAddr>,
    pub checked_unix: Option<u64>,
    pub changed_unix: Option<u64>,
    pub next_unix: Option<u64>,
    pub error: Option<String>,
}

/// Targets by lower-case name.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(transparent)]
pub struct Table(BTreeMap<String, Target>);

pub(crate) fn key(n: &Name) -> String {
    n.to_ascii().to_ascii_lowercase()
}

impl Table {
    /// Saved addresses. Without them (first start, damaged file) the targets are looked up.
    pub fn load(path: &Path) -> Self {
        let Ok(text) = std::fs::read_to_string(path) else { return Self::default() };
        serde_json::from_str(&text).unwrap_or_else(|e| {
            tracing::warn!(path = %path.display(), error = %e, "saved ANAME addresses are not readable; looking them up again");
            Self::default()
        })
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        let text = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        dns_core::zonefile::atomic_write(path, text.as_bytes()).map_err(|e| format!("cannot save {}: {e}", path.display()))
    }

    pub fn get(&self, target: &Name) -> Option<&Target> {
        self.0.get(&key(target))
    }

    pub fn contains(&self, target: &Name) -> bool {
        self.0.contains_key(&key(target))
    }

    /// Take over a lookup. Returns whether the addresses are different now.
    pub fn update(&mut self, target: &Name, found: Found, now: u64) -> bool {
        let t = self.0.entry(key(target)).or_default();
        let keep = |want4: bool| t.addresses.iter().filter(move |a| a.is_ipv4() == want4).copied().collect::<BTreeSet<_>>();
        let mut new = found.v4.unwrap_or_else(|| keep(true));
        new.extend(found.v6.unwrap_or_else(|| keep(false)));
        let changed = new != t.addresses;
        if changed {
            t.changed_unix = Some(now);
            t.addresses = new;
        }
        t.checked_unix = Some(now);
        t.error = found.error;
        t.next_unix = found.next_unix;
        changed
    }

    /// Forget targets that no record uses any more.
    pub fn retain(&mut self, used: &[Name]) {
        let used: BTreeSet<String> = used.iter().map(key).collect();
        self.0.retain(|k, _| used.contains(k));
    }
}

/// The ANAME records of a zone: (owner, TTL, target). An error when one of them stands next
/// to records it would replace.
pub fn records(zone: &Zone) -> Result<Vec<(Name, u32, Name)>, ZoneError> {
    let mut out: Vec<(Name, u32, Name)> = Vec::new();
    if !zone.has_aname() {
        return Ok(out);
    }
    for r in zone.records_of_type(RecordType::ANAME) {
        let RData::ANAME(t) = &r.data else { continue };
        let owner = LowerName::new(&r.name);
        if zone.has_type(&owner, RecordType::A) || zone.has_type(&owner, RecordType::AAAA) || zone.has_type(&owner, RecordType::CNAME) {
            return Err(ZoneError::AnameConflict(r.name.to_string()));
        }
        if out.iter().any(|(o, _, _)| LowerName::new(o) == owner) {
            return Err(ZoneError::MultipleAname(r.name.to_string()));
        }
        if LowerName::new(&t.0) == owner || t.0.is_root() {
            return Err(ZoneError::BadAname(r.name.to_string()));
        }
        out.push((r.name.clone(), r.ttl, t.0.clone()));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// The zone as it is published: addresses in place of the ANAME records.
pub fn expand(zone: &Zone, table: &Table) -> Result<Zone, ZoneError> {
    let aliases = records(zone)?;
    let mut recs: Vec<Record> = zone.all_records().into_iter().filter(|r| r.record_type() != RecordType::ANAME).collect();
    for (owner, ttl, target) in aliases {
        for ip in table.get(&target).into_iter().flat_map(|t| &t.addresses).take(MAX_ADDRESSES) {
            let data = match ip {
                IpAddr::V4(a) => RData::A(A(*a)),
                IpAddr::V6(a) => RData::AAAA(AAAA(*a)),
            };
            recs.push(Record::from_rdata(owner.clone(), ttl, data));
        }
    }
    Zone::from_records(zone.origin(), recs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zone(text: &str) -> Zone {
        let o = Name::from_ascii("example.com.").unwrap();
        let text = format!("$TTL 300\n@ SOA ns hm 1 3600 600 86400 60\n@ NS ns\nns A 192.0.2.1\n{text}");
        Zone::from_records(&o, dns_core::zonefile::parse_str(&text, &o, None).unwrap()).unwrap()
    }
    fn ips(l: &[&str]) -> Option<BTreeSet<IpAddr>> {
        Some(l.iter().map(|s| s.parse().unwrap()).collect())
    }

    #[test]
    fn expansion() {
        let z = zone("@ 60 ALIAS cdn.example.net.\n@ MX 10 ns\nwww ANAME CDN.example.net.\n");
        let a = records(&z).unwrap();
        assert_eq!(a.len(), 2);
        assert_eq!((a[0].1, a[0].2.to_string().as_str()), (60, "cdn.example.net."));
        let mut t = Table::default();
        assert_eq!(expand(&z, &t).unwrap().record_count(), z.record_count() - 2);
        let target = Name::from_ascii("cdn.example.net.").unwrap();
        assert!(t.update(&target, Found { v4: ips(&["198.51.100.1", "198.51.100.2"]), v6: ips(&["2001:db8::1"]), ..Default::default() }, 5));
        let e = expand(&z, &t).unwrap();
        assert!(!e.has_aname());
        assert_eq!(e.record_count(), z.record_count() - 2 + 6);
        let apex: Vec<_> = e.records_of_type(RecordType::A).into_iter().filter(|r| r.name == *e.origin()).collect();
        assert_eq!(apex.len(), 2);
        assert!(apex.iter().all(|r| r.ttl == 60));
        // a failed family keeps what it had, an empty answer removes
        assert!(!t.update(&target, Found { v4: ips(&["198.51.100.1", "198.51.100.2"]), v6: None, ..Default::default() }, 6));
        assert!(t.update(&target, Found { v4: None, v6: ips(&[]), ..Default::default() }, 7));
        assert_eq!(t.get(&target).unwrap().addresses.len(), 2);
        assert_eq!(t.get(&target).unwrap().changed_unix, Some(7));
        t.retain(&[]);
        assert!(!t.contains(&target));
    }

    #[test]
    fn conflicts() {
        for bad in ["www ANAME a.\nwww A 192.0.2.3\n", "www ANAME a.\nwww ANAME b.\n", "www ANAME www\n", "www AAAA ::1\nWWW ALIAS a.\n"] {
            assert!(records(&zone(bad)).is_err(), "{bad}");
        }
        assert!(records(&zone("www ANAME a.\nwww TXT x\n")).is_ok());
    }
}
