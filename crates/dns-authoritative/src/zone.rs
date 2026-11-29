//! Immutable zone snapshot and the RFC 1034 §4.3.2 / RFC 4592 lookup algorithm.
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use dns_core::proto::rr::{DNSClass, LowerName, Name, RData, Record, RecordType};

/// A set of records with the same owner, class and type.
#[derive(Debug, Clone)]
pub struct RRset {
    pub rtype: RecordType,
    pub records: Vec<Record>,
    pub rrsigs: Vec<Record>,
}

impl RRset {
    pub fn ttl(&self) -> u32 {
        self.records.iter().map(|r| r.ttl).min().unwrap_or(0)
    }
}

/// RRsets of one name. Names rarely have more than a few types, so a short vector is
/// smaller and faster than a hash map (compact storage for large zones).
#[derive(Debug, Clone, Default)]
struct TypeMap(Vec<RRset>);

impl TypeMap {
    fn get(&self, t: &RecordType) -> Option<&RRset> {
        self.0.iter().find(|s| s.rtype == *t)
    }
    fn get_or_insert(&mut self, t: RecordType) -> &mut RRset {
        match self.0.iter().position(|s| s.rtype == t) {
            Some(i) => &mut self.0[i],
            None => {
                self.0.push(RRset { rtype: t, records: Vec::new(), rrsigs: Vec::new() });
                let last = self.0.len() - 1;
                &mut self.0[last]
            }
        }
    }
    fn iter(&self) -> impl Iterator<Item = (&RecordType, &RRset)> {
        self.0.iter().map(|s| (&s.rtype, s))
    }
    fn keys(&self) -> impl Iterator<Item = &RecordType> {
        self.0.iter().map(|s| &s.rtype)
    }
    fn values(&self) -> impl Iterator<Item = &RRset> {
        self.0.iter()
    }
    fn values_mut(&mut self) -> impl Iterator<Item = &mut RRset> {
        self.0.iter_mut()
    }
}

impl<'a> IntoIterator for &'a TypeMap {
    type Item = (&'a RecordType, &'a RRset);
    type IntoIter = Box<dyn Iterator<Item = (&'a RecordType, &'a RRset)> + 'a>;
    fn into_iter(self) -> Self::IntoIter {
        Box::new(self.iter())
    }
}

#[derive(Debug, Clone, Default)]
struct Node {
    rrsets: TypeMap,
}

/// Errors that make a zone unloadable.
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum ZoneError {
    #[error("zone has no SOA record at the apex")]
    NoSoa,
    #[error("zone has more than one SOA record")]
    MultipleSoa,
    #[error("zone has no NS records at the apex")]
    NoApexNs,
    #[error("record {0} is outside of zone {1}")]
    OutOfZone(String, String),
    #[error("CNAME at {0} coexists with other data")]
    CnameConflict(String),
    #[error("CNAME at the zone apex is not allowed")]
    CnameAtApex,
    #[error("multiple CNAME records at {0}")]
    MultipleCname(String),
    #[error("{0}: DNAME and CNAME at the same name, or more than one DNAME")]
    BadDname(String),
    #[error("unsupported class {0} for record {1}")]
    BadClass(String, String),
    #[error("zone exceeds limit of {0} records")]
    TooLarge(usize),
}

/// Immutable, validated zone contents. Cheap to share via `Arc`.
#[derive(Debug, Clone)]
pub struct Zone {
    origin: Name,
    origin_lower: LowerName,
    nodes: HashMap<LowerName, Node>,
    /// Empty non-terminals (names that exist only because something exists below them).
    ents: HashSet<LowerName>,
    soa: Record,
    count: usize,
    /// Owners of NSEC records (canonical order) – non-empty for NSEC-signed zones.
    nsec_names: BTreeSet<Name>,
    /// NSEC3 chain (zones with NSEC3PARAM at the apex).
    nsec3: Option<Nsec3Index>,
    /// Any DNAME in the zone (lookups check ancestors only then).
    has_dname: bool,
}

/// NSEC3 owners by hash label (base32hex sorts like the raw hash).
#[derive(Debug, Clone)]
struct Nsec3Index {
    salt: Vec<u8>,
    iterations: u16,
    owners: BTreeMap<String, LowerName>,
}

/// Result of a lookup within one zone.
#[derive(Debug, Clone)]
pub enum Lookup {
    /// Authoritative positive answer (may include a CNAME chain and wildcard expansion).
    Answer { answers: Vec<Record>, additional: Vec<Record>, wildcard: bool, authority: Vec<Record> },
    /// CNAME whose target is outside this zone; caller may continue resolution.
    CnameOut { answers: Vec<Record>, target: Name },
    /// Name exists, type does not.
    NoData { soa: Record, proof: Vec<Record> },
    /// Name does not exist (possibly after following a CNAME: `answers` holds the chain).
    NxDomain { soa: Record, answers: Vec<Record>, proof: Vec<Record> },
    /// Delegation to a child zone (not authoritative).
    Referral { ns: Vec<Record>, glue: Vec<Record>, ds: Vec<Record> },
    /// DNAME substitution would exceed the name length limit (RFC 6672 §2.2): YXDOMAIN.
    YxDomain { answers: Vec<Record> },
}

/// Limit on CNAME chains followed inside one zone.
pub const MAX_CNAME_CHAIN: usize = 8;

fn is_meta(t: RecordType) -> bool {
    matches!(t, RecordType::RRSIG | RecordType::NSEC | RecordType::NSEC3)
}

impl Zone {
    /// Build and validate a zone from records.
    pub fn from_records(origin: &Name, records: Vec<Record>) -> Result<Self, ZoneError> {
        Self::from_records_limited(origin, records, usize::MAX)
    }

    pub fn from_records_limited(origin: &Name, records: Vec<Record>, limit: usize) -> Result<Self, ZoneError> {
        if records.len() > limit {
            return Err(ZoneError::TooLarge(limit));
        }
        let mut origin = origin.clone();
        origin.set_fqdn(true);
        let origin_lower = LowerName::new(&origin);
        let mut nodes: HashMap<LowerName, Node> = HashMap::new();
        let mut soa: Option<Record> = None;
        let mut count = 0;
        // rendered RDATA of large RRsets only (duplicate check without quadratic scans)
        let mut big: HashMap<(LowerName, RecordType, bool), HashSet<String>> = HashMap::new();
        for r in records {
            if r.dns_class != DNSClass::IN {
                return Err(ZoneError::BadClass(r.dns_class.to_string(), r.name.to_string()));
            }
            let lname = LowerName::new(&r.name);
            if !origin_lower.zone_of(&lname) {
                return Err(ZoneError::OutOfZone(r.name.to_string(), origin.to_string()));
            }
            let rtype = r.record_type();
            if rtype == RecordType::SOA {
                if lname != origin_lower {
                    return Err(ZoneError::OutOfZone(format!("SOA {}", r.name), origin.to_string()));
                }
                if soa.is_some() {
                    // identical duplicate SOA lines are tolerated
                    if soa.as_ref().map(|s| s.data.to_string()) != Some(r.data.to_string()) {
                        return Err(ZoneError::MultipleSoa);
                    }
                    continue;
                }
                soa = Some(r.clone());
            }
            let node = nodes.entry(lname.clone()).or_default();
            let set_type = if rtype == RecordType::RRSIG {
                match &r.data {
                    RData::DNSSEC(dns_core::proto::dnssec::rdata::DNSSECRData::RRSIG(sig)) => sig.input().type_covered,
                    _ => rtype,
                }
            } else {
                rtype
            };
            let set = node.rrsets.get_or_insert(set_type);
            // de-duplicate identical RRs (RFC 2181 §5); RRsets are small, so a scan is
            // cheaper than a zone-wide set of rendered RDATA
            let is_sig = rtype == RecordType::RRSIG;
            let list = if is_sig { &set.rrsigs } else { &set.records };
            let dup = if list.len() < 64 {
                list.iter().any(|x| x.data == r.data)
            } else {
                let seen = big.entry((lname, set_type, is_sig)).or_insert_with(|| list.iter().map(|x| x.data.to_string()).collect());
                !seen.insert(r.data.to_string())
            };
            if dup {
                continue;
            }
            if rtype == RecordType::RRSIG {
                set.rrsigs.push(r);
            } else {
                set.records.push(r);
            }
            count += 1;
        }
        let soa = soa.ok_or(ZoneError::NoSoa)?;
        let apex = nodes.get(&origin_lower);
        if apex.and_then(|n| n.rrsets.get(&RecordType::NS)).is_none_or(|s| s.records.is_empty()) {
            return Err(ZoneError::NoApexNs);
        }
        for (name, node) in &nodes {
            if let Some(c) = node.rrsets.get(&RecordType::CNAME) {
                if c.records.len() > 1 {
                    return Err(ZoneError::MultipleCname(name.to_string()));
                }
                if *name == origin_lower {
                    return Err(ZoneError::CnameAtApex);
                }
                if node.rrsets.iter().any(|(t, s)| *t != RecordType::CNAME && !is_meta(*t) && !s.records.is_empty()) {
                    return Err(ZoneError::CnameConflict(name.to_string()));
                }
            }
        }
        // normalise RRset TTLs (RFC 2181 §5.2): use the minimum; drop spare capacity
        for node in nodes.values_mut() {
            node.rrsets.0.shrink_to_fit();
            for set in node.rrsets.values_mut() {
                let ttl = set.ttl();
                for r in &mut set.records {
                    r.ttl = ttl;
                }
                set.records.shrink_to_fit();
                set.rrsigs.shrink_to_fit();
            }
        }
        nodes.shrink_to_fit();
        let mut ents = HashSet::new();
        for n in nodes.keys() {
            let mut cur: Name = Name::from(n).base_name();
            while cur.num_labels() > origin.num_labels() {
                let l = LowerName::new(&cur);
                if nodes.contains_key(&l) || !ents.insert(l) {
                    break; // the rest of the chain is known
                }
                cur = cur.base_name();
            }
        }
        let nsec_names = nodes
            .iter()
            .filter(|(_, n)| n.rrsets.get(&RecordType::NSEC).is_some_and(|s| !s.records.is_empty()))
            .map(|(k, _)| Name::from(k).to_lowercase())
            .collect();
        let nsec3 = Self::nsec3_index(&nodes, &origin_lower);
        let mut has_dname = false;
        for (name, node) in &nodes {
            if let Some(d) = node.rrsets.get(&RecordType::DNAME).filter(|s| !s.records.is_empty()) {
                if d.records.len() > 1 || node.rrsets.get(&RecordType::CNAME).is_some_and(|c| !c.records.is_empty()) {
                    return Err(ZoneError::BadDname(name.to_string()));
                }
                has_dname = true;
            }
        }
        Ok(Self { origin, origin_lower, nodes, ents, soa, count, nsec_names, nsec3, has_dname })
    }

    fn nsec3_index(nodes: &HashMap<LowerName, Node>, origin: &LowerName) -> Option<Nsec3Index> {
        use dns_core::proto::dnssec::rdata::DNSSECRData;
        let param = nodes.get(origin)?.rrsets.get(&RecordType::NSEC3PARAM)?.records.iter().find_map(|r| match &r.data {
            RData::DNSSEC(DNSSECRData::NSEC3PARAM(p)) if p.flags() == 0 => Some((p.salt().to_vec(), p.iterations())),
            _ => None,
        })?;
        let mut owners = BTreeMap::new();
        for (k, n) in nodes {
            let Some(set) = n.rrsets.get(&RecordType::NSEC3) else { continue };
            let ok = set.records.iter().any(|r| match &r.data {
                RData::DNSSEC(DNSSECRData::NSEC3(x)) => x.salt() == param.0.as_slice() && x.iterations() == param.1,
                _ => false,
            });
            if ok {
                let label = Name::from(k).iter().next().map(|l| String::from_utf8_lossy(l).to_ascii_lowercase()).unwrap_or_default();
                owners.insert(label, k.clone());
            }
        }
        (!owners.is_empty()).then_some(Nsec3Index { salt: param.0, iterations: param.1, owners })
    }

    pub fn origin(&self) -> &Name {
        &self.origin
    }
    pub fn origin_lower(&self) -> &LowerName {
        &self.origin_lower
    }
    pub fn soa(&self) -> &Record {
        &self.soa
    }
    pub fn serial(&self) -> u32 {
        match &self.soa.data {
            RData::SOA(s) => s.serial,
            _ => 0,
        }
    }
    /// (refresh, retry, expire, minimum)
    pub fn soa_timers(&self) -> (u32, u32, u32, u32) {
        match &self.soa.data {
            RData::SOA(s) => (s.refresh.max(0) as u32, s.retry.max(0) as u32, s.expire.max(0) as u32, s.minimum),
            _ => (3600, 600, 604_800, 300),
        }
    }
    pub fn record_count(&self) -> usize {
        self.count
    }

    /// Negative-answer SOA with TTL = min(SOA TTL, SOA MINIMUM) (RFC 2308 §3).
    pub fn negative_soa(&self) -> Record {
        let mut s = self.soa.clone();
        if let RData::SOA(d) = &self.soa.data {
            s.ttl = s.ttl.min(d.minimum);
        }
        s
    }

    /// All records, SOA first (AXFR order). RRSIGs included.
    pub fn all_records(&self) -> Vec<Record> {
        let mut out = Vec::with_capacity(self.count);
        out.push(self.soa.clone());
        let mut keys: Vec<&LowerName> = self.nodes.keys().collect();
        keys.sort();
        for k in keys {
            if let Some(node) = self.nodes.get(k) {
                let mut types: Vec<&RecordType> = node.rrsets.keys().collect();
                types.sort_by_key(|t| u16::from(**t));
                for t in types {
                    if let Some(set) = node.rrsets.get(t) {
                        for r in &set.records {
                            if r.record_type() != RecordType::SOA {
                                out.push(r.clone());
                            }
                        }
                        out.extend(set.rrsigs.iter().cloned());
                    }
                }
            }
        }
        out
    }

    /// Is the zone DNSSEC-signed (has an NSEC or NSEC3 chain)?
    pub fn is_signed(&self) -> bool {
        !self.nsec_names.is_empty() || self.nsec3.is_some()
    }

    /// Does the zone use NSEC3?
    pub fn uses_nsec3(&self) -> bool {
        self.nsec3.is_some()
    }

    fn n3_hash(idx: &Nsec3Index, name: &Name) -> String {
        dns_core::dnssec::nsec3_hash(name, &idx.salt, idx.iterations).unwrap_or_default()
    }

    /// NSEC3 (+RRSIG) whose owner hash equals the hash of `name`.
    fn n3_match(&self, name: &Name) -> Vec<Record> {
        let Some(idx) = &self.nsec3 else { return Vec::new() };
        idx.owners.get(&Self::n3_hash(idx, name)).map(|o| self.with_sigs(o, RecordType::NSEC3)).unwrap_or_default()
    }

    /// NSEC3 (+RRSIG) covering the hash of `name` (strict predecessor, wrapping).
    fn n3_cover(&self, name: &Name) -> Vec<Record> {
        let Some(idx) = &self.nsec3 else { return Vec::new() };
        let h = Self::n3_hash(idx, name);
        let owner = idx.owners.range(..h).next_back().or_else(|| idx.owners.iter().next_back());
        owner.map(|(_, o)| self.with_sigs(o, RecordType::NSEC3)).unwrap_or_default()
    }

    /// Closest (provable) encloser proof for `name`: NSEC3 matching the closest ancestor
    /// that has one, plus NSEC3 covering the next closer name (RFC 5155 §7.2.1).
    fn n3_closest_encloser_proof(&self, name: &Name) -> Vec<Record> {
        let mut out = Vec::new();
        let mut child = name.clone();
        let mut anc = name.base_name();
        while anc.num_labels() >= self.origin.num_labels() {
            let m = self.n3_match(&anc);
            if !m.is_empty() {
                out.extend(m);
                out.extend(self.n3_cover(&child));
                break;
            }
            if anc.num_labels() == 0 {
                break;
            }
            child = anc.clone();
            anc = anc.base_name();
        }
        out
    }

    /// Proof that `name` exists but has no data of the asked type.
    fn deny_nodata(&self, name: &Name) -> Vec<Record> {
        if self.nsec3.is_none() {
            return self.nsec_at(name);
        }
        let m = self.n3_match(name);
        if m.is_empty() { self.n3_closest_encloser_proof(name) } else { m }
    }

    /// Proof for an empty non-terminal.
    fn deny_ent(&self, name: &Name) -> Vec<Record> {
        if self.nsec3.is_none() { self.nsec_covering(name) } else { self.n3_match(name) }
    }

    /// Proof that `name` does not exist (closest encloser `ce`, wildcard `wc` absent).
    fn deny_nx(&self, name: &Name, ce: &Name, wc: &Name) -> Vec<Record> {
        if self.nsec3.is_none() {
            let mut v = self.nsec_covering(name);
            v.extend(self.nsec_covering(wc));
            return v;
        }
        let mut v = self.n3_match(ce);
        v.extend(self.n3_cover(&name.trim_to(ce.num_labels() as usize + 1)));
        v.extend(self.n3_cover(wc));
        v
    }

    /// Wildcard answer: proof that no closer match exists.
    fn deny_closer(&self, name: &Name, ce: &Name) -> Vec<Record> {
        if self.nsec3.is_none() { self.nsec_covering(name) } else { self.n3_cover(&name.trim_to(ce.num_labels() as usize + 1)) }
    }

    /// Referral to a child without DS.
    fn deny_ds(&self, cut: &Name) -> Vec<Record> {
        self.deny_nodata(cut)
    }

    fn with_sigs(&self, name: &LowerName, t: RecordType) -> Vec<Record> {
        self.rrset(name, t).map(|s| s.records.iter().chain(s.rrsigs.iter()).cloned().collect()).unwrap_or_default()
    }

    /// NSEC (+RRSIG) owned by `name`.
    fn nsec_at(&self, name: &Name) -> Vec<Record> {
        self.with_sigs(&LowerName::new(name), RecordType::NSEC)
    }

    /// NSEC (+RRSIG) whose span covers `name` (canonical predecessor, wrapping).
    fn nsec_covering(&self, name: &Name) -> Vec<Record> {
        let key = name.to_lowercase();
        let owner = self.nsec_names.range(..=key).next_back().or_else(|| self.nsec_names.iter().next_back());
        owner.map(|o| self.nsec_at(o)).unwrap_or_default()
    }

    /// SOA (+RRSIG) for negative answers.
    fn negative_authority(&self, dnssec: bool) -> (Record, Vec<Record>) {
        let soa = self.negative_soa();
        let sigs =
            if dnssec { self.rrset(&self.origin_lower, RecordType::SOA).map(|s| s.rrsigs.clone()).unwrap_or_default() } else { Vec::new() };
        (soa, sigs)
    }

    fn closest_encloser(&self, name: &Name) -> Name {
        let mut ce = name.base_name();
        while !self.name_exists(&LowerName::new(&ce)) && ce.num_labels() > self.origin.num_labels() {
            ce = ce.base_name();
        }
        if ce.num_labels() < self.origin.num_labels() { self.origin.clone() } else { ce }
    }

    fn dedup(mut v: Vec<Record>) -> Vec<Record> {
        let mut seen = HashSet::new();
        v.retain(|r| seen.insert((r.name.to_lowercase(), r.record_type(), r.data.to_string())));
        v
    }

    /// DNAME RRset at the closest proper ancestor of `name` within the zone.
    fn dname_above(&self, name: &LowerName) -> Option<&RRset> {
        let mut cur: Name = Name::from(name).base_name();
        loop {
            let l = LowerName::new(&cur);
            if !self.origin_lower.zone_of(&l) {
                return None;
            }
            if let Some(s) = self.nodes.get(&l).and_then(|n| n.rrsets.get(&RecordType::DNAME)).filter(|s| !s.records.is_empty()) {
                return Some(s);
            }
            if cur.num_labels() == 0 {
                return None;
            }
            cur = cur.base_name();
        }
    }

    /// Get an RRset by exact name/type.
    pub fn rrset(&self, name: &LowerName, rtype: RecordType) -> Option<&RRset> {
        self.nodes.get(name)?.rrsets.get(&rtype)
    }

    /// Does the name exist (including empty non-terminals)?
    pub fn name_exists(&self, name: &LowerName) -> bool {
        self.nodes.contains_key(name) || self.ents.contains(name)
    }

    fn find_cut(&self, qname: &LowerName) -> Option<(LowerName, &RRset)> {
        // Walk from just below the apex down to qname.
        let q: Name = qname.into();
        let total = q.num_labels();
        let apex = self.origin.num_labels();
        for n in (apex + 1)..=total {
            let cand = LowerName::new(&q.trim_to(n as usize));
            if let Some(set) = self.rrset(&cand, RecordType::NS)
                && !set.records.is_empty()
            {
                return Some((cand, set));
            }
        }
        None
    }

    fn glue_for(&self, targets: impl Iterator<Item = Name>) -> Vec<Record> {
        let mut out = Vec::new();
        for t in targets {
            let l = LowerName::new(&t);
            if !self.origin_lower.zone_of(&l) {
                continue;
            }
            for rt in [RecordType::A, RecordType::AAAA] {
                if let Some(s) = self.rrset(&l, rt) {
                    out.extend(s.records.iter().cloned());
                }
            }
        }
        out
    }

    fn additional_targets(records: &[Record]) -> Vec<Name> {
        records
            .iter()
            .filter_map(|r| match &r.data {
                RData::MX(mx) => Some(mx.exchange.clone()),
                RData::NS(ns) => Some(ns.0.clone()),
                RData::SRV(srv) => Some(srv.target.clone()),
                _ => None,
            })
            .collect()
    }

    /// Lookup `qname`/`qtype`. `qname` must be at or below the origin. With `dnssec`
    /// (DO bit) RRSIGs are included and, for signed zones, NSEC denial proofs.
    pub fn lookup(&self, qname: &Name, qtype: RecordType, dnssec: bool) -> Lookup {
        let proofs = dnssec && self.is_signed();
        let mut answers: Vec<Record> = Vec::new();
        let mut authority: Vec<Record> = Vec::new();
        let mut current = qname.clone();
        let mut wildcard_used = false;
        let negative = |answers: Vec<Record>, mut proof: Vec<Record>, nx: bool| -> Lookup {
            let (soa, sigs) = self.negative_authority(dnssec);
            proof.extend(sigs);
            let proof = Self::dedup(proof);
            if nx {
                Lookup::NxDomain { soa, answers, proof }
            } else if answers.is_empty() {
                Lookup::NoData { soa, proof }
            } else {
                // CNAME chain ending in NODATA: still a NOERROR answer with the chain.
                Lookup::Answer { answers, additional: Vec::new(), wildcard: false, authority: proof }
            }
        };
        for _ in 0..=MAX_CNAME_CHAIN {
            let lq = LowerName::new(&current);
            if !self.origin_lower.zone_of(&lq) {
                return Lookup::CnameOut { answers, target: current };
            }
            // Delegation (except DS at the cut, which the parent answers).
            if let Some((cut, ns)) = self.find_cut(&lq) {
                let ds_at_cut = cut == lq && qtype == RecordType::DS;
                if !ds_at_cut {
                    if !answers.is_empty() {
                        return Lookup::CnameOut { answers, target: current };
                    }
                    let glue = self.glue_for(ns.records.iter().filter_map(|r| match &r.data {
                        RData::NS(n) => Some(n.0.clone()),
                        _ => None,
                    }));
                    let mut ds = Vec::new();
                    if dnssec {
                        ds = self.with_sigs(&cut, RecordType::DS);
                        if ds.is_empty() && proofs {
                            ds = self.deny_ds(&Name::from(&cut)); // proves the child is unsigned
                        }
                    }
                    return Lookup::Referral { ns: ns.records.clone(), glue, ds };
                }
            }
            // DNAME at a proper ancestor redirects the whole subtree (RFC 6672 §3.2).
            if self.has_dname
                && let Some(set) = self.dname_above(&lq)
                && let Some(d) = set.records.first()
            {
                answers.extend(set.records.iter().cloned());
                if dnssec {
                    answers.extend(set.rrsigs.iter().cloned());
                }
                match dns_core::dname::synthesize(&current, d) {
                    Ok(Some(cname)) => {
                        let RData::CNAME(target) = &cname.data else { break };
                        let target = target.0.clone();
                        answers.push(cname); // unsigned: validators derive it from the DNAME
                        current = target;
                        continue;
                    }
                    Ok(None) => {}
                    Err(dns_core::dname::TooLong) => return Lookup::YxDomain { answers },
                }
            }
            let (node, synth_owner) = if let Some(n) = self.nodes.get(&lq) {
                (Some(n), None)
            } else if self.ents.contains(&lq) {
                // empty non-terminal
                let proof = if proofs { self.deny_ent(&current) } else { Vec::new() };
                return negative(answers, proof, false);
            } else {
                let ce = self.closest_encloser(&current);
                let wc = match Name::from_ascii("*").and_then(|w| w.append_domain(&ce)) {
                    Ok(w) => w,
                    Err(_) => return negative(answers, Vec::new(), true),
                };
                match self.nodes.get(&LowerName::new(&wc)) {
                    Some(n) => {
                        wildcard_used = true;
                        if proofs {
                            authority.extend(self.deny_closer(&current, &ce)); // no closer match exists
                        }
                        (Some(n), Some((current.clone(), wc, ce)))
                    }
                    None => {
                        let proof = if proofs { self.deny_nx(&current, &ce, &wc) } else { Vec::new() };
                        return negative(answers, proof, true);
                    }
                }
            };
            let Some(node) = node else {
                return negative(answers, Vec::new(), true);
            };
            let rewrite = |r: &Record| -> Record {
                let mut r = r.clone();
                if let Some((o, _, _)) = &synth_owner {
                    r.name = o.clone();
                }
                r
            };
            let push_set = |set: &RRset, out: &mut Vec<Record>| {
                out.extend(set.records.iter().map(rewrite));
                if dnssec {
                    out.extend(set.rrsigs.iter().map(rewrite));
                }
            };
            if qtype == RecordType::ANY {
                for (t, set) in &node.rrsets {
                    if *t != RecordType::RRSIG {
                        push_set(set, &mut answers);
                    }
                }
                let add = self.glue_for(Self::additional_targets(&answers).into_iter());
                return Lookup::Answer { answers, additional: add, wildcard: wildcard_used, authority: Self::dedup(authority) };
            }
            if let Some(set) = node.rrsets.get(&qtype).filter(|s| !s.records.is_empty()) {
                push_set(set, &mut answers);
                let add = self.glue_for(Self::additional_targets(&set.records).into_iter());
                return Lookup::Answer { answers, additional: add, wildcard: wildcard_used, authority: Self::dedup(authority) };
            }
            if qtype != RecordType::CNAME
                && let Some(set) = node.rrsets.get(&RecordType::CNAME).filter(|s| !s.records.is_empty())
            {
                push_set(set, &mut answers);
                let target = match set.records.first().map(|r| &r.data) {
                    Some(RData::CNAME(c)) => c.0.clone(),
                    _ => return Lookup::Answer { answers, additional: Vec::new(), wildcard: wildcard_used, authority },
                };
                current = target;
                continue;
            }
            // NODATA at an existing (or wildcard-synthesised) name.
            let mut proof = authority.clone();
            if proofs {
                match &synth_owner {
                    Some((_, wc, ce)) => {
                        if self.nsec3.is_some() {
                            proof.extend(self.n3_match(ce));
                            proof.extend(self.n3_match(wc));
                        } else {
                            proof.extend(self.nsec_at(wc));
                        }
                    }
                    None => proof.extend(self.deny_nodata(&current)),
                }
            }
            return negative(answers, proof, false);
        }
        // CNAME chain too long
        Lookup::Answer { answers, additional: Vec::new(), wildcard: wildcard_used, authority }
    }

    /// Compute (removed, added) records to go from `self` to `new` (SOA excluded).
    pub fn diff(&self, new: &Zone) -> (Vec<Record>, Vec<Record>) {
        let key = |r: &Record| (LowerName::new(&r.name), r.record_type(), r.ttl, r.data.to_string());
        let old_set: HashMap<_, Record> =
            self.all_records().into_iter().filter(|r| r.record_type() != RecordType::SOA).map(|r| (key(&r), r)).collect();
        let new_set: HashMap<_, Record> =
            new.all_records().into_iter().filter(|r| r.record_type() != RecordType::SOA).map(|r| (key(&r), r)).collect();
        let removed = old_set.iter().filter(|(k, _)| !new_set.contains_key(*k)).map(|(_, r)| r.clone()).collect();
        let added = new_set.iter().filter(|(k, _)| !old_set.contains_key(*k)).map(|(_, r)| r.clone()).collect();
        (removed, added)
    }

    /// Apply a diff (removing then adding) and install `new_soa`.
    pub fn apply(&self, removed: &[Record], added: &[Record], new_soa: Record, limit: usize) -> Result<Zone, ZoneError> {
        let key = |r: &Record| (LowerName::new(&r.name), r.record_type(), r.data.to_string());
        let rm: HashSet<_> = removed.iter().map(key).collect();
        let mut recs: Vec<Record> =
            self.all_records().into_iter().filter(|r| r.record_type() != RecordType::SOA && !rm.contains(&key(r))).collect();
        recs.extend(added.iter().filter(|r| r.record_type() != RecordType::SOA).cloned());
        recs.push(new_soa);
        Zone::from_records_limited(&self.origin, recs, limit)
    }
}

/// Shared handle to a zone snapshot.
pub type ZoneRef = Arc<Zone>;

/// Non-fatal zone quality findings (named-checkzone style).
pub fn lint(zone: &Zone) -> Vec<String> {
    let mut w = Vec::new();
    for (name, node) in &zone.nodes {
        for set in node.rrsets.values() {
            for r in &set.records {
                if r.ttl == 0 && r.record_type() != RecordType::SOA {
                    w.push(format!("{} {}: TTL is 0", r.name, r.record_type()));
                }
                let target = match &r.data {
                    RData::MX(mx) => Some(("MX", mx.exchange.clone())),
                    RData::NS(ns) => Some(("NS", ns.0.clone())),
                    RData::SRV(s) => Some(("SRV", s.target.clone())),
                    _ => None,
                };
                if let Some((kind, t)) = target {
                    let lt = LowerName::new(&t);
                    if zone.origin_lower.zone_of(&lt) {
                        let has_addr = zone.rrset(&lt, RecordType::A).is_some() || zone.rrset(&lt, RecordType::AAAA).is_some();
                        let is_cname = zone.rrset(&lt, RecordType::CNAME).is_some();
                        if is_cname {
                            w.push(format!("{name} {kind} target {t} is a CNAME (RFC 2181 §10.3)"));
                        } else if !has_addr && !(kind == "SRV" && t.is_root()) {
                            w.push(format!("{name} {kind} target {t} has no A/AAAA record in the zone"));
                        }
                    }
                }
            }
        }
    }
    let (refresh, retry, expire, minimum) = zone.soa_timers();
    if retry >= refresh {
        w.push(format!("SOA retry ({retry}) should be lower than refresh ({refresh})"));
    }
    if expire < refresh.saturating_add(retry) {
        w.push(format!("SOA expire ({expire}) should be greater than refresh + retry"));
    }
    if minimum > 86_400 {
        w.push(format!("SOA minimum/negative TTL ({minimum}) is larger than one day"));
    }
    w.sort();
    w
}

#[cfg(test)]
mod tests {
    use super::*;
    use dns_core::zonefile::parse_str;

    pub(crate) const ZONE: &str = r#"
$TTL 3600
@       IN SOA ns1 hostmaster 2024010101 7200 3600 1209600 300
        IN NS ns1
        IN NS ns2
        IN MX 10 mail
ns1     IN A 192.0.2.1
ns2     IN A 192.0.2.2
mail    IN A 192.0.2.25
www     IN A 192.0.2.10
www     IN AAAA 2001:db8::10
alias   IN CNAME www
ext     IN CNAME www.example.net.
loop1   IN CNAME loop2
loop2   IN CNAME loop1
*.wild  IN A 192.0.2.99
a.b.c   IN TXT "deep"
sub     IN NS ns.sub
ns.sub  IN A 192.0.2.53
sub     IN DS 12345 8 2 49FD46E6C4B45C55D4AC69CBD3CD34AC1AFE51DE1A6D5C4C9F2A4DFA2D5E7F3A
"#;

    pub(crate) fn zone() -> Zone {
        let origin = Name::from_ascii("example.com.").unwrap();
        Zone::from_records(&origin, parse_str(ZONE, &origin, None).unwrap()).unwrap()
    }

    fn n(s: &str) -> Name {
        Name::from_ascii(s).unwrap()
    }

    #[test]
    fn positive_and_additional() {
        let z = zone();
        match z.lookup(&n("example.com."), RecordType::MX, false) {
            Lookup::Answer { answers, additional, .. } => {
                assert_eq!(answers.len(), 1);
                assert_eq!(additional.len(), 1);
            }
            o => panic!("{o:?}"),
        }
        // case-insensitive
        assert!(matches!(z.lookup(&n("WWW.Example.COM."), RecordType::AAAA, false), Lookup::Answer { .. }));
    }

    #[test]
    fn negative() {
        let z = zone();
        match z.lookup(&n("www.example.com."), RecordType::TXT, false) {
            Lookup::NoData { soa, .. } => assert_eq!(soa.ttl, 300),
            o => panic!("{o:?}"),
        }
        assert!(matches!(z.lookup(&n("nope.example.com."), RecordType::A, false), Lookup::NxDomain { .. }));
        // empty non-terminal b.c → NODATA, not NXDOMAIN
        assert!(matches!(z.lookup(&n("b.c.example.com."), RecordType::A, false), Lookup::NoData { .. }));
        assert!(matches!(z.lookup(&n("c.example.com."), RecordType::A, false), Lookup::NoData { .. }));
    }

    #[test]
    fn cname_chain() {
        let z = zone();
        match z.lookup(&n("alias.example.com."), RecordType::A, false) {
            Lookup::Answer { answers, .. } => {
                assert_eq!(answers.len(), 2);
                assert_eq!(answers[0].record_type(), RecordType::CNAME);
            }
            o => panic!("{o:?}"),
        }
        assert!(
            matches!(z.lookup(&n("alias.example.com."), RecordType::CNAME, false), Lookup::Answer { ref answers, .. } if answers.len() == 1)
        );
        assert!(matches!(z.lookup(&n("ext.example.com."), RecordType::A, false), Lookup::CnameOut { .. }));
        // loops terminate
        let _ = z.lookup(&n("loop1.example.com."), RecordType::A, false);
    }

    #[test]
    fn wildcard() {
        let z = zone();
        match z.lookup(&n("foo.wild.example.com."), RecordType::A, false) {
            Lookup::Answer { answers, wildcard, .. } => {
                assert!(wildcard);
                assert_eq!(answers[0].name, n("foo.wild.example.com."));
            }
            o => panic!("{o:?}"),
        }
        assert!(matches!(z.lookup(&n("x.y.wild.example.com."), RecordType::A, false), Lookup::Answer { .. }));
        assert!(matches!(z.lookup(&n("foo.wild.example.com."), RecordType::MX, false), Lookup::NoData { .. }));
    }

    #[test]
    fn delegation() {
        let z = zone();
        match z.lookup(&n("host.sub.example.com."), RecordType::A, false) {
            Lookup::Referral { ns, glue, .. } => {
                assert_eq!(ns.len(), 1);
                assert_eq!(glue.len(), 1);
            }
            o => panic!("{o:?}"),
        }
        // DS at the cut is answered by the parent.
        assert!(matches!(z.lookup(&n("sub.example.com."), RecordType::DS, false), Lookup::Answer { .. }));
        match z.lookup(&n("sub.example.com."), RecordType::A, true) {
            Lookup::Referral { ds, .. } => assert_eq!(ds.len(), 1),
            o => panic!("{o:?}"),
        }
    }

    #[test]
    fn validation_errors() {
        let origin = n("example.com.");
        let bad = "@ IN SOA ns hm 1 2 3 4 5\n@ IN NS ns\nx IN CNAME y\nx IN A 192.0.2.1\n";
        assert_eq!(
            Zone::from_records(&origin, parse_str(bad, &origin, None).unwrap()).unwrap_err(),
            ZoneError::CnameConflict("x.example.com.".into())
        );
        let nons = "@ IN SOA ns hm 1 2 3 4 5\n";
        assert_eq!(Zone::from_records(&origin, parse_str(nons, &origin, None).unwrap()).unwrap_err(), ZoneError::NoApexNs);
        let oz = "@ IN SOA ns hm 1 2 3 4 5\n@ IN NS ns\nwww.example.org. IN A 192.0.2.1\n";
        assert!(matches!(Zone::from_records(&origin, parse_str(oz, &origin, None).unwrap()), Err(ZoneError::OutOfZone(..))));
    }

    #[test]
    fn diff_apply_roundtrip() {
        let z = zone();
        let origin = n("example.com.");
        let text = ZONE.replace("2024010101", "2024010102").replace("192.0.2.10", "192.0.2.11");
        let z2 = Zone::from_records(&origin, parse_str(&text, &origin, None).unwrap()).unwrap();
        let (rm, add) = z.diff(&z2);
        assert_eq!((rm.len(), add.len()), (1, 1));
        let z3 = z.apply(&rm, &add, z2.soa().clone(), usize::MAX).unwrap();
        assert_eq!(z3.serial(), 2024010102);
        let (rm, add) = z3.diff(&z2);
        assert!(rm.is_empty() && add.is_empty());
    }

    #[test]
    fn lint_findings() {
        let origin = n("example.com.");
        let t = "@ IN SOA ns hm 1 3600 7200 100 5\n@ IN NS ns\n@ IN MX 10 nomail\n";
        let z = Zone::from_records(&origin, parse_str(t, &origin, None).unwrap()).unwrap();
        let w = lint(&z);
        assert!(w.iter().any(|s| s.contains("retry")));
        assert!(w.iter().any(|s| s.contains("nomail")));
    }
}
