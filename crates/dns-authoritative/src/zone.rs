//! Immutable zone snapshot and the RFC 1034 section 4.3.2 / RFC 4592 lookup algorithm.
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use dns_core::names::{Suffixes, from_suffix};
use dns_core::proto::rr::{DNSClass, LowerName, Name, RData, Record, RecordType};

mod wire;
pub use wire::Sections;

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

/// One RRset in wire format, read from its [`Node`]: the records' TTL and RDATA, and the
/// RRSIGs covering it, each as a sequence of `[ttl: u32][rdlength: u16][rdata]` with
/// uncompressed names. The owner name is that of the node, so it is not stored per record.
/// This takes a fraction of the memory of `Record` objects (an A record: 10 bytes instead of
/// ~300); records are rebuilt only for the RRsets an answer needs.
#[derive(Debug, Clone, Copy)]
struct Packed<'a> {
    rtype: RecordType,
    data: &'a [u8],
    sigs: &'a [u8],
}

/// Iterate `(ttl, rdata)` of a packed buffer.
fn entries(buf: &[u8]) -> impl Iterator<Item = (u32, &[u8])> {
    let mut i = 0;
    std::iter::from_fn(move || {
        let h = buf.get(i..i + 6)?;
        let ttl = u32::from_be_bytes([h[0], h[1], h[2], h[3]]);
        let len = usize::from(u16::from_be_bytes([h[4], h[5]]));
        let rd = buf.get(i + 6..i + 6 + len)?;
        i += 6 + len;
        Some((ttl, rd))
    })
}

/// Encode RDATA without name compression, keeping the case of names.
fn encode_rdata(rd: &RData, out: &mut Vec<u8>) -> Option<()> {
    use dns_core::proto::serialize::binary::{BinEncodable, BinEncoder, NameEncoding};
    out.clear();
    let mut e = BinEncoder::new(out);
    e.set_name_encoding(NameEncoding::Uncompressed);
    rd.emit(&mut e).ok()?;
    (out.len() <= usize::from(u16::MAX)).then_some(())
}

fn decode(owner: &Name, rtype: RecordType, buf: &[u8]) -> Vec<Record> {
    use dns_core::proto::serialize::binary::{BinDecoder, Restrict};
    entries(buf)
        .filter_map(|(ttl, rd)| {
            let mut d = BinDecoder::new(rd);
            let data = RData::read(&mut d, rtype, Restrict::new(rd.len() as u16)).ok()?;
            Some(Record::from_rdata(owner.clone(), ttl, data))
        })
        .collect()
}

impl Packed<'_> {
    /// Has records of the type (not only signatures)?
    fn has_records(self) -> bool {
        !self.data.is_empty()
    }
    fn len(self) -> usize {
        entries(self.data).count()
    }
    fn records(self, owner: &Name) -> Vec<Record> {
        decode(owner, self.rtype, self.data)
    }
    fn rrsigs(self, owner: &Name) -> Vec<Record> {
        decode(owner, RecordType::RRSIG, self.sigs)
    }
    fn materialize(self, owner: &Name) -> RRset {
        RRset { rtype: self.rtype, records: self.records(owner), rrsigs: self.rrsigs(owner) }
    }
}

/// Packed RRsets of one name being built: plain vectors until the zone is complete.
#[derive(Default)]
struct BuildSet {
    data: Vec<u8>,
    sigs: Vec<u8>,
    count: usize,
    nsigs: usize,
}

impl BuildSet {
    /// Append unless an equal RR is already there (RFC 2181 section 5). Names compare without
    /// regard to case, so an RR that differs from another only in the case of a name is a
    /// duplicate: same length and equal ignoring ASCII case are checked by decoding.
    fn push(&mut self, sig: bool, ttl: u32, rd: &[u8], rtype: RecordType, seen: Option<&mut HashSet<Vec<u8>>>) -> bool {
        let buf = if sig { &self.sigs } else { &self.data };
        let dup = match seen {
            Some(seen) => !seen.insert(rd.to_vec()),
            None => entries(buf).any(|(_, x)| x == rd || (x.len() == rd.len() && x.eq_ignore_ascii_case(rd) && same_rdata(rtype, x, rd))),
        };
        if dup {
            return false;
        }
        let buf = if sig { &mut self.sigs } else { &mut self.data };
        buf.extend_from_slice(&ttl.to_be_bytes());
        buf.extend_from_slice(&(rd.len() as u16).to_be_bytes());
        buf.extend_from_slice(rd);
        if sig {
            self.nsigs += 1
        } else {
            self.count += 1
        }
        true
    }

    /// RFC 2181 section 5.2: one TTL per RRset - the minimum.
    fn unify_ttl(&mut self) {
        if let Some(min) = entries(&self.data).map(|(t, _)| t).min() {
            let mut i = 0;
            while i + 6 <= self.data.len() {
                self.data[i..i + 4].copy_from_slice(&min.to_be_bytes());
                i += 6 + usize::from(u16::from_be_bytes([self.data[i + 4], self.data[i + 5]]));
            }
        }
    }
}

/// Do two RDATA encodings that are equal ignoring ASCII case hold the same data? Only
/// names may differ in case, so compare the decoded values.
fn same_rdata(rtype: RecordType, a: &[u8], b: &[u8]) -> bool {
    let root = Name::root();
    let (x, y) = (
        decode(&root, rtype, &[&0u32.to_be_bytes()[..], &(a.len() as u16).to_be_bytes()[..], a].concat()),
        decode(&root, rtype, &[&0u32.to_be_bytes()[..], &(b.len() as u16).to_be_bytes()[..], b].concat()),
    );
    matches!((x.first(), y.first()), (Some(x), Some(y)) if x.data == y.data)
}

/// The RRsets of one name being built, in the order they came.
#[derive(Default)]
struct BuildNode(Vec<(RecordType, BuildSet)>);

impl BuildNode {
    fn unpack(node: &Node) -> Self {
        let set = |s: Packed<'_>| BuildSet { data: s.data.to_vec(), sigs: s.sigs.to_vec(), count: s.len(), nsigs: entries(s.sigs).count() };
        BuildNode(node.rrsets().values().map(|s| (s.rtype, set(s))).collect())
    }

    fn pack(mut self, name: &[u8]) -> Node {
        let size: usize = self.0.iter().map(|(_, s)| 10 + s.data.len() + s.sigs.len()).sum();
        let mut b = Vec::with_capacity(1 + name.len() + size);
        b.push(name.len() as u8); // a name has at most 254 bytes without the root
        b.extend_from_slice(name);
        for (t, s) in &mut self.0 {
            s.unify_ttl();
            b.extend_from_slice(&u16::from(*t).to_ne_bytes());
            b.extend_from_slice(&(s.data.len() as u32).to_ne_bytes());
            b.extend_from_slice(&(s.sigs.len() as u32).to_ne_bytes());
            b.extend_from_slice(&s.data);
            b.extend_from_slice(&s.sigs);
        }
        Node(b.into_boxed_slice())
    }
}

/// A name of the zone with all its RRsets in one block of memory: the length of the name, the
/// name (see [`Key`]), and for each RRset its type, the lengths of data and signatures, and both.
/// A lookup reads one place in memory, and a zone of a million names needs a million blocks.
#[derive(Debug, Clone)]
struct Node(Box<[u8]>);

impl Node {
    fn name(&self) -> &[u8] {
        &self.0[1..1 + usize::from(self.0[0])]
    }
    fn rrsets(&self) -> TypeMap<'_> {
        TypeMap(&self.0[1 + usize::from(self.0[0])..])
    }
    /// Delegation (or the apex, which callers exclude).
    fn is_cut(&self) -> bool {
        self.rrsets().get(&RecordType::NS).is_some_and(Packed::has_records)
    }
}

// nodes are found by their name
impl std::borrow::Borrow<[u8]> for Node {
    fn borrow(&self) -> &[u8] {
        self.name()
    }
}
impl std::hash::Hash for Node {
    fn hash<H: std::hash::Hasher>(&self, h: &mut H) {
        self.name().hash(h);
    }
}
impl PartialEq for Node {
    fn eq(&self, o: &Self) -> bool {
        self.name() == o.name()
    }
}
impl Eq for Node {}

/// The RRsets of a node. Names rarely have more than a few types, so they are searched in turn.
#[derive(Clone, Copy)]
struct TypeMap<'a>(&'a [u8]);

impl<'a> TypeMap<'a> {
    fn raw(self) -> impl Iterator<Item = (u16, &'a [u8], &'a [u8])> {
        let mut rest = self.0;
        std::iter::from_fn(move || {
            let (h, r) = rest.split_first_chunk::<10>()?;
            let (data, r) = r.split_at_checked(u32::from_ne_bytes([h[2], h[3], h[4], h[5]]) as usize)?;
            let (sigs, r) = r.split_at_checked(u32::from_ne_bytes([h[6], h[7], h[8], h[9]]) as usize)?;
            rest = r;
            Some((u16::from_ne_bytes([h[0], h[1]]), data, sigs))
        })
    }
    fn get(self, t: &RecordType) -> Option<Packed<'a>> {
        let n = u16::from(*t);
        self.raw().find(|s| s.0 == n).map(|(_, data, sigs)| Packed { rtype: *t, data, sigs })
    }
    fn values(self) -> impl Iterator<Item = Packed<'a>> {
        self.raw().map(|(t, data, sigs)| Packed { rtype: RecordType::from(t), data, sigs })
    }
    fn len(self) -> usize {
        self.raw().count()
    }
}

/// Keys of the maps of a zone: lower-cased wire names without the root label. They take less
/// memory than `Name`s, and the parts of a query name can be looked up as they are.
type Key = Box<[u8]>;
type FastHash = foldhash::fast::RandomState;

fn key(name: &LowerName) -> Key {
    Suffixes::new(name).full().into()
}

/// The nodes of a zone by name.
#[derive(Debug, Clone, Default)]
struct NodeMap(HashSet<Node, FastHash>);

impl NodeMap {
    fn get_wire(&self, name: &[u8]) -> Option<&Node> {
        self.0.get(name)
    }
    fn get(&self, name: &LowerName) -> Option<&Node> {
        self.0.get(Suffixes::new(name).full())
    }
    fn contains_key(&self, name: &LowerName) -> bool {
        self.get(name).is_some()
    }
    fn len(&self) -> usize {
        self.0.len()
    }
    fn iter(&self) -> impl Iterator<Item = (LowerName, &Node)> {
        self.0.iter().map(|n| (LowerName::new(&from_suffix(n.name())), n))
    }
    fn keys(&self) -> impl Iterator<Item = LowerName> {
        self.iter().map(|(k, _)| k)
    }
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
    #[error("ANAME at {0} coexists with A, AAAA or CNAME")]
    AnameConflict(String),
    #[error("multiple ANAME records at {0}")]
    MultipleAname(String),
    #[error("ANAME at {0} points to itself or to the root")]
    BadAname(String),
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
    origin_wire: Suffixes,
    nodes: NodeMap,
    /// Empty non-terminals (names that exist only because something exists below them).
    ents: HashSet<Key, FastHash>,
    soa: Record,
    count: usize,
    /// Owners of NSEC records (canonical order) - non-empty for NSEC-signed zones.
    nsec_names: BTreeSet<Name>,
    /// NSEC3 chain (zones with NSEC3PARAM at the apex).
    nsec3: Option<Nsec3Index>,
    /// Any DNAME in the zone (lookups check ancestors only then).
    has_dname: bool,
    /// Any ANAME in the zone.
    has_aname: bool,
}

/// The NSEC3 chain: the hashes of all owner names, sorted.
#[derive(Debug, Clone)]
struct Nsec3Index {
    salt: Vec<u8>,
    iterations: u16,
    owners: Box<[[u8; 20]]>,
    /// Hashes of the zone name and of the wildcard below it, needed by most denials.
    apex: [u8; 20],
    apex_wildcard: [u8; 20],
}

/// Base32hex label of an NSEC3 owner.
fn hash_label(hash: &[u8; 20], out: &mut [u8; 32]) {
    data_encoding::BASE32_DNSSEC.encode_mut(hash, out);
}

impl Nsec3Index {
    fn hash(&self, name: &[u8]) -> [u8; 20] {
        dns_core::dnssec::nsec3_hash_wire(name, &self.salt, self.iterations)
    }

    /// Index of the first owner that is not below `h`. Hashes are spread evenly, so the search
    /// starts where `h` should be and is done after a few steps also in a large zone.
    fn lower_bound(&self, h: &[u8; 20]) -> usize {
        let n = self.owners.len();
        let top = u64::from_be_bytes([h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]]);
        let guess = ((u128::from(top) * n as u128) >> 64) as usize;
        let (mut lo, mut hi, mut step) = (guess, guess, 8);
        while lo > 0 && self.owners[lo - 1] >= *h {
            hi = lo;
            lo = lo.saturating_sub(step);
            step *= 4;
        }
        step = 8;
        while hi < n && self.owners[hi] < *h {
            lo = hi;
            hi = (hi + step).min(n);
            step *= 4;
        }
        lo + self.owners[lo..hi].partition_point(|o| o < h)
    }

    fn exact_hash(&self, h: &[u8; 20]) -> Option<usize> {
        let i = self.lower_bound(h);
        (self.owners.get(i) == Some(h)).then_some(i)
    }

    /// The owner before `h`; the last one when `h` comes before all.
    fn before(&self, h: &[u8; 20]) -> usize {
        self.lower_bound(h).checked_sub(1).unwrap_or(self.owners.len() - 1)
    }

    fn exact(&self, name: &[u8]) -> Option<usize> {
        self.exact_hash(&self.hash(name))
    }

    fn covering(&self, name: &[u8]) -> Option<usize> {
        Some(self.before(&self.hash(name)))
    }
}

/// Result of a lookup within one zone.
#[derive(Debug, Clone)]
pub enum Lookup {
    /// Authoritative positive answer (may include a CNAME chain and wildcard expansion).
    Answer { answers: Vec<Record>, additional: Vec<Record>, wildcard: bool, authority: Vec<Record> },
    /// CNAME whose target is outside this zone; caller may continue resolution.
    CnameOut { answers: Vec<Record>, target: Name, authority: Vec<Record> },
    /// Name exists, type does not.
    NoData { soa: Record, proof: Vec<Record> },
    /// Name does not exist (possibly after following a CNAME: `answers` holds the chain).
    NxDomain { soa: Record, answers: Vec<Record>, proof: Vec<Record> },
    /// Delegation to a child zone (not authoritative).
    Referral { ns: Vec<Record>, glue: Vec<Record>, ds: Vec<Record> },
    /// DNAME substitution would exceed the name length limit (RFC 6672 section 2.2): YXDOMAIN.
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
        let mut b = ZoneBuilder::new(origin, limit);
        for r in records {
            b.push(r)?;
        }
        b.finish()
    }

    /// Load a zone file record by record (the file is never held as a list of records);
    /// records for which `keep` is false are skipped.
    pub fn from_file(path: &std::path::Path, origin: &Name, limit: usize, keep: &dyn Fn(&Record) -> bool) -> Result<Self, String> {
        let mut b = ZoneBuilder::new(origin, limit);
        let mut err = None;
        dns_core::zonefile::parse_file_with(path, origin, &mut |r| match if keep(&r) { b.push(r) } else { Ok(()) } {
            Ok(()) => Ok(()),
            Err(e) => {
                err = Some(e.to_string());
                Err(dns_core::CoreError::ZoneFile("zone error".into()))
            }
        })
        .map_err(|e| err.take().unwrap_or_else(|| e.to_string()))?;
        b.finish().map_err(|e| e.to_string())
    }

    fn nsec3_index(nodes: &NodeMap, origin: &LowerName) -> Option<Nsec3Index> {
        use dns_core::proto::dnssec::rdata::DNSSECRData;
        let param =
            nodes.get(origin)?.rrsets().get(&RecordType::NSEC3PARAM)?.records(&Name::from(origin)).into_iter().find_map(|r| {
                match r.data {
                    RData::DNSSEC(DNSSECRData::NSEC3PARAM(p)) if p.flags() == 0 => Some((p.salt().to_vec(), p.iterations())),
                    _ => None,
                }
            })?;
        let mut owners = Vec::new();
        for n in &nodes.0 {
            let k = n.name();
            let Some(set) = n.rrsets().get(&RecordType::NSEC3) else { continue };
            let ok = set.records(&Name::root()).iter().any(|r| match &r.data {
                RData::DNSSEC(DNSSECRData::NSEC3(x)) => x.salt() == param.0.as_slice() && x.iterations() == param.1,
                _ => false,
            });
            if ok {
                // owners are `<hash>.<zone>`; anything else is no part of the chain
                let hash = k.get(1..33).filter(|_| k[0] == 32 && k.len() == 33 + Suffixes::new(origin).full().len());
                let mut h = [0; 24];
                if let Some(20) = hash.and_then(|l| data_encoding::BASE32_DNSSEC.decode_mut(l, &mut h[..20]).ok()) {
                    let mut o = [0; 20];
                    o.copy_from_slice(&h[..20]);
                    owners.push(o);
                }
            }
        }
        owners.sort_unstable();
        if owners.is_empty() {
            return None;
        }
        let mut idx = Nsec3Index { salt: param.0, iterations: param.1, owners: owners.into(), apex: [0; 20], apex_wildcard: [0; 20] };
        let origin = key(origin);
        idx.apex = idx.hash(&origin);
        idx.apex_wildcard = idx.hash(&[b"\x01*", &origin[..]].concat());
        Some(idx)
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

    /// Negative-answer SOA with TTL = min(SOA TTL, SOA MINIMUM) (RFC 2308 section 3).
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
        let mut keys: Vec<LowerName> = self.nodes.keys().collect();
        keys.sort();
        for k in &keys {
            if let Some(node) = self.nodes.get(k) {
                let mut sets: Vec<Packed> = node.rrsets().values().collect();
                sets.sort_by_key(|s| u16::from(s.rtype));
                let owner = Name::from(k);
                for set in sets {
                    out.extend(set.records(&owner).into_iter().filter(|r| r.record_type() != RecordType::SOA));
                    out.extend(set.rrsigs(&owner));
                }
            }
        }
        out
    }

    /// Visit every record (RRSIGs included, SOA once), one RRset decoded at a time - for
    /// scans of large zones that must not build a list of all records.
    pub fn for_each_record(&self, mut f: impl FnMut(Record)) {
        for (k, node) in self.nodes.iter() {
            let owner = Name::from(k);
            for set in node.rrsets().values() {
                set.records(&owner).into_iter().for_each(&mut f);
                set.rrsigs(&owner).into_iter().for_each(&mut f);
            }
        }
    }

    /// Largest TTL in the zone (read from the compact form, nothing decoded).
    pub fn max_ttl(&self) -> u32 {
        self.nodes
            .0
            .iter()
            .flat_map(|n| n.rrsets().values())
            .flat_map(|s| entries(s.data).chain(entries(s.sigs)).map(|(t, _)| t))
            .max()
            .unwrap_or(0)
    }

    /// The zone without DNSSEC records (built record by record).
    pub fn without_dnssec(&self) -> Result<Zone, ZoneError> {
        let mut b = ZoneBuilder::new(&self.origin, usize::MAX);
        let mut res = Ok(());
        self.for_each_record(|r| {
            if res.is_ok() && !dns_core::dnssec::is_dnssec_type(r.record_type()) {
                res = b.push(r);
            }
        });
        res?;
        b.finish()
    }

    /// Is the zone DNSSEC-signed (has an NSEC or NSEC3 chain)?
    pub fn is_signed(&self) -> bool {
        !self.nsec_names.is_empty() || self.nsec3.is_some()
    }

    /// Does the zone use NSEC3?
    pub fn uses_nsec3(&self) -> bool {
        self.nsec3.is_some()
    }

    /// NSEC3 (+RRSIG) at position `i` of the chain.
    fn n3_at(&self, idx: &Nsec3Index, i: usize) -> Vec<Record> {
        let mut label = [0; 32];
        hash_label(&idx.owners[i], &mut label);
        let owner = Name::from_labels([&label[..]]).and_then(|l| l.append_domain(&self.origin));
        owner.map(|o| self.with_sigs(&LowerName::new(&o), RecordType::NSEC3)).unwrap_or_default()
    }

    /// NSEC3 (+RRSIG) whose owner hash equals the hash of `name`.
    fn n3_match(&self, name: &Name) -> Vec<Record> {
        let Some(idx) = &self.nsec3 else { return Vec::new() };
        idx.exact(Suffixes::new(name).full()).map(|i| self.n3_at(idx, i)).unwrap_or_default()
    }

    /// NSEC3 (+RRSIG) covering the hash of `name` (strict predecessor, wrapping).
    fn n3_cover(&self, name: &Name) -> Vec<Record> {
        let Some(idx) = &self.nsec3 else { return Vec::new() };
        idx.covering(Suffixes::new(name).full()).map(|i| self.n3_at(idx, i)).unwrap_or_default()
    }

    /// Closest (provable) encloser proof for `name`: NSEC3 matching the closest ancestor
    /// that has one, plus NSEC3 covering the next closer name (RFC 5155 section 7.2.1).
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
            if dnssec { self.rrset(&self.origin_lower, RecordType::SOA).map(|s| s.rrsigs.clone()).unwrap_or_default().into_iter().map(|mut r| { r.ttl = r.ttl.min(soa.ttl); r }).collect() } else { Vec::new() };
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
    fn dname_above(&self, name: &LowerName) -> Option<RRset> {
        let mut cur: Name = Name::from(name).base_name();
        loop {
            let l = LowerName::new(&cur);
            if !self.origin_lower.zone_of(&l) {
                return None;
            }
            if let Some(s) = self.nodes.get(&l).and_then(|n| n.rrsets().get(&RecordType::DNAME)).filter(|s| s.has_records()) {
                return Some(s.materialize(&cur));
            }
            if cur.num_labels() == 0 {
                return None;
            }
            cur = cur.base_name();
        }
    }

    /// Get an RRset by exact name/type (records are rebuilt from the packed form; owner
    /// names are lowercase).
    pub fn rrset(&self, name: &LowerName, rtype: RecordType) -> Option<RRset> {
        self.rrset_as(name, &Name::from(name), rtype)
    }

    /// The same with the given spelling of the owner name.
    fn rrset_as(&self, name: &LowerName, owner: &Name, rtype: RecordType) -> Option<RRset> {
        Some(self.nodes.get(name)?.rrsets().get(&rtype)?.materialize(owner))
    }

    /// Does the RRset exist with at least one record (no decoding)?
    fn has(&self, name: &LowerName, rtype: RecordType) -> bool {
        self.nodes.get(name).and_then(|n| n.rrsets().get(&rtype)).is_some_and(Packed::has_records)
    }

    pub fn has_aname(&self) -> bool {
        self.has_aname
    }

    pub(crate) fn has_type(&self, name: &LowerName, rtype: RecordType) -> bool {
        self.has(name, rtype)
    }

    /// All records of one type.
    pub fn records_of_type(&self, rtype: RecordType) -> Vec<Record> {
        self.nodes
            .iter()
            .filter_map(|(k, n)| n.rrsets().get(&rtype).map(|s| s.records(&Name::from(&k))))
            .flatten()
            .collect()
    }

    /// Same SOA record, whatever the serial.
    pub fn same_soa_fields(&self, other: &Zone) -> bool {
        let (a, mut b) = (&self.soa, other.soa.clone());
        if let (RData::SOA(x), RData::SOA(y)) = (&a.data, &mut b.data) {
            y.serial = x.serial;
        }
        a.ttl == b.ttl && a.data == b.data
    }

    /// Does the name exist (including empty non-terminals)?
    pub fn name_exists(&self, name: &LowerName) -> bool {
        self.nodes.contains_key(name) || self.ents.contains(Suffixes::new(name).full())
    }

    /// Actual RR types at a name; used by RFC 2136 ANY/ANY deletes so that
    /// uncommon types (TLSA, SSHFP, URI, ...) are not silently left behind.
    pub(crate) fn rr_types_at(&self, name: &LowerName) -> Vec<RecordType> {
        self.nodes.get(name).map(|n| n.rrsets().values().filter(|s| s.has_records()).map(|s| s.rtype).collect()).unwrap_or_default()
    }

    fn find_cut(&self, qname: &LowerName) -> Option<(LowerName, RRset)> {
        // Walk actual parent names, not Hickory's num_labels()/trim_to(): a
        // leading '*' is excluded by num_labels() and otherwise hides a cut
        // from explicit queries such as *.child.example.test.
        let mut current: Name = qname.into();
        let mut closest_to_apex = None;
        while current != self.origin && self.origin_lower.zone_of(&LowerName::new(&current)) {
            let cand = LowerName::new(&current);
            if self.has(&cand, RecordType::NS) {
                if let Some(set) = self.rrset_as(&cand, &current, RecordType::NS) {
                    closest_to_apex = Some((cand, set));
                }
            }
            current = current.base_name();
        }
        closest_to_apex
    }

    fn glue_for(&self, targets: impl Iterator<Item = Name>) -> Vec<Record> {
        let mut out = Vec::new();
        for t in targets {
            let l = LowerName::new(&t);
            if !self.origin_lower.zone_of(&l) {
                continue;
            }
            if let Some(node) = self.nodes.get(&l) {
                for rt in [RecordType::A, RecordType::AAAA] {
                    if let Some(s) = node.rrsets().get(&rt) {
                        out.extend(s.records(&t));
                    }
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
                return Lookup::CnameOut { answers, target: current, authority: Self::dedup(authority) };
            }
            // Delegation (except DS at the cut, which the parent answers).
            if let Some((cut, ns)) = self.find_cut(&lq) {
                let ds_at_cut = cut == lq && qtype == RecordType::DS;
                if !ds_at_cut {
                    if !answers.is_empty() {
                        return Lookup::CnameOut { answers, target: current, authority: Self::dedup(authority) };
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
                    return Lookup::Referral { ns: ns.records, glue, ds };
                }
            }
            // DNAME at a proper ancestor redirects the whole subtree (RFC 6672 section 3.2).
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
            } else if self.ents.contains(Suffixes::new(&lq).full()) {
                // empty non-terminal
                if proofs {
                    authority.extend(self.deny_ent(&current));
                }
                return negative(answers, authority, false);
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
                        // together with the proofs for a wildcard at an earlier hop
                        if proofs {
                            authority.extend(self.deny_nx(&current, &ce, &wc));
                        }
                        return negative(answers, authority, true);
                    }
                }
            };
            let Some(node) = node else {
                return negative(answers, Vec::new(), true);
            };
            // records carry the name as asked (wildcard: the synthesised owner)
            let owner = match &synth_owner {
                Some((o, _, _)) => o.clone(),
                None => current.clone(),
            };
            let push_set = |set: Packed<'_>, out: &mut Vec<Record>| -> Vec<Record> {
                let recs = set.records(&owner);
                out.extend(recs.iter().cloned());
                if dnssec {
                    out.extend(set.rrsigs(&owner));
                }
                recs
            };
            if qtype == RecordType::ANY {
                for set in node.rrsets().values() {
                    if set.rtype != RecordType::RRSIG {
                        push_set(set, &mut answers);
                    }
                }
                let add = self.glue_for(Self::additional_targets(&answers).into_iter());
                return Lookup::Answer { answers, additional: add, wildcard: wildcard_used, authority: Self::dedup(authority) };
            }
            if let Some(set) = node.rrsets().get(&qtype).filter(|s| s.has_records()) {
                let recs = push_set(set, &mut answers);
                let add = self.glue_for(Self::additional_targets(&recs).into_iter());
                return Lookup::Answer { answers, additional: add, wildcard: wildcard_used, authority: Self::dedup(authority) };
            }
            if qtype != RecordType::CNAME
                && let Some(set) = node.rrsets().get(&RecordType::CNAME).filter(|s| s.has_records())
            {
                let recs = push_set(set, &mut answers);
                let target = match recs.first().map(|r| &r.data) {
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
    /// RRsets whose wire form is identical are skipped without decoding, so comparing two
    /// versions of a large zone costs memory only for what changed.
    pub fn diff(&self, new: &Zone) -> (Vec<Record>, Vec<Record>) {
        let key = |r: &Record| (r.record_type(), r.ttl, r.data.to_string());
        let all = |p: Packed<'_>, owner: &Name| -> Vec<Record> {
            p.records(owner).into_iter().chain(p.rrsigs(owner)).filter(|r| r.record_type() != RecordType::SOA).collect()
        };
        let (mut removed, mut added) = (Vec::new(), Vec::new());
        for node in &self.nodes.0 {
            let name = node.name();
            let other = new.nodes.get_wire(name);
            for p in node.rrsets().values() {
                let q = other.and_then(|n| n.rrsets().get(&p.rtype));
                if q.is_some_and(|q| q.data == p.data && q.sigs == p.sigs) {
                    continue;
                }
                let owner = from_suffix(name);
                let old = all(p, &owner);
                let cur = q.map(|q| all(q, &owner)).unwrap_or_default();
                let (ok, nk): (HashSet<_>, HashSet<_>) = (old.iter().map(key).collect(), cur.iter().map(key).collect());
                removed.extend(old.into_iter().filter(|r| !nk.contains(&key(r))));
                added.extend(cur.into_iter().filter(|r| !ok.contains(&key(r))));
            }
        }
        for node in &new.nodes.0 {
            let name = node.name();
            let other = self.nodes.get_wire(name);
            for q in node.rrsets().values() {
                if other.and_then(|n| n.rrsets().get(&q.rtype)).is_none() {
                    added.extend(all(q, &from_suffix(name)));
                }
            }
        }
        (removed, added)
    }

    /// Do both zones hold the same data (SOA serial and signatures included)?
    pub fn same_data(&self, other: &Zone) -> bool {
        self.nodes.len() == other.nodes.len()
            && self.nodes.0.iter().all(|n| {
                other.nodes.get_wire(n.name()).is_some_and(|m| {
                    n.rrsets().len() == m.rrsets().len()
                        && n.rrsets().values().all(|p| m.rrsets().get(&p.rtype).is_some_and(|q| q.data == p.data && q.sigs == p.sigs))
                })
            })
    }

    /// The same zone with another SOA record (e.g. a new serial), without rebuilding it.
    pub fn with_soa(&self, soa: Record) -> Result<Zone, ZoneError> {
        let mut z = self.clone();
        let mut buf = Vec::new();
        encode_rdata(&soa.data, &mut buf).ok_or(ZoneError::NoSoa)?;
        let mut data = Vec::with_capacity(buf.len() + 6);
        data.extend_from_slice(&soa.ttl.to_be_bytes());
        data.extend_from_slice(&(buf.len() as u16).to_be_bytes());
        data.extend_from_slice(&buf);
        let apex = z.nodes.0.take(z.origin_wire.full()).ok_or(ZoneError::NoSoa)?;
        let mut sets = BuildNode::unpack(&apex);
        let (_, set) = sets.0.iter_mut().find(|(t, _)| *t == RecordType::SOA).ok_or(ZoneError::NoSoa)?;
        // without signatures: the old one does not cover the new SOA
        *set = BuildSet { data, sigs: Vec::new(), count: 1, nsigs: 0 };
        z.nodes.0.insert(sets.pack(apex.name()));
        z.soa = soa;
        Ok(z)
    }

    /// Apply a diff (removing then adding) and install `new_soa`.
    pub fn apply(&self, removed: &[Record], added: &[Record], new_soa: Record, limit: usize) -> Result<Zone, ZoneError> {
        // RFC 2136 equality ignores case in DNS *names*, but not in TXT or
        // arbitrary binary RDATA. A presentation-string key fails for e.g.
        // a CNAME deletion whose target differs only in the letter case.
        // Bucket by (owner, type) and use semantic RData equality inside.
        let mut rm: HashMap<(LowerName, RecordType), Vec<RData>> = HashMap::new();
        for r in removed {
            rm.entry((LowerName::new(&r.name), r.record_type())).or_default().push(r.data.clone());
        }
        let mut recs: Vec<Record> = self
            .all_records()
            .into_iter()
            .filter(|r| {
                r.record_type() != RecordType::SOA
                    && !rm.get(&(LowerName::new(&r.name), r.record_type())).is_some_and(|values| values.contains(&r.data))
            })
            .collect();
        recs.extend(added.iter().filter(|r| r.record_type() != RecordType::SOA).cloned());
        recs.push(new_soa);
        Zone::from_records_limited(&self.origin, recs, limit)
    }
}

/// Builds a [`Zone`] one record at a time: each record is encoded into the compact form
/// and dropped at once. Records of one name mostly follow each other, so only the name at hand
/// is kept in a form that can grow; the others are packed already.
pub struct ZoneBuilder {
    origin: Name,
    origin_lower: LowerName,
    limit: usize,
    nodes: HashSet<Node, FastHash>,
    /// The name at hand.
    name: Key,
    node: BuildNode,
    /// Names with much data, which would take long to pack again for every record.
    large: HashMap<Key, BuildNode, FastHash>,
    soa: Option<Record>,
    count: usize,
    /// RDATA of large RRsets only (duplicate check without quadratic scans)
    big: HashMap<(LowerName, RecordType, bool), HashSet<Vec<u8>>>,
    scratch: Vec<u8>,
}

impl ZoneBuilder {
    pub fn new(origin: &Name, limit: usize) -> Self {
        let mut origin = origin.clone();
        origin.set_fqdn(true);
        let origin_lower = LowerName::new(&origin);
        ZoneBuilder {
            origin,
            origin_lower,
            limit,
            nodes: HashSet::default(),
            name: Key::default(),
            node: BuildNode::default(),
            large: HashMap::default(),
            soa: None,
            count: 0,
            big: HashMap::new(),
            scratch: Vec::with_capacity(512),
        }
    }

    /// Put the name at hand aside and continue with `name`.
    fn select(&mut self, name: &[u8]) {
        let next = match self.nodes.take(name) {
            Some(n) => BuildNode::unpack(&n),
            None => self.large.remove(name).unwrap_or_default(),
        };
        self.put_aside();
        (self.name, self.node) = (name.into(), next);
    }

    fn put_aside(&mut self) {
        let (old, node) = (std::mem::take(&mut self.name), std::mem::take(&mut self.node));
        if node.0.iter().map(|(_, s)| s.data.len() + s.sigs.len()).sum::<usize>() > 4096 {
            self.large.insert(old, node);
        } else if !node.0.is_empty() {
            self.nodes.insert(node.pack(&old));
        }
    }

    pub fn push(&mut self, r: Record) -> Result<(), ZoneError> {
        if self.count >= self.limit {
            return Err(ZoneError::TooLarge(self.limit));
        }
        if r.dns_class != DNSClass::IN {
            return Err(ZoneError::BadClass(r.dns_class.to_string(), r.name.to_string()));
        }
        let lname = LowerName::new(&r.name);
        if !self.origin_lower.zone_of(&lname) {
            return Err(ZoneError::OutOfZone(r.name.to_string(), self.origin.to_string()));
        }
        let rtype = r.record_type();
        if rtype == RecordType::SOA {
            if lname != self.origin_lower {
                return Err(ZoneError::OutOfZone(format!("SOA {}", r.name), self.origin.to_string()));
            }
            if self.soa.is_some() {
                // identical duplicate SOA lines are tolerated
                if self.soa.as_ref().map(|s| s.data.to_string()) != Some(r.data.to_string()) {
                    return Err(ZoneError::MultipleSoa);
                }
                return Ok(());
            }
            self.soa = Some(r.clone());
        }
        let set_type = if rtype == RecordType::RRSIG {
            match &r.data {
                RData::DNSSEC(dns_core::proto::dnssec::rdata::DNSSECRData::RRSIG(sig)) => sig.input().type_covered,
                _ => rtype,
            }
        } else {
            rtype
        };
        if encode_rdata(&r.data, &mut self.scratch).is_none() {
            return Err(ZoneError::BadClass("RDATA".into(), r.name.to_string()));
        }
        let is_sig = rtype == RecordType::RRSIG;
        let suffixes = Suffixes::new(&lname);
        if *self.name != *suffixes.full() || self.node.0.is_empty() {
            self.select(suffixes.full());
        }
        let node = &mut self.node.0;
        let set = match node.iter().position(|(t, _)| *t == set_type) {
            Some(i) => &mut node[i].1,
            None => {
                node.push((set_type, BuildSet::default()));
                let last = node.len() - 1;
                &mut node[last].1
            }
        };
        let n = if is_sig { set.nsigs } else { set.count };
        // Raw byte comparison is correct for address and TXT data, but *not*
        // for wire-format domain names. Never lowercase arbitrary binary RDATA:
        // TXT "Case" and "case", or A octets 65 and 97, are distinct records.
        // For other types retain the semantic RDATA comparison above.
        let seen = if n >= 64 && !is_sig && matches!(rtype, RecordType::A | RecordType::AAAA | RecordType::TXT) {
            let k = (lname, set_type, is_sig);
            if !self.big.contains_key(&k) {
                let buf = if is_sig { &set.sigs } else { &set.data };
                self.big.insert(k.clone(), entries(buf).map(|(_, x)| x.to_vec()).collect());
            }
            self.big.get_mut(&k)
        } else {
            None
        };
        if set.push(is_sig, r.ttl, &self.scratch, if is_sig { RecordType::RRSIG } else { rtype }, seen) {
            self.count += 1;
        }
        Ok(())
    }

    pub fn finish(mut self) -> Result<Zone, ZoneError> {
        self.put_aside();
        let soa = self.soa.ok_or(ZoneError::NoSoa)?;
        let (origin, origin_lower, count) = (self.origin, self.origin_lower, self.count);
        let mut nodes = NodeMap(self.nodes);
        nodes.0.extend(self.large.into_iter().map(|(name, node)| node.pack(&name)));
        let apex = nodes.get(&origin_lower);
        if apex.and_then(|n| n.rrsets().get(&RecordType::NS)).is_none_or(|s| !s.has_records()) {
            return Err(ZoneError::NoApexNs);
        }
        let apex = key(&origin_lower);
        for node in &nodes.0 {
            let name = node.name();
            if let Some(c) = node.rrsets().get(&RecordType::CNAME).filter(|c| c.has_records()) {
                if c.len() > 1 {
                    return Err(ZoneError::MultipleCname(from_suffix(name).to_string()));
                }
                if *name == *apex {
                    return Err(ZoneError::CnameAtApex);
                }
                if node.rrsets().values().any(|s| s.rtype != RecordType::CNAME && !is_meta(s.rtype) && s.has_records()) {
                    return Err(ZoneError::CnameConflict(from_suffix(name).to_string()));
                }
            }
        }
        nodes.0.shrink_to_fit();
        let mut ents: HashSet<Key, FastHash> = HashSet::default();
        for node in &nodes.0 {
            let mut rest = node.name();
            while let Some(&l) = rest.first() {
                rest = &rest[1 + usize::from(l)..];
                // the zone name itself exists; once a parent is known, those above it are too
                if rest.len() <= apex.len() || nodes.0.contains(rest) || !ents.insert(rest.into()) {
                    break;
                }
            }
        }
        let nsec_names = nodes
            .iter()
            .filter(|(_, n)| n.rrsets().get(&RecordType::NSEC).is_some_and(|s| s.has_records()))
            .map(|(k, _)| Name::from(&k).to_lowercase())
            .collect();
        let nsec3 = Zone::nsec3_index(&nodes, &origin_lower);
        let (mut has_dname, mut has_aname) = (false, false);
        for node in &nodes.0 {
            let name = node.name();
            has_aname |= node.rrsets().get(&RecordType::ANAME).is_some_and(|s| s.has_records());
            if let Some(d) = node.rrsets().get(&RecordType::DNAME).filter(|s| s.has_records()) {
                if d.len() > 1 || node.rrsets().get(&RecordType::CNAME).is_some_and(|c| c.has_records()) {
                    return Err(ZoneError::BadDname(from_suffix(name).to_string()));
                }
                has_dname = true;
            }
        }
        let origin_wire = Suffixes::new(&origin_lower);
        Ok(Zone { origin, origin_lower, origin_wire, nodes, ents, soa, count, nsec_names, nsec3, has_dname, has_aname })
    }
}

/// Shared handle to a zone snapshot.
pub type ZoneRef = Arc<Zone>;

/// Non-fatal zone quality findings (named-checkzone style).
pub fn lint(zone: &Zone) -> Vec<String> {
    let mut w = Vec::new();
    for (name, node) in zone.nodes.iter() {
        for set in node.rrsets().values() {
            for r in &set.records(&Name::from(&name)) {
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
                        let has_addr = zone.has(&lt, RecordType::A) || zone.has(&lt, RecordType::AAAA) || zone.has(&lt, RecordType::ANAME);
                        let is_cname = zone.has(&lt, RecordType::CNAME);
                        if is_cname {
                            w.push(format!("{name} {kind} target {t} is a CNAME (RFC 2181 section 10.3)"));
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
        // empty non-terminal b.c -> NODATA, not NXDOMAIN
        assert!(matches!(z.lookup(&n("b.c.example.com."), RecordType::A, false), Lookup::NoData { .. }));
        assert!(matches!(z.lookup(&n("c.example.com."), RecordType::A, false), Lookup::NoData { .. }));
    }

    #[test]
    fn wildcard_label_under_delegation_is_not_served_as_parent_data() {
        // An explicitly queried '*' is a real label in QNAME. A numeric
        // trim_to(num_labels()) walk used to miss its enclosing zone cut.
        let origin = n("example.test.");
        let text = "$TTL 300\n@ IN SOA ns admin 1 3600 600 86400 300\n@ IN NS ns\nns IN A 192.0.2.1\ncut IN NS ns.cut.example.test.\nns.cut IN A 192.0.2.53\n*.cut IN A 192.0.2.88\n";
        let zone = Zone::from_records(&origin, parse_str(text, &origin, None).unwrap()).unwrap();
        match zone.lookup(&n("*.cut.example.test."), RecordType::A, false) {
            Lookup::Referral { ns, .. } => assert!(ns.iter().any(|r| r.name == n("cut.example.test."))),
            other => panic!("expected referral, got {other:?}"),
        }
    }

    #[test]
    fn apply_deletes_case_insensitive_dns_names_but_not_txt() {
        use dns_core::proto::rr::rdata::{CNAME, TXT};
        let origin = n("example.test.");
        let zone_text = "$TTL 300\n@ IN SOA ns admin 1 3600 600 86400 300\n@ IN NS ns\nns IN A 192.0.2.1\nalias IN CNAME Mixed.Example.Test.\ntxt IN TXT \"Case\"\n";
        let zone = Zone::from_records(&origin, parse_str(zone_text, &origin, None).unwrap()).unwrap();
        let cname = Record::from_rdata(n("alias.example.test."), 0, RData::CNAME(CNAME(n("MIXED.example.test."))));
        let txt = Record::from_rdata(n("txt.example.test."), 0, RData::TXT(TXT::new(vec!["case".into()])));
        let updated = zone.apply(&[cname, txt], &[], zone.soa().clone(), usize::MAX).unwrap();
        assert!(updated.rrset(&LowerName::new(&n("alias.example.test.")), RecordType::CNAME).is_none());
        let txt = updated.rrset(&LowerName::new(&n("txt.example.test.")), RecordType::TXT).unwrap();
        assert_eq!(txt.records.len(), 1);
        assert_eq!(txt.records[0].data, RData::TXT(TXT::new(vec!["Case".into()])));
    }

    #[test]
    fn records_of_a_name_may_come_in_any_order() {
        let origin = Name::from_ascii("example.test.").unwrap();
        // large enough for two names to be kept unpacked, and one name that comes back
        let mut text = String::from("@ 300 IN SOA ns1 h 1 3600 600 86400 300\n@ IN NS ns1\n");
        for i in 0..600 {
            text += &format!("a 300 IN A 10.0.{}.{}\nb 300 IN TXT \"{i}\"\n", i / 256, i % 256);
        }
        text += "ns1 300 IN A 192.0.2.1\na 60 IN AAAA 2001:db8::1\nns1 60 IN A 192.0.2.2\nns1 300 IN A 192.0.2.1\n@ IN MX 10 a\n";
        let mixed = parse_str(&text, &origin, None).unwrap();
        let mut sorted = mixed.clone();
        sorted.sort_by_key(|r| (r.name.to_string(), u16::from(r.record_type())));
        let (x, y) = (Zone::from_records(&origin, mixed).unwrap(), Zone::from_records(&origin, sorted).unwrap());
        assert!(x.same_data(&y));
        assert_eq!((x.record_count(), x.nodes.len()), (1206, 4));
        let ns1 = x.rrset(&LowerName::new(&Name::from_ascii("ns1.example.test.").unwrap()), RecordType::A).unwrap();
        assert_eq!((ns1.records.len(), ns1.ttl()), (2, 60));
        let root = "@ 60 IN SOA a b 1 2 3 4 5\n@ IN NS a.\na. IN A 192.0.2.1\n";
        let z = Zone::from_records(&Name::root(), parse_str(root, &Name::root(), None).unwrap()).unwrap();
        assert_eq!((z.nodes.len(), z.all_records().len()), (2, 3));
    }

    #[test]
    fn large_txt_and_a_rrsets_preserve_case_and_address_octets() {
        // The large-RRset fast path previously lowercased binary wire RDATA.
        // That merged different TXT data and even A addresses (.65 vs .97).
        let origin = n("example.test.");
        let mut text = String::from("$TTL 300\n@ IN SOA ns admin 1 3600 600 86400 300\n@ IN NS ns\nns IN A 192.0.2.1\n");
        for i in 0..64 {
            text.push_str(&format!("txt IN TXT \"text-{i}\"\n"));
            text.push_str(&format!("ip IN A 192.0.2.{i}\n"));
        }
        text.push_str("txt IN TXT \"Case\"\ntxt IN TXT \"case\"\ntxt IN TXT \"Case\"\n");
        text.push_str("ip IN A 192.0.2.65\nip IN A 192.0.2.97\nip IN A 192.0.2.65\n");
        let zone = Zone::from_records(&origin, parse_str(&text, &origin, None).unwrap()).unwrap();
        assert_eq!(zone.rrset(&LowerName::new(&n("txt.example.test.")), RecordType::TXT).unwrap().records.len(), 66);
        assert_eq!(zone.rrset(&LowerName::new(&n("ip.example.test.")), RecordType::A).unwrap().records.len(), 66);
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
