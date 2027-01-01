//! Answers written straight from the packed zone into the response, without `Record`s.
//!
//! This covers what nearly all queries to a zone need: records of an existing name (also
//! from a wildcard), NODATA and NXDOMAIN, with signatures and NSEC3 proofs. Everything else
//! (CNAME, DNAME, delegations, denial with NSEC ...) returns `None` and is answered by
//! [`Zone::lookup`], which stays the reference; a differential test compares both.
use dns_core::names::Suffixes;
use dns_core::proto::rr::RecordType;

use super::{Node, Packed, Zone, entries, is_meta};

/// Offset of the question name in a message.
const QNAME: usize = 12;

/// Number of records per section and whether the name exists.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Sections {
    pub nxdomain: bool,
    pub answers: u16,
    pub authority: u16,
    pub additional: u16,
}

/// Writes names with compression (RFC 1035 section 4.1.4).
struct Writer<'a> {
    out: &'a mut Vec<u8>,
    /// Where labels start that later names may point to, and the length of the name from there.
    labels: [(u16, u8); 32],
    known: usize,
}

impl Writer<'_> {
    fn remember(&mut self, at: usize, len: usize) {
        if at < 0x4000 && self.known < self.labels.len() {
            self.labels[self.known] = (at as u16, len as u8);
            self.known += 1;
        }
    }

    /// Is the name at `at` in the message equal to `name` (uncompressed, with the root)?
    fn same(&self, mut at: usize, mut name: &[u8]) -> bool {
        if self.out.get(at..at + name.len()) == Some(name) {
            return true;
        }
        loop {
            let Some(&l) = self.out.get(at) else { return false };
            if l & 0xC0 == 0xC0 {
                let Some(&low) = self.out.get(at + 1) else { return false };
                let to = usize::from(l & 0x3F) << 8 | usize::from(low);
                if to >= at {
                    return false; // pointers only lead back
                }
                at = to;
                continue;
            }
            let n = usize::from(l) + 1;
            match (self.out.get(at..at + n), name.get(..n)) {
                (Some(a), Some(b)) if a.eq_ignore_ascii_case(b) => {}
                _ => return false,
            }
            if l == 0 {
                return true;
            }
            at += n;
            name = &name[n..];
        }
    }

    /// Write an uncompressed name that ends with the root label.
    fn name(&mut self, mut name: &[u8]) {
        while let Some(&l) = name.first().filter(|l| **l != 0) {
            let len = name.len() as u8; // a name has at most 255 bytes
            if let Some(&(p, _)) = self.labels[..self.known].iter().find(|(p, l)| *l == len && self.same(usize::from(*p), name)) {
                self.out.extend_from_slice(&(0xC000 | p).to_be_bytes());
                return;
            }
            self.remember(self.out.len(), name.len());
            let n = usize::from(l) + 1;
            self.out.extend_from_slice(&name[..n]);
            name = &name[n..];
        }
        self.out.push(0);
    }

    fn rdata(&mut self, rtype: RecordType, rd: &[u8]) {
        // only the types of RFC 1035 may have compressed names in their data (RFC 3597 section 4)
        let names = match rtype {
            RecordType::NS | RecordType::CNAME | RecordType::PTR => 0..rd.len(),
            RecordType::MX if rd.len() > 2 => 2..rd.len(),
            RecordType::SOA if rd.len() > 22 => 0..rd.len() - 20,
            _ => {
                self.out.extend_from_slice(&(rd.len() as u16).to_be_bytes());
                self.out.extend_from_slice(rd);
                return;
            }
        };
        let len_at = self.out.len();
        self.out.extend_from_slice(&[0, 0]);
        self.out.extend_from_slice(&rd[..names.start]);
        let mut rest = &rd[names.clone()];
        while let Some(end) = name_end(rest) {
            self.name(&rest[..end]);
            rest = &rest[end..];
        }
        self.out.extend_from_slice(&rd[names.end..]);
        let len = (self.out.len() - len_at - 2) as u16;
        self.out[len_at..len_at + 2].copy_from_slice(&len.to_be_bytes());
    }

    /// Write the records of a packed buffer; returns how many.
    fn records(&mut self, mut owner: Owner, rtype: RecordType, buf: &[u8], max_ttl: u32) -> u16 {
        let mut n = 0;
        for (ttl, rd) in entries(buf) {
            match owner {
                Owner::At(p) => self.out.extend_from_slice(&(0xC000 | p).to_be_bytes()),
                Owner::Name(name) => self.name(name),
                Owner::Hash(label, zone) => {
                    let at = self.out.len();
                    if at < 0x4000 {
                        owner = Owner::At(at as u16); // the next record points here
                    }
                    self.out.push(label.len() as u8);
                    self.out.extend_from_slice(label);
                    self.out.extend_from_slice(&(0xC000 | zone).to_be_bytes());
                }
            }
            self.out.extend_from_slice(&u16::from(rtype).to_be_bytes());
            self.out.extend_from_slice(&[0, 1]);
            self.out.extend_from_slice(&ttl.min(max_ttl).to_be_bytes());
            self.rdata(rtype, rd);
            n += 1;
        }
        n
    }
}

#[derive(Clone, Copy)]
enum Owner<'a> {
    /// A name that is in the message already.
    At(u16),
    /// Uncompressed, with the root label.
    Name(&'a [u8]),
    /// An NSEC3 owner: hash label and the offset of the zone name.
    Hash(&'a [u8; 32], u16),
}

/// End of the uncompressed name at the start of `b`; `None` when there is none.
fn name_end(b: &[u8]) -> Option<usize> {
    let mut i = 0;
    loop {
        let l = usize::from(*b.get(i)?);
        i += 1 + l;
        if l == 0 {
            return Some(i);
        }
    }
}

impl Zone {
    /// Append the answer to `q`/`qtype` to `out`, which holds the header and the question.
    /// `None`: not a case for this path; `out` may have got incomplete data.
    pub fn answer_wire(&self, q: &Suffixes, qtype: RecordType, dnssec: bool, out: &mut Vec<u8>) -> Option<Sections> {
        let depth = q.labels().checked_sub(self.origin_wire.labels())?;
        if self.has_dname || is_meta(qtype) || q.suffix(depth) != self.origin_wire.full() {
            return None;
        }
        let node = self.nodes.get_wire(q.full());
        // at or below a delegation; `closest`: the nearest ancestor that exists
        if depth > 0 && node.is_some_and(Node::is_cut) {
            return None;
        }
        let mut closest = depth;
        for i in (1..depth).rev() {
            let s = q.suffix(i);
            match self.nodes.get_wire(s) {
                Some(n) if n.is_cut() => return None,
                Some(_) => closest = i,
                None if self.ents.contains(s) => closest = i,
                None => break, // nothing exists below a name that does not
            }
        }
        let at = |i: usize| (QNAME + q.start(i)) as u16;
        let mut w = Writer { out, labels: [(0, 0); 32], known: 0 };
        for i in 0..q.labels() {
            w.remember(usize::from(at(i)), q.suffix(i).len() + 1);
        }
        let mut s = Sections::default();
        let proofs = dnssec && self.is_signed();
        let mut proof = Proof::default();
        let data = match node {
            Some(n) => Some(n),
            None if self.ents.contains(q.full()) => {
                if proofs {
                    proof.add(self.nsec3.as_ref()?.exact(q.full())?);
                }
                None
            }
            None => {
                let mut wc = [0u8; 258];
                let ce = q.suffix(closest);
                wc[..2].copy_from_slice(b"\x01*");
                wc[2..2 + ce.len()].copy_from_slice(ce);
                match self.nodes.get_wire(&wc[..2 + ce.len()]) {
                    Some(_) if proofs => return None,
                    Some(n) if n.is_cut() => return None,
                    Some(n) => Some(n),
                    None => {
                        s.nxdomain = true;
                        if proofs {
                            let n3 = self.nsec3.as_ref()?;
                            if closest == depth {
                                proof.add(n3.exact_hash(&n3.apex)?);
                                proof.add(n3.covering(q.suffix(closest - 1))?);
                                proof.add(n3.before(&n3.apex_wildcard));
                            } else {
                                proof.add(n3.exact(ce)?);
                                proof.add(n3.covering(q.suffix(closest - 1))?);
                                proof.add(n3.covering(&wc[..2 + ce.len()])?);
                            }
                        }
                        None
                    }
                }
            }
        };
        if let Some(node) = data {
            if let Some(set) = node.rrsets().get(&qtype).filter(|s| s.has_records()) {
                s.answers = w.records(Owner::At(at(0)), qtype, set.data, u32::MAX);
                if dnssec {
                    s.answers += w.records(Owner::At(at(0)), RecordType::RRSIG, set.sigs, u32::MAX);
                }
                s.additional = self.write_glue(&mut w, set);
                return Some(s);
            }
            if node.rrsets().get(&RecordType::CNAME).is_some_and(Packed::has_records) {
                return None;
            }
            if proofs {
                proof.add(self.nsec3.as_ref()?.exact(q.full())?);
            }
        }
        // NODATA or NXDOMAIN: SOA, proofs, signature of the SOA
        let zone = at(depth);
        let soa = self.nodes.get_wire(self.origin_wire.full())?.rrsets().get(&RecordType::SOA)?;
        let minimum = soa.data.last_chunk::<4>().map(|m| u32::from_be_bytes(*m))?;
        s.authority = w.records(Owner::At(zone), RecordType::SOA, soa.data, minimum);
        if let Some(n3) = self.nsec3.as_ref().filter(|_| proofs) {
            for &i in &proof.at[..proof.len] {
                let mut label = [0u8; 32];
                super::hash_label(&n3.owners[i], &mut label);
                let mut key = [0u8; 256 + 33];
                key[0] = 32;
                key[1..33].copy_from_slice(&label);
                let origin = self.origin_wire.full();
                key[33..33 + origin.len()].copy_from_slice(origin);
                let set = self.nodes.get_wire(&key[..33 + origin.len()])?.rrsets().get(&RecordType::NSEC3)?;
                let at = w.out.len();
                let owner = Owner::Hash(&label, zone);
                s.authority += w.records(owner, RecordType::NSEC3, set.data, u32::MAX);
                let owner = if at < 0x4000 { Owner::At(at as u16) } else { owner };
                s.authority += w.records(owner, RecordType::RRSIG, set.sigs, u32::MAX);
            }
        }
        if dnssec {
            s.authority += w.records(Owner::At(zone), RecordType::RRSIG, soa.sigs, minimum); // the TTL of the SOA (RFC 4034 section 3)
        }
        Some(s)
    }

    /// Addresses of the hosts that `set` (MX, NS, SRV) names, as far as they are in the zone.
    fn write_glue(&self, w: &mut Writer<'_>, set: Packed<'_>) -> u16 {
        let skip = match set.rtype {
            RecordType::NS => 0,
            RecordType::MX => 2,
            RecordType::SRV => 6,
            _ => return 0,
        };
        let mut n = 0;
        for (_, rd) in entries(set.data) {
            let Some(target) = rd.get(skip..) else { continue };
            let Some((t, _)) = Suffixes::from_wire(target) else { continue };
            let Some(depth) = t.labels().checked_sub(self.origin_wire.labels()) else { continue };
            if t.suffix(depth) != self.origin_wire.full() {
                continue;
            }
            let Some(node) = self.nodes.get_wire(t.full()) else { continue };
            for rtype in [RecordType::A, RecordType::AAAA] {
                if let Some(set) = node.rrsets().get(&rtype) {
                    n += w.records(Owner::Name(target), rtype, set.data, u32::MAX);
                }
            }
        }
        n
    }
}

/// NSEC3 records of a proof, each once.
#[derive(Default)]
struct Proof {
    at: [usize; 3],
    len: usize,
}

impl Proof {
    fn add(&mut self, i: usize) {
        if self.len < 3 && !self.at[..self.len].contains(&i) {
            self.at[self.len] = i;
            self.len += 1;
        }
    }
}
