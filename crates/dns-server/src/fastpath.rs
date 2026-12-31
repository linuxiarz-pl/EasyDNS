//! Cache-miss fast path for authoritative answers.
//!
//! For the common query shape - one question, class IN, at most an OPT record, no TSIG -
//! the question is read straight from the wire (no `Message` decode) and the answer is
//! written straight into the output buffer (no `Message` assembly). `Zone::answer_wire` copies
//! the records from the packed zone; what it does not cover is looked up as records, which
//! one encoder positioned in the buffer emits, so name compression stays correct. Everything
//! else (CNAMEs leaving the zone, referrals, truncation, TSIG, EDNS versions > 0, hosts
//! files ...) falls back to the full path, which remains the reference: a
//! differential test checks that both produce the same message.
use std::net::IpAddr;
use std::ops::Deref;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use dns_authoritative::store::ZoneEntry;
use dns_authoritative::zone::{Lookup, ZoneRef};
use dns_core::names::Suffixes;
use dns_core::proto::op::{Query, ResponseCode};
use dns_core::proto::rr::{DNSClass, Name, Record, RecordType};
use dns_core::proto::serialize::binary::{BinDecodable, BinEncodable, BinEncoder};

use crate::runtime::Runtime;

/// A query the fast path understands.
pub struct Parsed {
    pub id: u16,
    pub rd: bool,
    pub cd: bool,
    /// The question name, lower-cased.
    pub name: Suffixes,
    /// Validated end of the QNAME in the original wire query (12..qname_end).
    pub qname_end: usize,
    pub qtype: RecordType,
    /// EDNS present: (client UDP payload, DO bit).
    pub edns: Option<(u16, bool)>,
}

/// Read a query from the wire; `None` for anything outside the fast path's shape.
pub fn parse(raw: &[u8]) -> Option<Parsed> {
    if raw.len() < 17 {
        return None;
    }
    let (f1, f2) = (raw[2], raw[3]);
    // QR=0, OPCODE=0, AA/TC=0, Z/AD bits ignored like the full path; RCODE 0
    if f1 & 0x80 != 0 || (f1 >> 3) & 0x0f != 0 || f1 & 0x06 != 0 || f2 & 0x0f != 0 {
        return None;
    }
    let count = |i: usize| u16::from_be_bytes([raw[i], raw[i + 1]]); // i + 1 < 12 <= len
    if count(4) != 1 || count(6) != 0 || count(8) != 0 || count(10) > 1 {
        return None;
    }
    // question name: labels only (no compression in a question)
    let (name, len) = Suffixes::from_wire(&raw[12..])?;
    let mut pos = 12 + len;
    let qname_end = pos;
    let qtype = RecordType::from(u16::from_be_bytes([*raw.get(pos)?, *raw.get(pos + 1)?]));
    let qclass = u16::from_be_bytes([*raw.get(pos + 2)?, *raw.get(pos + 3)?]);
    if qclass != 1
        || matches!(
            qtype,
            RecordType::ANY | RecordType::AXFR | RecordType::IXFR | RecordType::OPT | RecordType::TSIG | RecordType::Unknown(_)
        )
    {
        return None;
    }
    pos += 4;
    let edns = if count(10) == 1 {
        // root name, TYPE OPT, CLASS = payload, TTL = ext-rcode|version|flags, RDLEN, options
        if *raw.get(pos)? != 0 || u16::from_be_bytes([*raw.get(pos + 1)?, *raw.get(pos + 2)?]) != 41 {
            return None;
        }
        let payload = u16::from_be_bytes([*raw.get(pos + 3)?, *raw.get(pos + 4)?]);
        let (ext, version, flags) = (*raw.get(pos + 5)?, *raw.get(pos + 6)?, *raw.get(pos + 7)?);
        if ext != 0 || version != 0 {
            return None;
        }
        let rdlen = u16::from_be_bytes([*raw.get(pos + 9)?, *raw.get(pos + 10)?]) as usize;
        pos += 11 + rdlen;
        Some((payload, flags & 0x80 != 0))
    } else {
        None
    };
    if pos != raw.len() {
        return None;
    }
    Some(Parsed { id: u16::from_be_bytes([raw[0], raw[1]]), rd: f1 & 0x01 != 0, cd: f2 & 0x10 != 0, name, qname_end, qtype, edns })
}

/// An answer: the response, its RCODE name (for metrics and the packet cache) and the zone's
/// query counter.
pub type Answered<'a> = (Vec<u8>, &'static str, &'a Arc<AtomicU64>);

/// The zone that answers a query, and what the answer depends on besides the zone.
struct Own<'a, Z> {
    entry: &'a ZoneEntry,
    zone: Z,
    dnssec_ok: bool,
    ra: bool,
}

fn own<'a>(rt: &'a Runtime, p: &Parsed, client: IpAddr) -> Option<Own<'a, impl Deref<Target = Option<ZoneRef>> + 'a>> {
    if !rt.cfg.server.authoritative_fast_path || (rt.hosts.enabled() && rt.recursion_acl.contains(client)) {
        return None;
    }
    let view = rt.views.classify(client);
    let entry = rt.zones.find_for_wire(&p.name, p.qtype, view)?;
    let zone = entry.read()?;
    if p.qtype == RecordType::AAAA && rt.dns64.index(client).is_some() {
        return None; // may have to be made from the A records
    }
    let ra = rt.router.may_resolve(view, rt.recursion_acl.contains(client));
    Some(Own { entry, zone, dnssec_ok: p.edns.is_some_and(|(_, d)| d), ra })
}

impl<'a, Z: Deref<Target = Option<ZoneRef>>> Own<'a, Z> {
    fn done(&self, bytes: Vec<u8>, nx: bool, limit: Option<usize>) -> Option<Answered<'a>> {
        if limit.is_some_and(|l| bytes.len() > l) {
            return None; // the full path truncates
        }
        self.entry.queries.fetch_add(1, Ordering::Relaxed);
        Some((bytes, if nx { "NXDOMAIN" } else { "NOERROR" }, &self.entry.queries))
    }

    fn wire(&self, raw: &[u8], p: &Parsed, limit: Option<usize>) -> Option<Answered<'a>> {
        let mut buf = Vec::with_capacity(512);
        header(&mut buf, p, self.ra);
        buf.extend_from_slice(&raw[12..p.qname_end + 4]);
        let s = self.zone.as_ref()?.answer_wire(&p.name, p.qtype, self.dnssec_ok, &mut buf)?;
        buf[3] |= if s.nxdomain { u16::from(ResponseCode::NXDomain) as u8 } else { 0 };
        for (at, n) in [(4, 1u16), (6, s.answers), (8, s.authority), (10, s.additional + u16::from(p.edns.is_some()))] {
            buf[at..at + 2].copy_from_slice(&n.to_be_bytes());
        }
        opt(&mut buf, p);
        self.done(buf, s.nxdomain, limit)
    }
}

/// Answer `p` when a local zone has the answer ready to copy. This costs about as much as a
/// look-up in the packet cache, so it is tried first and its answers are not cached.
pub fn answer_ready<'a>(rt: &'a Runtime, raw: &[u8], p: &Parsed, client: IpAddr, limit: Option<usize>) -> Option<Answered<'a>> {
    if rt.zones.all().is_empty() {
        return None;
    }
    own(rt, p, client)?.wire(raw, p, limit)
}

/// Answer `p` from a local zone, or `None` to use the full path.
pub fn answer<'a>(rt: &'a Runtime, raw: &[u8], p: &Parsed, client: IpAddr, limit: Option<usize>) -> Option<Answered<'a>> {
    let own = own(rt, p, client)?;
    if let Some(a) = own.wire(raw, p, limit) {
        return Some(a);
    }
    let qname = Name::from_bytes(&raw[12..p.qname_end]).ok()?;
    let (rcode, answers, authority, additional) = match own.zone.as_ref()?.lookup(&qname, p.qtype, own.dnssec_ok) {
        Lookup::Answer { answers, additional, authority, .. } => (ResponseCode::NoError, answers, authority, additional),
        Lookup::NoData { soa, proof } => {
            let mut a = vec![soa];
            a.extend(proof);
            (ResponseCode::NoError, Vec::new(), a, Vec::new())
        }
        Lookup::NxDomain { soa, answers, proof } => {
            let mut a = vec![soa];
            a.extend(proof);
            (ResponseCode::NXDomain, answers, a, Vec::new())
        }
        Lookup::CnameOut { .. } | Lookup::Referral { .. } | Lookup::YxDomain { .. } => return None,
    };
    let bytes = encode(p, qname, rcode, own.ra, &answers, &authority, &additional)?;
    own.done(bytes, rcode == ResponseCode::NXDomain, limit)
}

/// ID and flags: QR, OPCODE 0, AA, RD copied; RA; CD copied; RCODE 0. Counts are 0.
fn header(buf: &mut Vec<u8>, p: &Parsed, ra: bool) {
    let id = p.id.to_be_bytes();
    let flags = [0x80 | 0x04 | u8::from(p.rd), if ra { 0x80 } else { 0 } | if p.cd { 0x10 } else { 0 }];
    buf.extend_from_slice(&[id[0], id[1], flags[0], flags[1], 0, 0, 0, 0, 0, 0, 0, 0]);
}

/// OPT record, when the query had one: root, type 41, our payload, ext-rcode 0, version 0,
/// DO echoed, no options.
fn opt(buf: &mut Vec<u8>, p: &Parsed) {
    if let Some((_, dnssec_ok)) = p.edns {
        let size = dns_core::wire::DEFAULT_EDNS_PAYLOAD.to_be_bytes();
        buf.extend_from_slice(&[0, 0, 41, size[0], size[1], 0, 0, if dnssec_ok { 0x80 } else { 0 }, 0, 0, 0]);
    }
}

fn encode(p: &Parsed, qname: Name, rcode: ResponseCode, ra: bool, an: &[Record], ns: &[Record], ar: &[Record]) -> Option<Vec<u8>> {
    let arcount = ar.len() + usize::from(p.edns.is_some());
    if an.len() > u16::MAX as usize || ns.len() > u16::MAX as usize || arcount > u16::MAX as usize {
        return None;
    }
    let mut buf = Vec::with_capacity(512);
    header(&mut buf, p, ra);
    buf[3] |= u16::from(rcode) as u8 & 0x0f;
    for (at, c) in [(4, 1usize), (6, an.len()), (8, ns.len()), (10, arcount)] {
        buf[at..at + 2].copy_from_slice(&(c as u16).to_be_bytes());
    }
    {
        let mut enc = BinEncoder::with_offset(&mut buf, 12);
        let mut q = Query::query(qname, p.qtype);
        q.set_query_class(DNSClass::IN);
        q.emit(&mut enc).ok()?;
        for r in an.iter().chain(ns).chain(ar) {
            r.emit(&mut enc).ok()?;
        }
    }
    opt(&mut buf, p);
    Some(buf)
}
