//! Cache-miss fast path for authoritative answers.
//!
//! For the common query shape - one question, class IN, at most an OPT record, no TSIG -
//! the question is read straight from the wire (no `Message` decode) and the answer is
//! written straight into the output buffer (no `Message` assembly; records are emitted by
//! one encoder positioned in the buffer, so name compression stays correct). Everything
//! else (CNAMEs leaving the zone, referrals, truncation, TSIG, EDNS versions > 0, hosts
//! files ...) falls back to the full path, which remains the reference: a
//! differential test checks that both produce the same message.
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use dns_authoritative::zone::Lookup;
use dns_core::proto::op::{Query, ResponseCode};
use dns_core::proto::rr::{DNSClass, LowerName, Name, Record, RecordType};
use dns_core::proto::serialize::binary::{BinDecodable, BinEncodable, BinEncoder};

use crate::runtime::Runtime;

/// A query the fast path understands.
pub struct Parsed {
    pub id: u16,
    pub rd: bool,
    pub cd: bool,
    pub qname: Name,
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
    let mut pos = 12;
    loop {
        let l = *raw.get(pos)? as usize;
        if l == 0 {
            pos += 1;
            break;
        }
        if l > 63 {
            return None;
        }
        pos += 1 + l;
        if pos - 12 > 255 {
            return None;
        }
    }
    let qname = Name::from_bytes(raw.get(12..pos)?).ok()?;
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
    Some(Parsed { id: u16::from_be_bytes([raw[0], raw[1]]), rd: f1 & 0x01 != 0, cd: f2 & 0x10 != 0, qname, qname_end, qtype, edns })
}

/// Answer `p` from a local zone, or `None` to use the full path. Returns the response,
/// its RCODE name (for metrics and the packet cache) and the zone's query counter.
pub fn answer(rt: &Runtime, p: &Parsed, client: IpAddr, udp_limit: Option<usize>) -> Option<(Vec<u8>, &'static str, Arc<AtomicU64>)> {
    if !rt.cfg.server.authoritative_fast_path || (rt.hosts.enabled() && rt.recursion_acl.contains(client)) {
        return None;
    }
    let view = rt.views.classify(client);
    let entry = rt.zones.find_for(&LowerName::new(&p.qname), p.qtype, view)?;
    let zone = entry.current()?;
    let dnssec_ok = p.edns.is_some_and(|(_, d)| d);
    if p.qtype == RecordType::AAAA && rt.dns64.index(client).is_some() {
        return None; // may have to be made from the A records
    }
    let (rcode, answers, authority, additional) = match zone.lookup(&p.qname, p.qtype, dnssec_ok) {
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
    let may_resolve = rt.router.may_resolve(view, rt.recursion_acl.contains(client));
    let bytes = encode(p, rcode, may_resolve, &answers, &authority, &additional)?;
    if udp_limit.is_some_and(|l| bytes.len() > l) {
        return None; // the full path truncates
    }
    let rc = if rcode == ResponseCode::NXDomain { "NXDOMAIN" } else { "NOERROR" };
    entry.queries.fetch_add(1, Ordering::Relaxed);
    Some((bytes, rc, Arc::clone(&entry.queries)))
}

fn encode(p: &Parsed, rcode: ResponseCode, ra: bool, an: &[Record], ns: &[Record], ar: &[Record]) -> Option<Vec<u8>> {
    let arcount = ar.len() + usize::from(p.edns.is_some());
    if an.len() > u16::MAX as usize || ns.len() > u16::MAX as usize || arcount > u16::MAX as usize {
        return None;
    }
    let mut buf = Vec::with_capacity(512);
    buf.extend_from_slice(&p.id.to_be_bytes());
    // QR, OPCODE 0, AA, RD copied; RA; CD copied; RCODE
    buf.push(0x80 | 0x04 | u8::from(p.rd));
    buf.push(if ra { 0x80 } else { 0 } | if p.cd { 0x10 } else { 0 } | u16::from(rcode) as u8 & 0x0f);
    for c in [1usize, an.len(), ns.len(), arcount] {
        buf.extend_from_slice(&(c as u16).to_be_bytes());
    }
    {
        let mut enc = BinEncoder::with_offset(&mut buf, 12);
        let mut q = Query::query(p.qname.clone(), p.qtype);
        q.set_query_class(DNSClass::IN);
        q.emit(&mut enc).ok()?;
        for r in an.iter().chain(ns).chain(ar) {
            r.emit(&mut enc).ok()?;
        }
    }
    if let Some((_, dnssec_ok)) = p.edns {
        // OPT: root, type 41, our payload, ext-rcode 0, version 0, DO echoed, no options
        buf.push(0);
        buf.extend_from_slice(&41u16.to_be_bytes());
        buf.extend_from_slice(&dns_core::wire::DEFAULT_EDNS_PAYLOAD.to_be_bytes());
        buf.extend_from_slice(&[0, 0, if dnssec_ok { 0x80 } else { 0 }, 0, 0, 0]);
    }
    Some(buf)
}
