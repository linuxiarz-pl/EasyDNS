//! Wire-format helpers: safe decoding, response construction and UDP truncation.
use hickory_proto::op::{Edns, Message, MessageType, OpCode, ResponseCode};

/// Default EDNS UDP payload we advertise and accept (DNS Flag Day 2020).
pub const DEFAULT_EDNS_PAYLOAD: u16 = 1232;
/// Absolute maximum size of a DNS message.
pub const MAX_MESSAGE: usize = 65_535;

/// Build an empty response for `req` (copies id, opcode, question, RD, CD).
pub fn response_for(req: &Message) -> Message {
    let mut resp = Message::new(req.metadata.id, MessageType::Response, req.metadata.op_code);
    resp.metadata.recursion_desired = req.metadata.recursion_desired;
    resp.metadata.checking_disabled = req.metadata.checking_disabled;
    resp.queries = req.queries.clone();
    if let Some(edns) = &req.edns {
        let mut e = Edns::new();
        e.set_max_payload(DEFAULT_EDNS_PAYLOAD);
        e.set_dnssec_ok(edns.flags().dnssec_ok);
        resp.edns = Some(e);
    }
    resp
}

/// Build an error response to a raw packet whose header could be read but
/// whose body failed to parse (FORMERR). Returns `None` if even the ID is unreadable.
pub fn formerr_from_raw(raw: &[u8]) -> Option<Vec<u8>> {
    if raw.len() < 12 {
        return None;
    }
    // Never answer a packet that claims to be a response (reflection loop protection).
    if raw[2] & 0x80 != 0 {
        return None;
    }
    let id = u16::from_be_bytes([raw[0], raw[1]]);
    let opcode = OpCode::from_u8((raw[2] >> 3) & 0x0f);
    let msg = Message::error_msg(id, opcode, ResponseCode::FormErr);
    msg.to_vec().ok()
}

/// Maximum UDP response size a client accepts.
pub fn client_udp_limit(req: &Message, server_max: u16) -> usize {
    let client = req.edns.as_ref().map(|e| e.max_payload().max(512)).unwrap_or(512);
    client.min(server_max.max(512)) as usize
}

/// Encode `resp` for UDP, setting TC and stripping records when it does not fit.
pub fn encode_udp(resp: &Message, limit: usize) -> Option<Vec<u8>> {
    let bytes = resp.to_vec().ok()?;
    if bytes.len() <= limit {
        return Some(bytes);
    }
    let mut t = resp.clone();
    t.answers.clear();
    t.authorities.clear();
    t.additionals.clear();
    t.metadata.truncation = true;
    t.to_vec().ok()
}

/// Encode for TCP (64 KiB limit, otherwise SERVFAIL).
pub fn encode_tcp(resp: &Message) -> Option<Vec<u8>> {
    match resp.to_vec() {
        Ok(b) if b.len() <= MAX_MESSAGE => Some(b),
        _ => {
            let mut e = response_shell(resp);
            e.metadata.response_code = ResponseCode::ServFail;
            e.to_vec().ok()
        }
    }
}

fn response_shell(resp: &Message) -> Message {
    let mut m = Message::new(resp.metadata.id, MessageType::Response, resp.metadata.op_code);
    m.queries = resp.queries.clone();
    m.metadata.recursion_desired = resp.metadata.recursion_desired;
    m.metadata.recursion_available = resp.metadata.recursion_available;
    m
}

/// Lightweight check that a response matches the query we sent (anti-spoofing).
pub fn response_matches(query: &Message, resp: &Message) -> bool {
    if resp.metadata.id != query.metadata.id || resp.metadata.message_type != MessageType::Response {
        return false;
    }
    // Some error responses (FORMERR/NOTIMP) legitimately omit the question.
    if resp.queries.is_empty() {
        return resp.metadata.response_code != ResponseCode::NoError;
    }
    match (query.queries.first(), resp.queries.first()) {
        (Some(q), Some(r)) => q.query_type == r.query_type && q.query_class == r.query_class && q.name.eq_ignore_root_case(&r.name),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::Query;
    use hickory_proto::rr::{Name, RData, Record, RecordType, rdata::TXT};

    #[test]
    fn truncation() {
        let mut q = Message::query();
        q.add_query(Query::query(Name::from_ascii("a.example.").unwrap(), RecordType::TXT));
        let mut r = response_for(&q);
        for i in 0..40 {
            r.add_answer(Record::from_rdata(Name::from_ascii("a.example.").unwrap(), 60, RData::TXT(TXT::new(vec![format!("{i:0>30}")]))));
        }
        let b = encode_udp(&r, 512).unwrap();
        let m = Message::from_vec(&b).unwrap();
        assert!(m.metadata.truncation);
        assert!(m.answers.is_empty());
        let b = encode_udp(&r, 4096).unwrap();
        assert!(!Message::from_vec(&b).unwrap().metadata.truncation);
    }

    #[test]
    fn formerr_raw() {
        assert!(formerr_from_raw(&[1, 2]).is_none());
        let raw = [0xab, 0xcd, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xff];
        let b = formerr_from_raw(&raw).unwrap();
        let m = Message::from_vec(&b).unwrap();
        assert_eq!(m.metadata.id, 0xabcd);
        assert_eq!(m.metadata.response_code, ResponseCode::FormErr);
        // responses are never answered
        let raw = [0xab, 0xcd, 0x81, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(formerr_from_raw(&raw).is_none());
    }
}

/// Response class for response rate limiting (BIND RRL categories).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RrlClass {
    /// Positive answer: keyed by query name and type.
    Answer,
    /// NXDOMAIN: keyed by the zone (SOA owner), so random names do not evade the limit.
    NxDomain,
    /// NOERROR without answers: keyed by the zone and query type.
    NoData,
    /// Delegation: keyed by the delegation point.
    Referral,
    /// SERVFAIL / REFUSED / FORMERR ...: keyed by client prefix only.
    Error,
}

/// Read a (possibly compressed) name at `pos`, lower-cased in wire form; returns the
/// name and the position after it in the original record.
fn read_name(b: &[u8], mut pos: usize) -> Option<(Vec<u8>, usize)> {
    let mut out = Vec::with_capacity(32);
    let mut end = None;
    for _ in 0..128 {
        let len = *b.get(pos)? as usize;
        match len {
            0 => {
                out.push(0);
                return Some((out, end.unwrap_or(pos + 1)));
            }
            l if l & 0xc0 == 0xc0 => {
                let ptr = ((l & 0x3f) << 8) | *b.get(pos + 1)? as usize;
                end.get_or_insert(pos + 2);
                if ptr >= pos {
                    return None; // pointers must go backwards
                }
                pos = ptr;
            }
            l if l < 64 => {
                let label = b.get(pos + 1..pos + 1 + l)?;
                out.push(l as u8);
                out.extend(label.iter().map(u8::to_ascii_lowercase));
                if out.len() > 255 {
                    return None;
                }
                pos += 1 + l;
            }
            _ => return None,
        }
    }
    None
}

/// Skip one resource record at `pos`.
fn skip_rr(b: &[u8], pos: usize) -> Option<usize> {
    let (_, p) = read_name(b, pos)?;
    let rdlen = u16::from_be_bytes([*b.get(p + 8)?, *b.get(p + 9)?]) as usize;
    let end = p + 10 + rdlen;
    (end <= b.len()).then_some(end)
}

/// Classify an encoded response for RRL: (class, key name in wire form, query type).
/// `None` for messages that cannot be classified (no single question, truncated, ...).
pub fn rrl_info(b: &[u8]) -> Option<(RrlClass, Vec<u8>, u16)> {
    if b.len() < 12 || u16::from_be_bytes([b[4], b[5]]) != 1 {
        return None;
    }
    let rcode = b[3] & 0x0f;
    let an = u16::from_be_bytes([b[6], b[7]]);
    let ns = u16::from_be_bytes([b[8], b[9]]);
    let (qname, p) = read_name(b, 12)?;
    let qtype = u16::from_be_bytes([*b.get(p)?, *b.get(p + 1)?]);
    let mut pos = p + 4;
    if rcode != 0 && rcode != 3 {
        return Some((RrlClass::Error, Vec::new(), 0));
    }
    if rcode == 0 && an > 0 {
        return Some((RrlClass::Answer, qname, qtype));
    }
    for _ in 0..an {
        pos = skip_rr(b, pos)?;
    }
    // first authority record: SOA (negative) or NS (referral)
    let auth = if ns > 0 {
        let (owner, p) = read_name(b, pos)?;
        let t = u16::from_be_bytes([*b.get(p)?, *b.get(p + 1)?]);
        Some((owner, t))
    } else {
        None
    };
    Some(match (rcode, auth) {
        (3, Some((owner, _))) => (RrlClass::NxDomain, owner, 0),
        (3, None) => (RrlClass::NxDomain, qname, 0),
        (_, Some((owner, 2))) => (RrlClass::Referral, owner, 0), // NS
        (_, Some((owner, _))) => (RrlClass::NoData, owner, qtype),
        (_, None) => (RrlClass::NoData, qname, qtype),
    })
}

/// A minimal truncated reply (TC=1, question only) for RRL "slip": legitimate clients
/// retry over TCP, a spoofed victim receives no amplification.
pub fn truncated_copy(b: &[u8]) -> Option<Vec<u8>> {
    if b.len() < 12 {
        return None;
    }
    let qd = u16::from_be_bytes([b[4], b[5]]);
    let mut end = 12;
    for _ in 0..qd.min(1) {
        let (_, p) = read_name(b, end)?;
        end = p + 4;
    }
    let mut out = b.get(..end)?.to_vec();
    out[2] |= 0x02; // TC
    out[4] = 0;
    out[5] = qd.min(1) as u8;
    out[6..12].fill(0);
    Some(out)
}

#[cfg(test)]
mod rrl_tests {
    use super::*;
    use crate::proto::op::{Message, MessageType, Query, ResponseCode};
    use crate::proto::rr::rdata::{A, NS, SOA};
    use crate::proto::rr::{Name, RData, Record, RecordType};

    fn resp(rcode: ResponseCode, answers: Vec<Record>, auth: Vec<Record>) -> Vec<u8> {
        let mut m = Message::new(7, MessageType::Response, crate::proto::op::OpCode::Query);
        m.add_query(Query::query(Name::from_ascii("WWW.Example.COM.").unwrap(), RecordType::A));
        m.metadata.response_code = rcode;
        m.answers = answers;
        m.authorities = auth;
        m.to_vec().unwrap()
    }

    #[test]
    fn classification() {
        let n = |s: &str| Name::from_ascii(s).unwrap();
        let a = Record::from_rdata(n("www.example.com."), 60, RData::A(A::new(192, 0, 2, 1)));
        let soa = Record::from_rdata(n("example.com."), 60, RData::SOA(SOA::new(n("ns.example.com."), n("h.example.com."), 1, 1, 1, 1, 1)));
        let ns = Record::from_rdata(n("sub.example.com."), 60, RData::NS(NS(n("ns.sub.example.com."))));
        let (c, k, t) = rrl_info(&resp(ResponseCode::NoError, vec![a], vec![])).unwrap();
        assert_eq!((c, t), (RrlClass::Answer, 1));
        assert_eq!(k, b"\x03www\x07example\x03com\x00".to_vec(), "lower-cased");
        let (c, k, _) = rrl_info(&resp(ResponseCode::NXDomain, vec![], vec![soa.clone()])).unwrap();
        assert_eq!((c, k), (RrlClass::NxDomain, b"\x07example\x03com\x00".to_vec()));
        assert_eq!(rrl_info(&resp(ResponseCode::NoError, vec![], vec![soa])).unwrap().0, RrlClass::NoData);
        assert_eq!(rrl_info(&resp(ResponseCode::NoError, vec![], vec![ns])).unwrap().0, RrlClass::Referral);
        assert_eq!(rrl_info(&resp(ResponseCode::Refused, vec![], vec![])).unwrap().0, RrlClass::Error);
        let full = resp(ResponseCode::NXDomain, vec![], vec![]);
        let tc = truncated_copy(&full).unwrap();
        let m = Message::from_vec(&tc).unwrap();
        assert!(m.metadata.truncation && m.answers.is_empty() && m.queries.len() == 1 && m.metadata.id == 7);
        // garbage never panics
        for n in 0..full.len() {
            let _ = rrl_info(&full[..n]);
            let _ = truncated_copy(&full[..n]);
        }
        assert!(read_name(&[0xc0, 0x00], 0).is_none(), "self pointer");
    }
}
