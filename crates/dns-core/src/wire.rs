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
