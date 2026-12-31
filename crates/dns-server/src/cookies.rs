//! DNS Cookies of requests (RFC 7873), handled around the rest of the server: the option is
//! taken out of the query before anything else looks at it and put into the reply just
//! before it is sent. So the packet cache and the authoritative fast path see the same
//! query from every client, and a cookie can never be cached or reach another client.
use std::net::SocketAddr;
use std::sync::atomic::Ordering::Relaxed;

use dns_core::cookie::{self, Check};
use dns_core::proto::op::{Message, MessageType, OpCode, ResponseCode};
use dns_core::proto::rr::rdata::opt::EdnsOption;

use crate::handler::{Reply, Transport};
use crate::runtime::Shared;

/// A request whose cookie was taken out.
pub struct Request {
    /// The query without the COOKIE option.
    pub raw: Vec<u8>,
    /// The client showed a cookie this server gave to its address.
    pub valid: bool,
    reply: [u8; 24],
    dnssec_ok: bool,
    /// Largest UDP reply; `None` on streams.
    limit: Option<usize>,
}

/// What to do with a request.
pub enum Taken {
    /// No cookie (or cookies are off): handle the request as it is.
    No,
    Yes(Request),
    /// Answered here: malformed option, a cookie-only query, or BADCOOKIE.
    Done(Vec<u8>),
}

fn header_reply(id: &[u8], rcode: ResponseCode) -> Vec<u8> {
    let mut m = Message::new(u16::from_be_bytes([id[0], id[1]]), MessageType::Response, OpCode::Query);
    m.metadata.response_code = rcode;
    m.to_vec().unwrap_or_default()
}

pub fn take(shared: &Shared, raw: &[u8], client: SocketAddr, transport: Transport) -> Taken {
    // the common case costs one comparison: a query with a cookie has one additional record
    if raw.len() < 12 || raw[11] != 1 || raw[2] & 0x80 != 0 {
        return Taken::No;
    }
    let Some((stripped, data)) = cookie::take(raw) else { return Taken::No };
    let rt = shared.rt();
    let Some(server) = &rt.cookies else { return Taken::No };
    let now = dns_core::tsig::now() as u32;
    let Some((check, reply)) = server.check(data, dns_policy::canonical_ip(client.ip()), now) else {
        shared.metrics.cookies_malformed.fetch_add(1, Relaxed);
        return Taken::Done(header_reply(raw, ResponseCode::FormErr));
    };
    let valid = check == Check::Valid;
    if valid { &shared.metrics.cookies_valid } else { &shared.metrics.cookies_unverified }.fetch_add(1, Relaxed);
    // the OPT record ends the query: its fixed part is where the options begin
    let opt = |i: usize| {
        let options = usize::from(u16::from_be_bytes([stripped[stripped.len() - 2], stripped[stripped.len() - 1]]));
        (options == 0).then(|| stripped[stripped.len() - 11 + i])
    };
    let decoded = || Message::from_vec(&stripped).ok().and_then(|m| m.edns);
    let (payload, dnssec_ok) = match (opt(3), opt(4), opt(7), opt(1), opt(2)) {
        (Some(a), Some(b), Some(f), Some(0), Some(41)) => (u16::from_be_bytes([a, b]), f & 0x80 != 0),
        _ => decoded().map_or((512, false), |e| (e.max_payload(), e.flags().dnssec_ok)),
    };
    let limit = (transport == Transport::Udp).then(|| usize::from(payload.max(512).min(rt.cfg.server.max_udp_payload.max(512))));
    let r = Request { raw: stripped, valid, reply, dnssec_ok, limit };
    let no_question = r.raw[4..6] == [0, 0] && (r.raw[2] >> 3) & 0x0f == 0;
    if no_question {
        // RFC 7873 section 5.4: a client asks only for a cookie
        let b = header_reply(raw, ResponseCode::NoError);
        return Taken::Done(r.finish(b).unwrap_or_default());
    }
    if rt.cfg.server.cookies.require && !valid && transport == Transport::Udp {
        let Ok(req) = Message::from_vec(&r.raw) else { return Taken::Yes(r) };
        let mut m = dns_core::wire::response_for(&req);
        m.metadata.response_code = ResponseCode::BADCOOKIE;
        if let Ok(b) = m.to_vec() {
            return Taken::Done(r.finish(b).unwrap_or_default());
        }
    }
    Taken::Yes(r)
}

impl Request {
    /// Put the cookie into an encoded response. When that makes a UDP response too long,
    /// a truncated one is sent and the client asks again over TCP.
    pub fn finish(&self, mut b: Vec<u8>) -> Option<Vec<u8>> {
        cookie::add_reply(&mut b, &self.reply, self.dnssec_ok);
        if self.limit.is_some_and(|l| b.len() > l) {
            b = dns_core::wire::truncated_copy(&b)?;
            cookie::add_reply(&mut b, &self.reply, self.dnssec_ok);
        }
        Some(b)
    }

    pub fn finish_reply(&self, r: Reply) -> Reply {
        match r {
            Reply::One(b) => self.finish(b).map_or(Reply::None, Reply::One),
            Reply::Many(mut v) => {
                if let Some(first) = v.first_mut() {
                    cookie::add_reply(first, &self.reply, self.dnssec_ok);
                }
                Reply::Many(v)
            }
            Reply::None => Reply::None,
        }
    }
}

/// Cookie of a request [`take`] leaves alone because of its signature (TSIG): added to the
/// response before that is signed.
pub fn add_to_signed(shared: &Shared, req: &Message, resp: &mut Message, client: SocketAddr) {
    let rt = shared.rt();
    if let (Some(server), Some(data), Some(e)) = (&rt.cookies, cookie::option_of(req), resp.edns.as_mut())
        && let Some((_, reply)) = server.check(data, dns_policy::canonical_ip(client.ip()), dns_core::tsig::now() as u32)
    {
        e.options_mut().insert(EdnsOption::Unknown(cookie::OPTION, reply.to_vec()));
    }
}
