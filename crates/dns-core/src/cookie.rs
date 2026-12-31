//! DNS Cookies (RFC 7873) with interoperable server cookies (RFC 9018).
//!
//! A client puts 8 random bytes in its query; the server returns them with 16 bytes only
//! it can compute for that client address. A client that sends both back has proven that
//! it receives what is sent to its address, so its queries cannot be spoofed ones used to
//! flood somebody else.
//!
//! The server part keeps no state: a cookie is checked by computing it again. Servers that
//! share a secret accept each other's cookies (anycast, several servers behind one name),
//! also when the other one is BIND, Knot or Unbound.
use std::net::{IpAddr, SocketAddr};
use std::sync::{Mutex, OnceLock};

use hickory_proto::op::Message;
use hickory_proto::rr::rdata::opt::EdnsOption;

/// EDNS option code of COOKIE.
pub const OPTION: u16 = 10;
/// A cookie option in a response: code, length, client and server cookie.
pub const REPLY_OPTION_LEN: usize = 4 + 24;
/// RFC 9018 section 4.3: accepted age of a server cookie, and clock skew.
const MAX_AGE: u32 = 3600;
const MAX_FUTURE: u32 = 300;
/// A cookie older than this is replaced by a new one (it stays valid).
const RENEW_AFTER: u32 = 1800;

/// SipHash-2-4 (64-bit output).
fn siphash24(key: &[u8; 16], data: &[u8]) -> u64 {
    let word = |b: &[u8]| b.iter().rev().fold(0u64, |a, x| a << 8 | u64::from(*x));
    let (k0, k1) = (word(&key[..8]), word(&key[8..]));
    let mut v = [k0 ^ 0x736f_6d65_7073_6575, k1 ^ 0x646f_7261_6e64_6f6d, k0 ^ 0x6c79_6765_6e65_7261, k1 ^ 0x7465_6462_7974_6573];
    fn round(v: &mut [u64; 4]) {
        v[0] = v[0].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(13) ^ v[0];
        v[0] = v[0].rotate_left(32);
        v[2] = v[2].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(16) ^ v[2];
        v[0] = v[0].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(21) ^ v[0];
        v[2] = v[2].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(17) ^ v[2];
        v[2] = v[2].rotate_left(32);
    }
    let mut chunks = data.chunks_exact(8);
    for c in &mut chunks {
        let m = word(c);
        v[3] ^= m;
        round(&mut v);
        round(&mut v);
        v[0] ^= m;
    }
    let last = word(chunks.remainder()) | (data.len() as u64) << 56;
    v[3] ^= last;
    round(&mut v);
    round(&mut v);
    v[0] ^= last;
    v[2] ^= 0xff;
    for _ in 0..4 {
        round(&mut v);
    }
    v[0] ^ v[1] ^ v[2] ^ v[3]
}

/// A 128-bit cookie secret. Never printed by `Debug`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Secret([u8; 16]);

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

impl Secret {
    pub fn random() -> Self {
        Self(rand::random())
    }

    /// 32 hex digits (as in BIND's `cookie-secret`) or base64 of 16 bytes.
    pub fn parse(s: &str) -> Result<Self, String> {
        let s = s.trim();
        let bytes = if s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
            data_encoding::HEXLOWER_PERMISSIVE.decode(s.as_bytes()).ok()
        } else {
            data_encoding::BASE64.decode(s.as_bytes()).ok()
        };
        bytes.and_then(|b| <[u8; 16]>::try_from(b).ok()).map(Self).ok_or_else(|| "a cookie secret is 16 bytes: 32 hex digits or base64".into())
    }
}

/// What a request's COOKIE option says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    /// Only the client part, or a server part that is not (or no longer) ours.
    Unverified,
    /// A server cookie issued to this address: the source address is genuine.
    Valid,
}

/// Computes and checks server cookies.
#[derive(Debug, Clone)]
pub struct ServerCookies {
    /// The first one signs; all are accepted (rollover).
    secrets: Vec<Secret>,
}

impl ServerCookies {
    /// `secrets[0]` signs new cookies; the others are only accepted.
    pub fn new(secrets: Vec<Secret>) -> Self {
        Self { secrets: if secrets.is_empty() { vec![Secret::random()] } else { secrets } }
    }

    fn compute(secret: &Secret, client: &[u8; 8], time: u32, ip: IpAddr) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0] = 1; // version; three reserved zero bytes follow
        out[4..8].copy_from_slice(&time.to_be_bytes());
        let mut buf = [0u8; 32];
        buf[..8].copy_from_slice(client);
        buf[8..16].copy_from_slice(&out[..8]);
        let n = match ip {
            IpAddr::V4(a) => {
                buf[16..20].copy_from_slice(&a.octets());
                20
            }
            IpAddr::V6(a) => {
                buf[16..32].copy_from_slice(&a.octets());
                32
            }
        };
        // RFC 9018 section 4.4: the hash is written little-endian, as SipHash defines it
        out[8..].copy_from_slice(&siphash24(&secret.0, &buf[..n]).to_le_bytes());
        out
    }

    /// Check the data of a COOKIE option and build the 24 bytes to answer with. `None`: the
    /// option is malformed (RFC 7873 section 5.2.2: FORMERR). `ip` must be canonical
    /// (IPv4 rather than an IPv4-mapped address).
    pub fn check(&self, data: &[u8], ip: IpAddr, now: u32) -> Option<(Check, [u8; 24])> {
        if data.len() != 8 && !(16..=40).contains(&data.len()) {
            return None;
        }
        let client: [u8; 8] = data[..8].try_into().ok()?;
        let mut reply = [0u8; 24];
        reply[..8].copy_from_slice(&client);
        if data.len() == 24 && data[8..12] == [1, 0, 0, 0] {
            let time = u32::from_be_bytes([data[12], data[13], data[14], data[15]]);
            let age = now.wrapping_sub(time) as i32; // serial arithmetic (RFC 1982)
            if age <= MAX_AGE as i32 && age >= -(MAX_FUTURE as i32) {
                for (i, s) in self.secrets.iter().enumerate() {
                    let want = Self::compute(s, &client, time, ip);
                    // constant time: no early exit on the first differing byte
                    if want[8..].iter().zip(&data[16..]).fold(0u8, |a, (x, y)| a | (x ^ y)) != 0 {
                        continue;
                    }
                    let keep = i == 0 && age <= RENEW_AFTER as i32;
                    reply[8..].copy_from_slice(&if keep { want } else { Self::compute(&self.secrets[0], &client, now, ip) });
                    return Some((Check::Valid, reply));
                }
            }
        }
        reply[8..].copy_from_slice(&Self::compute(&self.secrets[0], &client, now, ip));
        Some((Check::Unverified, reply))
    }
}

/// The COOKIE option of a decoded message.
pub fn option_of(m: &Message) -> Option<&[u8]> {
    option_data(m, OPTION)
}

/// Data of the first EDNS option with this code (types hickory does not decode).
pub fn option_data(m: &Message, code: u16) -> Option<&[u8]> {
    m.edns.as_ref()?.options().as_ref().iter().find_map(|(_, o)| match o {
        EdnsOption::Unknown(c, d) if *c == code => Some(d.as_slice()),
        _ => None,
    })
}

/// Position of the OPT record (its root name) in an encoded message.
fn opt_position(m: &[u8]) -> Option<usize> {
    let count = |i: usize| Some(usize::from(u16::from_be_bytes([*m.get(i)?, *m.get(i + 1)?])));
    let name = |mut i: usize| -> Option<usize> {
        loop {
            let b = *m.get(i)?;
            match b & 0xc0 {
                0 if b == 0 => return Some(i + 1),
                0 => i += 1 + usize::from(b),
                0xc0 => return Some(i + 2),
                _ => return None,
            }
        }
    };
    let mut i = 12;
    for _ in 0..count(4)? {
        i = name(i)? + 4;
    }
    for _ in 0..count(6)? + count(8)? + count(10)? {
        let at = i;
        i = name(i)?;
        if m.get(i..i + 2)? == [0, 41] {
            return (i == at + 1).then_some(at);
        }
        i += 10 + usize::from(u16::from_be_bytes([*m.get(i + 8)?, *m.get(i + 9)?]));
    }
    None
}

/// Add an option to the OPT record of an encoded message whose last record is OPT.
/// `false` when there is none.
pub fn append_option(m: &mut Vec<u8>, code: u16, data: &[u8]) -> bool {
    let Some(at) = opt_position(m) else { return false };
    let Some(l) = m.get(at + 9..at + 11) else { return false };
    let len = usize::from(u16::from_be_bytes([l[0], l[1]]));
    let (end, new) = (at + 11 + len, len + 4 + data.len());
    if end != m.len() || new > usize::from(u16::MAX) {
        return false;
    }
    m[at + 9..at + 11].copy_from_slice(&(new as u16).to_be_bytes());
    m.extend_from_slice(&code.to_be_bytes());
    m.extend_from_slice(&(data.len() as u16).to_be_bytes());
    m.extend_from_slice(data);
    true
}

/// Put the server's COOKIE option in an encoded, unsigned response, adding an OPT record
/// when it has none (a truncated copy, a zone transfer message).
pub fn add_reply(m: &mut Vec<u8>, reply: &[u8; 24], dnssec_ok: bool) {
    if append_option(m, OPTION, reply) || m.len() < 12 {
        return;
    }
    let n = u16::from_be_bytes([m[10], m[11]]);
    if opt_position(m).is_some() || n == u16::MAX {
        return;
    }
    m[10..12].copy_from_slice(&(n + 1).to_be_bytes());
    m.extend_from_slice(&[0, 0, 41]);
    m.extend_from_slice(&crate::wire::DEFAULT_EDNS_PAYLOAD.to_be_bytes());
    m.extend_from_slice(&[0, 0, if dnssec_ok { 0x80 } else { 0 }, 0, 0, 0]);
    append_option(m, OPTION, reply);
}

/// Take the COOKIE option out of an encoded query whose last record is OPT: the query
/// without it (so that queries differing only in the cookie are equal) and the cookie.
/// `None` when there is no cookie there.
pub fn take(raw: &[u8]) -> Option<(Vec<u8>, &[u8])> {
    // one additional record (OPT) and nothing between it and the question: no TSIG
    if raw.len() < 12 + 11 + 4 || raw[6..10] != [0; 4] || raw[10..12] != [0, 1] {
        return None;
    }
    let at = opt_position(raw)?;
    let mut i = at + 11;
    let end = i + usize::from(u16::from_be_bytes([*raw.get(at + 9)?, *raw.get(at + 10)?]));
    if end != raw.len() {
        return None;
    }
    while i + 4 <= end {
        let next = i + 4 + usize::from(u16::from_be_bytes([raw[i + 2], raw[i + 3]]));
        if next > end {
            return None;
        }
        if raw[i..i + 2] == OPTION.to_be_bytes() {
            let mut out = Vec::with_capacity(raw.len());
            out.extend_from_slice(&raw[..i]);
            out.extend_from_slice(&raw[next..]);
            let len = (end - at - 11 - (next - i)) as u16;
            out[at + 9..at + 11].copy_from_slice(&len.to_be_bytes());
            return Some((out, &raw[i + 4..next]));
        }
        i = next;
    }
    None
}

// ---------------- Client side ----------------

/// Server cookies remembered per server address.
const MAX_SERVERS: usize = 4096;

/// Cookies this process sends to other servers. The client part is a keyed hash of the
/// server address: constant per server, useless for tracking between servers.
struct ClientCookies {
    secret: Secret,
    servers: Mutex<std::collections::HashMap<SocketAddr, Vec<u8>>>,
}

fn client() -> &'static ClientCookies {
    static C: OnceLock<ClientCookies> = OnceLock::new();
    C.get_or_init(|| ClientCookies { secret: Secret::random(), servers: Mutex::default() })
}

static CLIENT_OFF: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Send cookies to other servers at all (`server.cookies.upstream`)?
pub fn set_client(on: bool) {
    CLIENT_OFF.store(!on, std::sync::atomic::Ordering::Relaxed);
}

/// The COOKIE option data to send to `server`; `None` when it does not answer queries
/// with a cookie (see [`skip`]) or cookies are off.
pub fn for_server(server: SocketAddr) -> Option<Vec<u8>> {
    if CLIENT_OFF.load(std::sync::atomic::Ordering::Relaxed) {
        return None;
    }
    let c = client();
    let mut key = [0u8; 18];
    match server.ip() {
        IpAddr::V4(a) => key[..4].copy_from_slice(&a.octets()),
        IpAddr::V6(a) => key[..16].copy_from_slice(&a.octets()),
    }
    key[16..].copy_from_slice(&server.port().to_be_bytes());
    let mut out = siphash24(&c.secret.0, &key).to_be_bytes().to_vec();
    match c.servers.lock().unwrap_or_else(|e| e.into_inner()).get(&server) {
        Some(s) if s.is_empty() => return None,
        Some(s) => out.extend_from_slice(s),
        None => {}
    }
    Some(out)
}

/// `server` refused or ignored a query with a cookie: send it none from now on, unless it
/// has answered with a cookie before.
pub fn skip(server: SocketAddr) {
    remember(server, Vec::new(), false);
}

fn remember(server: SocketAddr, cookie: Vec<u8>, replace: bool) {
    let mut m = client().servers.lock().unwrap_or_else(|e| e.into_inner());
    if m.len() >= MAX_SERVERS && !m.contains_key(&server) {
        m.clear(); // learned again with the next answer of each server
    }
    if replace || !m.contains_key(&server) {
        m.insert(server, cookie);
    }
}

/// Check the COOKIE of a response to a query that carried `sent`, and remember its server
/// part. `false`: the client part is not ours, so the response is not from that server.
pub fn accept(server: SocketAddr, sent: &[u8], response: &Message) -> bool {
    let Some(got) = option_of(response) else { return true };
    if got.len() < 8 || got[..8] != sent[..8] {
        return false;
    }
    if (16..=40).contains(&got.len()) {
        remember(server, got[8..].to_vec(), true);
    }
    true
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        data_encoding::HEXLOWER.decode(s.as_bytes()).unwrap()
    }

    #[test]
    fn siphash_reference_vector() {
        let key: [u8; 16] = std::array::from_fn(|i| i as u8);
        let data: Vec<u8> = (0..15).collect();
        assert_eq!(siphash24(&key, &data), 0xa129_ca61_49be_45e5);
    }

    #[test]
    fn rfc9018_vectors() {
        // Appendix A.1: a client without a server cookie
        let c = ServerCookies::new(vec![Secret::parse("e5e973e5a6b2a43f48e7dc849e37bfcf").unwrap()]);
        let ip: IpAddr = "198.51.100.100".parse().unwrap();
        let (st, r) = c.check(&hex("2464c4abcf10c957"), ip, 1_559_731_985).unwrap();
        assert_eq!((st, r.to_vec()), (Check::Unverified, hex("2464c4abcf10c957010000005cf79f111f8130c3eee29480")));
        // the same client 40 minutes later: valid, and renewed
        let (st, r2) = c.check(&r, ip, 1_559_734_385).unwrap();
        assert_eq!((st, r2.to_vec()), (Check::Valid, hex("2464c4abcf10c957010000005cf7a871d4a564a1442aca77")));
        // ten minutes later it would be kept
        assert_eq!(c.check(&r, ip, 1_559_732_585).unwrap(), (Check::Valid, r));
        // another address, too old, from the future, changed
        assert_eq!(c.check(&r, "198.51.100.101".parse().unwrap(), 1_559_731_985).unwrap().0, Check::Unverified);
        assert_eq!(c.check(&r, ip, 1_559_731_985 + 3601).unwrap().0, Check::Unverified);
        assert_eq!(c.check(&r, ip, 1_559_731_985 - 301).unwrap().0, Check::Unverified);
        let mut bad = r;
        bad[23] ^= 1;
        assert_eq!(c.check(&bad, ip, 1_559_731_985).unwrap().0, Check::Unverified);
    }

    #[test]
    fn rollover_and_lengths() {
        let (a, b) = (Secret::random(), Secret::random());
        let ip: IpAddr = "2001:db8::1".parse().unwrap();
        let (_, old) = ServerCookies::new(vec![a]).check(&[7; 8], ip, 1000).unwrap();
        let both = ServerCookies::new(vec![b, a]);
        let (st, new) = both.check(&old, ip, 1000).unwrap();
        assert_eq!(st, Check::Valid);
        assert_eq!(ServerCookies::new(vec![b]).check(&new, ip, 1000).unwrap().0, Check::Valid);
        for n in [0, 7, 9, 15, 41] {
            assert!(both.check(&vec![0; n], ip, 0).is_none(), "{n}");
        }
        assert!(Secret::parse("abcd").is_err());
        assert!(!format!("{a:?}").contains("["));
    }

    #[test]
    fn option_surgery() {
        use hickory_proto::op::{Edns, Query};
        use hickory_proto::rr::{Name, RecordType};
        let mut m = Message::query();
        m.add_query(Query::query(Name::from_ascii("www.example.com.").unwrap(), RecordType::A));
        m.edns = Some(Edns::new());
        let plain = m.to_vec().unwrap();
        assert!(take(&plain).is_none());
        let o = m.edns.as_mut().unwrap().options_mut();
        o.insert(EdnsOption::Unknown(65001, vec![1, 2, 3]));
        let other = m.to_vec().unwrap();
        m.edns.as_mut().unwrap().options_mut().insert(EdnsOption::Unknown(OPTION, vec![9; 8]));
        let with = m.to_vec().unwrap();
        let (stripped, cookie) = take(&with).unwrap();
        assert_eq!((stripped.as_slice(), cookie), (other.as_slice(), &[9u8; 8][..]));
        let mut again = stripped;
        assert!(append_option(&mut again, OPTION, &[9; 8]));
        assert_eq!(option_of(&Message::from_vec(&again).unwrap()), Some(&[9u8; 8][..]));
        // damaged lengths never panic
        for cut in 0..with.len() {
            let _ = take(&with[..cut]);
            let _ = append_option(&mut with[..cut].to_vec(), OPTION, &[0; 24]);
        }
        for i in 12..with.len() {
            let mut x = with.clone();
            x[i] = 0xff;
            let _ = take(&x);
        }
    }

    #[test]
    fn client_side() {
        let s: SocketAddr = "192.0.2.77:53".parse().unwrap();
        let sent = for_server(s).unwrap();
        assert_eq!(sent.len(), 8);
        let answer = |data: Vec<u8>| {
            let mut m = Message::query();
            let mut e = hickory_proto::op::Edns::new();
            e.options_mut().insert(EdnsOption::Unknown(OPTION, data));
            m.edns = Some(e);
            m
        };
        assert!(accept(s, &sent, &Message::query()), "servers without cookies");
        assert!(!accept(s, &sent, &answer(vec![0; 24])), "somebody else's answer");
        assert!(accept(s, &sent, &answer([&sent[..], &[5; 16]].concat())));
        assert_eq!(for_server(s).unwrap(), [&sent[..], &[5; 16]].concat());
        skip(s);
        assert!(for_server(s).is_some(), "it answered with a cookie before");
        let deaf: SocketAddr = "192.0.2.79:53".parse().unwrap();
        skip(deaf);
        assert!(for_server(deaf).is_none());
        assert_ne!(for_server("192.0.2.78:53".parse().unwrap()).unwrap()[..8], sent[..8]);
    }
}
