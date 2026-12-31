//! Name normalisation, validation and IDNA helpers.
use hickory_proto::rr::{LowerName, Name};

use crate::{CoreError, CoreResult};

/// Parse a user-supplied domain name (ASCII or Unicode/IDN), returning a
/// fully-qualified, lower-cased name.
pub fn parse_name(input: &str) -> CoreResult<Name> {
    let s = input.trim();
    if s.is_empty() {
        return Err(CoreError::Invalid("empty domain name".into()));
    }
    let mut name = if s.is_ascii() { from_ascii_lenient(s) } else { Name::from_utf8(s) }
        .map_err(|e| CoreError::Invalid(format!("invalid domain name '{s}': {e}")))?;
    name.set_fqdn(true);
    Ok(name.to_lowercase())
}

/// Like `Name::from_ascii`, but also accepts labels with other printable characters, as
/// BIND does - above all the slash of RFC 2317 classless reverse zones
/// (`64/26.113.0.203.in-addr.arpa`). Escapes (`\.`, `\DDD`) still need the strict parser.
pub fn from_ascii_lenient(s: &str) -> Result<Name, crate::proto::ProtoError> {
    match Name::from_ascii(s) {
        Ok(n) => Ok(n),
        Err(e) => {
            let plain = s.bytes().all(|b| b.is_ascii_graphic() && b != b'\\') && !s.starts_with('.') && !s.contains("..");
            if !plain {
                return Err(e);
            }
            let fqdn = s.ends_with('.');
            let labels: Vec<&[u8]> = s.trim_end_matches('.').split('.').map(str::as_bytes).collect();
            let mut n = Name::from_labels(labels)?;
            n.set_fqdn(fqdn);
            Ok(n)
        }
    }
}

/// Record type from its mnemonic, including types hickory has no name for (DHCID, used by
/// DHCP servers for DDNS, RFC 4701) and the RFC 3597 form `TYPE<n>`.
pub fn parse_rtype(s: &str) -> Option<crate::proto::rr::RecordType> {
    use crate::proto::rr::RecordType;
    let u = s.to_ascii_uppercase();
    if let Some(n) = u.strip_prefix("TYPE").and_then(|n| n.parse::<u16>().ok()) {
        return Some(RecordType::from(n));
    }
    match u.as_str() {
        "ALIAS" => Some(RecordType::ANAME), // the name other servers use
        "DHCID" => Some(RecordType::from(49)),
        "*" => None,
        _ => u.parse::<RecordType>().ok().filter(|t| !matches!(t, RecordType::Unknown(_))),
    }
}

/// Parse a name and return its [`LowerName`].
pub fn parse_lower(input: &str) -> CoreResult<LowerName> {
    Ok(LowerName::new(&parse_name(input)?))
}

/// Iterate over `name` and all of its ancestors, most specific first
/// (`a.b.c.` -> `a.b.c.`, `b.c.`, `c.`, `.`).
pub fn ancestors(name: &Name) -> impl Iterator<Item = Name> + '_ {
    let n = name.num_labels() as usize;
    (0..=n).map(move |i| name.trim_to(n - i))
}

/// Lower-cased wire form of a name and where its labels start. It gives the name and its
/// ancestors as byte strings without an allocation, for look-ups made on every query.
pub struct Suffixes {
    buf: [u8; 256],
    starts: [u8; 128],
    labels: usize,
    len: usize,
}

impl Suffixes {
    pub fn new(name: &Name) -> Self {
        let mut s = Self { buf: [0; 256], starts: [0; 128], labels: 0, len: 0 };
        for l in name.iter() {
            let end = s.len + 1 + l.len();
            if end > 255 || s.labels == s.starts.len() {
                break; // longer than any valid name
            }
            s.starts[s.labels] = s.len as u8;
            s.labels += 1;
            s.buf[s.len] = l.len() as u8;
            for (to, from) in s.buf[s.len + 1..end].iter_mut().zip(l) {
                *to = from.to_ascii_lowercase();
            }
            s.len = end;
        }
        s
    }

    /// Read the uncompressed name at the start of `b`; also returns its length there.
    pub fn from_wire(b: &[u8]) -> Option<(Self, usize)> {
        let mut s = Self { buf: [0; 256], starts: [0; 128], labels: 0, len: 0 };
        loop {
            let l = usize::from(*b.get(s.len)?);
            if l == 0 {
                break;
            }
            if l > 63 || s.len + 1 + l > 254 {
                return None;
            }
            s.starts[s.labels] = s.len as u8;
            s.labels += 1;
            s.len += 1 + l;
        }
        s.buf[..s.len].copy_from_slice(&b[..s.len]);
        s.buf[..s.len].make_ascii_lowercase(); // lengths are below 64 and stay as they are
        let end = s.len + 1;
        Some((s, end))
    }

    /// Number of labels without the root.
    pub fn labels(&self) -> usize {
        self.labels
    }

    /// The name without its first `i` labels; empty (the root) for all of them.
    pub fn suffix(&self, i: usize) -> &[u8] {
        &self.buf[self.start(i)..self.len]
    }

    /// Where label `i` starts; for the number of labels, where the root is.
    pub fn start(&self, i: usize) -> usize {
        if i < self.labels { usize::from(self.starts[i]) } else { self.len }
    }

    /// The whole name (empty for the root).
    pub fn full(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    /// The name and its ancestors without the root, most specific first.
    pub fn iter(&self) -> impl Iterator<Item = &[u8]> {
        self.starts[..self.labels].iter().map(|&i| &self.buf[usize::from(i)..self.len])
    }
}

impl Clone for Suffixes {
    fn clone(&self) -> Self {
        Self { ..*self }
    }
}

impl std::fmt::Debug for Suffixes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.full().escape_ascii())
    }
}

/// The name of a key made by [`Suffixes`].
pub fn from_suffix(key: &[u8]) -> Name {
    use crate::proto::serialize::binary::BinDecodable;
    let mut b = Vec::with_capacity(key.len() + 1);
    b.extend_from_slice(key);
    b.push(0);
    Name::from_bytes(&b).unwrap_or_else(|_| Name::root())
}

/// Build the reverse-lookup name for an IP address (in-addr.arpa / ip6.arpa).
pub fn reverse_name(ip: std::net::IpAddr) -> Name {
    Name::from(ip)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suffixes_are_lower_cased_and_complete() {
        let s = Suffixes::new(&Name::from_ascii("A.bC.Example.").unwrap());
        let v: Vec<&[u8]> = s.iter().collect();
        assert_eq!(v, [&b"\x01a\x02bc\x07example"[..], b"\x02bc\x07example", b"\x07example"]);
        assert_eq!(s.full(), v[0]);
        assert_eq!(Suffixes::new(&Name::root()).iter().count(), 0);
        // the longest name: 127 labels, 255 bytes with the root
        let long = Name::from_ascii("a.".repeat(127)).unwrap();
        assert_eq!(Suffixes::new(&long).iter().count(), 127);
        assert_eq!(Suffixes::new(&long).full().len(), 254);
        let (w, n) = Suffixes::from_wire(b"\x01A\x02bC\x07Example\x00rest").unwrap();
        assert_eq!((w.full(), w.labels(), n), (s.full(), 3, 14));
        assert_eq!((w.suffix(1), w.suffix(3), w.start(2)), (s.iter().nth(1).unwrap(), &b""[..], 5));
        assert_eq!(from_suffix(s.full()).to_string(), "a.bc.example.");
        assert!(Suffixes::from_wire(b"\x01a\xc0\x0c").is_none(), "a pointer");
        assert!(Suffixes::from_wire(b"\x05ab").is_none(), "cut off");
    }

    #[test]
    fn parse_and_idn() {
        assert_eq!(parse_name("Example.COM").unwrap().to_string(), "example.com.");
        // RFC 2317 classless reverse delegation names (accepted by BIND)
        let n = parse_name("64/26.113.0.203.in-addr.arpa").unwrap();
        assert_eq!(n.num_labels(), 6);
        assert!(parse_name("203.0.113.in-addr.arpa").unwrap().zone_of(&parse_name("x.203.0.113.in-addr.arpa").unwrap()));
        assert!(from_ascii_lenient("a..b").is_err());
        assert_eq!(parse_name("za\u{17c}\u{f3}\u{142}\u{107}.pl").unwrap().to_ascii(), "xn--za-6ja4f8n1l.pl.");
        assert!(parse_name("").is_err());
        assert!(parse_name("a..b").is_err());
    }

    #[test]
    fn ancestor_walk() {
        let n = parse_name("a.b.c").unwrap();
        let v: Vec<String> = ancestors(&n).map(|n| n.to_string()).collect();
        assert_eq!(v, vec!["a.b.c.", "b.c.", "c.", "."]);
    }

    #[test]
    fn reverse() {
        let n = reverse_name("192.0.2.1".parse().unwrap());
        assert_eq!(n.to_string(), "1.2.0.192.in-addr.arpa.");
    }
}
