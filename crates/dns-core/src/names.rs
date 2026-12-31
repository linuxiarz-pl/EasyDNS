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

/// Build the reverse-lookup name for an IP address (in-addr.arpa / ip6.arpa).
pub fn reverse_name(ip: std::net::IpAddr) -> Name {
    Name::from(ip)
}

#[cfg(test)]
mod tests {
    use super::*;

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
