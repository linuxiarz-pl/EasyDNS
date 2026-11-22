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
    let mut name = if s.is_ascii() { Name::from_ascii(s) } else { Name::from_utf8(s) }
        .map_err(|e| CoreError::Invalid(format!("invalid domain name '{s}': {e}")))?;
    name.set_fqdn(true);
    Ok(name.to_lowercase())
}

/// Parse a name and return its [`LowerName`].
pub fn parse_lower(input: &str) -> CoreResult<LowerName> {
    Ok(LowerName::new(&parse_name(input)?))
}

/// Iterate over `name` and all of its ancestors, most specific first
/// (`a.b.c.` → `a.b.c.`, `b.c.`, `c.`, `.`).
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
        assert_eq!(parse_name("zażółć.pl").unwrap().to_ascii(), "xn--za-6ja4f8n1l.pl.");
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
