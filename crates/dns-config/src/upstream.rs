//! Upstream server address syntax.
use std::net::SocketAddr;

use dns_core::pin::parse_pin;

/// Protocol used to talk to an upstream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum UpstreamProto {
    Udp,
    Tcp,
    Tls,
    Https,
    /// DNS over QUIC (RFC 9250), `quic://`.
    Quic,
    /// DNS over HTTP/3, `h3://`.
    H3,
}

impl UpstreamProto {
    /// Whether the transport is encrypted (needs a TLS name, may carry pins).
    pub fn is_encrypted(self) -> bool {
        matches!(self, UpstreamProto::Tls | UpstreamProto::Https | UpstreamProto::Quic | UpstreamProto::H3)
    }
}

/// Parsed upstream: `1.1.1.1`, `1.1.1.1:53`, `[2606:4700::1111]:53`, `tcp://...`,
/// `tls://1.1.1.1:853#cloudflare-dns.com`, `https://1.1.1.1/dns-query#cloudflare-dns.com`,
/// `quic://94.140.14.14#dns.adguard-dns.com`, `h3://1.1.1.1/dns-query#cloudflare-dns.com`.
/// Encrypted upstreams can pin the server key: `...#name;pin-sha256=BASE64` (repeatable,
/// RFC 7469 format; `sha256/BASE64` is accepted too).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct UpstreamAddr {
    pub proto: UpstreamProto,
    pub addr: SocketAddr,
    /// TLS server name (SNI / certificate name) for tls/https.
    pub tls_name: Option<String>,
    /// HTTP path for https.
    pub path: String,
    /// SPKI SHA-256 pins (empty: CA verification only).
    #[serde(skip)]
    pub pins: Vec<[u8; 32]>,
    pub original: String,
}

impl UpstreamAddr {
    pub fn parse(s: &str) -> Result<Self, String> {
        let original = s.to_string();
        let (proto, rest) = if let Some(r) = s.strip_prefix("udp://") {
            (UpstreamProto::Udp, r)
        } else if let Some(r) = s.strip_prefix("tcp://") {
            (UpstreamProto::Tcp, r)
        } else if let Some(r) = s.strip_prefix("tls://") {
            (UpstreamProto::Tls, r)
        } else if let Some(r) = s.strip_prefix("https://") {
            (UpstreamProto::Https, r)
        } else if let Some(r) = s.strip_prefix("quic://") {
            (UpstreamProto::Quic, r)
        } else if let Some(r) = s.strip_prefix("h3://") {
            (UpstreamProto::H3, r)
        } else {
            (UpstreamProto::Udp, s)
        };
        let (rest, tls_name, pins) = match rest.split_once('#') {
            Some((a, n)) => {
                let mut parts = n.split(';');
                let name = parts.next().unwrap_or_default().to_string();
                let mut pins = Vec::new();
                for p in parts.filter(|p| !p.trim().is_empty()) {
                    pins.push(parse_pin(p).map_err(|e| format!("upstream '{s}': {e}"))?);
                }
                (a, Some(name).filter(|n| !n.is_empty()), pins)
            }
            None => (rest, None, Vec::new()),
        };
        if !pins.is_empty() && !proto.is_encrypted() {
            return Err(format!("upstream '{s}': pins need an encrypted transport (tls://, https://, quic://, h3://)"));
        }
        let (hostport, path) = match rest.find('/') {
            Some(i) => (&rest[..i], rest[i..].to_string()),
            None => (rest, "/dns-query".to_string()),
        };
        let default_port = match proto {
            UpstreamProto::Udp | UpstreamProto::Tcp => 53,
            UpstreamProto::Tls | UpstreamProto::Quic => 853,
            UpstreamProto::Https | UpstreamProto::H3 => 443,
        };
        let addr: SocketAddr = if let Ok(a) = hostport.parse() {
            a
        } else if let Ok(ip) = hostport.trim_start_matches('[').trim_end_matches(']').parse::<std::net::IpAddr>() {
            SocketAddr::new(ip, default_port)
        } else {
            return Err(format!("invalid upstream '{s}': must be an IP address (optionally with port); use '#name' for the TLS name"));
        };
        if proto.is_encrypted() && tls_name.is_none() {
            return Err(format!("upstream '{s}': TLS upstreams require '#<server-name>' for certificate validation"));
        }
        Ok(Self { proto, addr, tls_name, path, pins, original })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parse_forms() {
        assert_eq!(UpstreamAddr::parse("1.1.1.1").unwrap().addr.port(), 53);
        assert_eq!(UpstreamAddr::parse("[::1]:5353").unwrap().addr.port(), 5353);
        let t = UpstreamAddr::parse("tls://1.1.1.1#cloudflare-dns.com").unwrap();
        assert_eq!((t.proto, t.addr.port()), (UpstreamProto::Tls, 853));
        let h = UpstreamAddr::parse("https://9.9.9.9/dns-query#dns.quad9.net").unwrap();
        assert_eq!(h.path, "/dns-query");
        assert!(UpstreamAddr::parse("tls://1.1.1.1").is_err());
        assert!(UpstreamAddr::parse("dns.google").is_err());
    }

    #[test]
    fn quic_h3_and_pins() {
        let q = UpstreamAddr::parse("quic://94.140.14.14#dns.adguard-dns.com").unwrap();
        assert_eq!((q.proto, q.addr.port(), q.tls_name.as_deref()), (UpstreamProto::Quic, 853, Some("dns.adguard-dns.com")));
        let h = UpstreamAddr::parse("h3://1.1.1.1/dns-query#cloudflare-dns.com").unwrap();
        assert_eq!((h.proto, h.addr.port()), (UpstreamProto::H3, 443));
        let pin = "sha256/BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";
        let p = UpstreamAddr::parse(&format!("tls://1.1.1.1#one.one.one.one;pin-sha256={}", &pin[7..])).unwrap();
        assert_eq!(p.pins, vec![[7u8; 32]]);
        let p2 = UpstreamAddr::parse(&format!("quic://1.1.1.1#n;{pin};{pin}")).unwrap();
        assert_eq!(p2.pins.len(), 2);
        assert!(UpstreamAddr::parse("quic://1.1.1.1").is_err());
        assert!(UpstreamAddr::parse("tls://1.1.1.1#n;sha256/short").is_err());
        assert!(UpstreamAddr::parse("tls://1.1.1.1#;pin-sha256=AAAA").is_err());
    }
}
