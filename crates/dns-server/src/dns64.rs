//! DNS64 (RFC 6147): AAAA records made from A records, for clients that have only IPv6 and
//! reach IPv4 through a NAT64 gateway. Addresses are laid out as in RFC 6052.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use dns_config::{Config, Dns64Config};
use dns_core::proto::rr::rdata::AAAA;
use dns_core::proto::rr::{Name, RData, Record, RecordType};
use dns_policy::Acl;
use ipnet::Ipv6Net;

/// TTL of made-up records when the negative answer has no SOA (RFC 6147 section 5.1.7).
const DEFAULT_TTL: u32 = 600;

pub struct Rule {
    clients: Acl,
    pub cfg: Dns64Config,
}

#[derive(Default)]
pub struct Dns64 {
    rules: Vec<Rule>,
}

/// `v4` inside `prefix`. Bits 64 to 71 stay zero.
pub fn embed(prefix: &Ipv6Net, v4: Ipv4Addr) -> Ipv6Addr {
    let mut b = prefix.addr().octets();
    for (pos, octet) in positions(prefix).zip(v4.octets()) {
        b[pos] = octet;
    }
    Ipv6Addr::from(b)
}

/// The IPv4 address in `v6`, if it was made with `prefix`.
pub fn extract(prefix: &Ipv6Net, v6: Ipv6Addr) -> Option<Ipv4Addr> {
    let mut v4 = [0u8; 4];
    for (pos, octet) in positions(prefix).zip(&mut v4) {
        *octet = v6.octets()[pos];
    }
    let v4 = Ipv4Addr::from(v4);
    (embed(prefix, v4) == v6).then_some(v4)
}

fn positions(prefix: &Ipv6Net) -> impl Iterator<Item = usize> + use<> {
    (usize::from(prefix.prefix_len() / 8)..16).filter(|p| *p != 8)
}

impl Dns64 {
    pub fn build(cfg: &Config) -> Result<Self, String> {
        let rule = |c: &Dns64Config| Ok(Rule { clients: Acl(cfg.expand_acl(&c.clients).map_err(|e| format!("dns64.clients: {e}"))?), cfg: c.clone() });
        Ok(Self { rules: cfg.dns64.iter().map(rule).collect::<Result<_, String>>()? })
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Position of the rule for a client (clients of one rule get the same answers).
    pub fn index(&self, client: IpAddr) -> Option<usize> {
        self.rules.iter().position(|r| r.clients.contains(client))
    }

    pub fn rule(&self, client: IpAddr) -> Option<&Rule> {
        self.rules.get(self.index(client)?)
    }

    /// The IPv4 address behind a reverse name (`....ip6.arpa.`) of a made-up address.
    pub fn reverse(&self, client: IpAddr, name: &Name) -> Option<Ipv4Addr> {
        let rule = self.rule(client)?;
        extract(&rule.cfg.prefix, reverse_address(name)?)
    }
}

/// `x.x....ip6.arpa.` with all 32 digits.
fn reverse_address(name: &Name) -> Option<Ipv6Addr> {
    let labels: Vec<&[u8]> = name.iter().collect();
    if labels.len() != 34 || !labels[32].eq_ignore_ascii_case(b"ip6") || !labels[33].eq_ignore_ascii_case(b"arpa") {
        return None;
    }
    let mut bits = 0u128;
    for l in labels[..32].iter().rev() {
        let [digit] = l else { return None };
        bits = bits << 4 | u128::from((*digit as char).to_digit(16)?);
    }
    Some(Ipv6Addr::from(bits))
}

impl Rule {
    /// A real address, not one the configuration tells to ignore.
    pub fn usable(&self, r: &Record) -> bool {
        matches!(&r.data, RData::AAAA(a) if !self.cfg.exclude.iter().any(|n| n.contains(&a.0)))
    }

    /// Records for the answer to an AAAA question, from the answer to the A question.
    /// `authority` is that of the empty AAAA answer: its SOA limits the TTL.
    pub fn synthesize(&self, a: &[Record], authority: &[Record]) -> Vec<Record> {
        let limit = authority
            .iter()
            .find_map(|r| match &r.data {
                RData::SOA(s) => Some(r.ttl.min(s.minimum)),
                _ => None,
            })
            .unwrap_or(DEFAULT_TTL);
        let mut found = false;
        let out: Vec<Record> = a
            .iter()
            .filter_map(|r| match &r.data {
                RData::A(v4) if !self.cfg.exclude_ipv4.iter().any(|n| n.contains(&v4.0)) => {
                    found = true;
                    Some(Record::from_rdata(r.name.clone(), r.ttl.min(limit), RData::AAAA(AAAA(embed(&self.cfg.prefix, v4.0)))))
                }
                _ => matches!(r.record_type(), RecordType::CNAME | RecordType::DNAME).then(|| r.clone()),
            })
            .collect();
        if found { out } else { Vec::new() }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn the_examples_of_rfc_6052() {
        let v4: Ipv4Addr = "192.0.2.33".parse().unwrap();
        for (prefix, v6) in [
            ("2001:db8::/32", "2001:db8:c000:221::"),
            ("2001:db8:100::/40", "2001:db8:1c0:2:21::"),
            ("2001:db8:122::/48", "2001:db8:122:c000:2:2100::"),
            ("2001:db8:122:300::/56", "2001:db8:122:3c0:0:221::"),
            ("2001:db8:122:344::/64", "2001:db8:122:344:c0:2:2100::"),
            ("2001:db8:122:344::/96", "2001:db8:122:344::192.0.2.33"),
            ("64:ff9b::/96", "64:ff9b::192.0.2.33"),
        ] {
            let (prefix, v6): (Ipv6Net, Ipv6Addr) = (prefix.parse().unwrap(), v6.parse().unwrap());
            assert_eq!(embed(&prefix, v4), v6, "{prefix}");
            assert_eq!(extract(&prefix, v6), Some(v4), "{prefix}");
            assert_eq!(extract(&prefix, "2001:db9::1".parse().unwrap()), None);
        }
    }

    #[test]
    fn reverse_names() {
        let n = Name::from_ascii("1.2.2.0.0.0.0.c.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.b.9.f.f.4.6.0.0.ip6.arpa.").unwrap();
        assert_eq!(reverse_address(&n), Some("64:ff9b::192.0.2.33".parse().unwrap()));
        assert_eq!(reverse_address(&n.base_name()), None);
        assert_eq!(reverse_address(&Name::from_ascii("33.2.0.192.in-addr.arpa.").unwrap()), None);
    }
}
