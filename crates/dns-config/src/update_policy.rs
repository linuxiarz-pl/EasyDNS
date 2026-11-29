//! `update_policy`: fine-grained RFC 2136 rules in the style of BIND's `update-policy`.
//!
//! A rule can be written exactly as in BIND (without the trailing `;`):
//!
//! ```yaml
//! update_policy:
//!   - "grant wildcard.h.example.com. zonesub TXT"
//!   - "grant certbot-key. name _acme-challenge.example.com. TXT"
//!   - "grant ddns.example.com. name h.ddns.example.com. A AAAA"
//!   - "grant host-key. wildcard *.dyn.example.com. A"
//! ```
//!
//! or as a mapping: `{ grant: certbot-key, match: name, name: _acme-challenge.example.com, types: [TXT] }`
//! (`deny:` instead of `grant:` for a deny rule).
//!
//! Rules are evaluated in order for every record of an update; the first rule whose
//! identity, name and type match decides. No matching rule = refused.
use serde::{Deserialize, Serialize};

/// How the owner name of an updated record is matched.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UpdateMatch {
    /// Owner is exactly `name`.
    Name,
    /// Owner is `name` or below it.
    Subdomain,
    /// Owner is anywhere in the zone (no `name`).
    Zonesub,
    /// `name` is a wildcard (`*.dyn.example.com`); owner is strictly below its base.
    Wildcard,
    /// Owner equals the signing key's name.
    #[serde(rename = "self")]
    SelfName,
    /// Owner is the signing key's name or below it.
    Selfsub,
}

impl UpdateMatch {
    fn parse(s: &str) -> Option<Self> {
        Some(match s.to_ascii_lowercase().as_str() {
            "name" => Self::Name,
            "subdomain" => Self::Subdomain,
            "zonesub" => Self::Zonesub,
            "wildcard" => Self::Wildcard,
            "self" => Self::SelfName,
            "selfsub" => Self::Selfsub,
            _ => return None,
        })
    }

    /// Whether the rule type takes a `name` field.
    pub fn needs_name(self) -> bool {
        matches!(self, Self::Name | Self::Subdomain | Self::Wildcard)
    }
}

/// One rule after parsing.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct UpdateRule {
    pub grant: bool,
    /// TSIG key name (`*` = any valid key known to the server).
    pub identity: String,
    #[serde(rename = "match")]
    pub matches: UpdateMatch,
    pub name: Option<String>,
    /// Record types (upper case). Empty = all types except SOA, NS, RRSIG, NSEC, NSEC3
    /// (as in BIND); `ANY` = every type.
    pub types: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleMap {
    #[serde(default)]
    grant: Option<String>,
    #[serde(default)]
    deny: Option<String>,
    #[serde(rename = "match")]
    matches: UpdateMatch,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    types: Vec<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RuleRepr {
    Text(String),
    Map(RuleMap),
}

impl<'de> Deserialize<'de> for UpdateRule {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match RuleRepr::deserialize(d)? {
            RuleRepr::Text(t) => UpdateRule::parse(&t).map_err(serde::de::Error::custom),
            RuleRepr::Map(m) => {
                let (grant, identity) = match (m.grant, m.deny) {
                    (Some(i), None) => (true, i),
                    (None, Some(i)) => (false, i),
                    _ => return Err(serde::de::Error::custom("update_policy rule needs exactly one of grant: or deny:")),
                };
                let r = UpdateRule { grant, identity, matches: m.matches, name: m.name, types: upper(m.types) };
                r.check().map_err(serde::de::Error::custom)?;
                Ok(r)
            }
        }
    }
}

fn upper(v: Vec<String>) -> Vec<String> {
    v.into_iter().map(|t| t.to_ascii_uppercase()).collect()
}

fn looks_like_type(s: &str) -> bool {
    if s == "*" {
        return false; // hickory parses "*" as ANY; in rules it is a name/identity placeholder
    }
    s.eq_ignore_ascii_case("ANY") || dns_core::names::parse_rtype(s).is_some()
}

impl UpdateRule {
    /// Parse BIND syntax: `grant|deny <identity> <match> [<name>] [<type> ...]`.
    pub fn parse(text: &str) -> Result<Self, String> {
        let t: Vec<&str> = text.trim().trim_end_matches(';').split_whitespace().collect();
        let err = |m: &str| format!("update_policy \"{text}\": {m}");
        let grant = match t.first().map(|s| s.to_ascii_lowercase()).as_deref() {
            Some("grant") => true,
            Some("deny") => false,
            _ => return Err(err("must start with grant or deny")),
        };
        let identity = t.get(1).ok_or_else(|| err("missing identity (key name)"))?.to_string();
        let mt = t.get(2).ok_or_else(|| err("missing rule type"))?;
        let matches = UpdateMatch::parse(mt)
            .ok_or_else(|| err(&format!("unsupported rule type '{mt}' (supported: name, subdomain, zonesub, wildcard, self, selfsub)")))?;
        let mut rest = &t[3..];
        let mut name = None;
        if matches.needs_name() {
            name = Some(rest.first().ok_or_else(|| err("this rule type needs a name"))?.to_string());
            rest = &rest[1..];
        } else if matches!(matches, UpdateMatch::SelfName | UpdateMatch::Selfsub) {
            // BIND requires a (ignored) name field for self/selfsub, usually the identity or `*`
            if rest.first().is_some_and(|f| *f == "*" || !looks_like_type(f)) {
                rest = &rest[1..];
            }
        }
        let r = UpdateRule { grant, identity, matches, name, types: upper(rest.iter().map(|s| s.to_string()).collect()) };
        r.check().map_err(|m| err(&m))?;
        Ok(r)
    }

    fn check(&self) -> Result<(), String> {
        if self.matches.needs_name() && self.name.is_none() {
            return Err("this rule type needs a name".into());
        }
        if !self.matches.needs_name() && self.name.is_some() {
            return Err("this rule type takes no name".into());
        }
        if self.matches == UpdateMatch::Wildcard && !self.name.as_deref().is_some_and(|n| n.starts_with("*.")) {
            return Err("wildcard rules need a name starting with '*.'".into());
        }
        if let Some(n) = &self.name {
            dns_core::proto::rr::Name::from_utf8(n).map_err(|e| format!("bad name '{n}': {e}"))?;
        }
        if self.identity != "*" {
            dns_core::proto::rr::Name::from_utf8(&self.identity).map_err(|e| format!("bad identity '{}': {e}", self.identity))?;
        }
        for ty in &self.types {
            if !looks_like_type(ty) {
                return Err(format!("unknown record type '{ty}'"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn parses_bind_rules() {
        let r = UpdateRule::parse("grant wildcard.h.example.com. zonesub TXT;").unwrap();
        assert!(r.grant && r.matches == UpdateMatch::Zonesub && r.name.is_none());
        assert_eq!(r.types, vec!["TXT"]);
        let r = UpdateRule::parse("grant certbot-key. name _acme-challenge.example.com. txt").unwrap();
        assert_eq!(r.name.as_deref(), Some("_acme-challenge.example.com."));
        assert_eq!(r.types, vec!["TXT"]);
        let r = UpdateRule::parse("deny * wildcard *.dyn.example.com. A AAAA").unwrap();
        assert!(!r.grant && r.identity == "*" && r.types.len() == 2);
        let r = UpdateRule::parse("grant * self * A").unwrap();
        assert_eq!(r.matches, UpdateMatch::SelfName);
        assert_eq!(r.types, vec!["A"]);
        let r = UpdateRule::parse("grant host-key. selfsub AAAA").unwrap();
        assert_eq!(r.types, vec!["AAAA"]);
        assert!(UpdateRule::parse("grant k zonesub").unwrap().types.is_empty());
        // DHCID (RFC 4701, DHCP DDNS) and RFC 3597 TYPEnnn are accepted
        assert_eq!(UpdateRule::parse("grant dhcp subdomain dhcp.example.com. A AAAA DHCID").unwrap().types.len(), 3);
        assert!(UpdateRule::parse("grant k zonesub TYPE65280").is_ok());
    }

    #[test]
    fn rejects_bad_rules() {
        assert!(UpdateRule::parse("allow k zonesub TXT").is_err());
        assert!(UpdateRule::parse("grant k name").is_err());
        assert!(UpdateRule::parse("grant k krb5-self . A").is_err());
        assert!(UpdateRule::parse("grant k wildcard dyn.example.com A").is_err());
        assert!(UpdateRule::parse("grant k zonesub NOTATYPE").is_err());
    }

    #[test]
    fn map_form() {
        let r: UpdateRule =
            serde_norway::from_str("{ grant: certbot-key, match: name, name: _acme-challenge.example.com, types: [txt] }").unwrap();
        assert!(r.grant && r.types == vec!["TXT"]);
        assert!(serde_norway::from_str::<UpdateRule>("{ match: zonesub }").is_err());
        let v: Vec<UpdateRule> = serde_norway::from_str("- \"grant k zonesub TXT\"\n- { deny: '*', match: zonesub }\n").unwrap();
        assert_eq!(v.len(), 2);
    }
}
