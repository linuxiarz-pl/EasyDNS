//! RFC 2136 dynamic updates for primary zones.
//!
//! Authorisation models (see `ZoneConfig::update_*`), chosen per zone:
//! * `update_policy` - every updated record must be granted by a rule for the signing key;
//! * `update_keys` - a valid TSIG by one of these keys may change the whole zone;
//! * only `update_acl` - unsigned updates from listed addresses (BIND `allow-update { IPs; }`).
//!
//! `update_acl` also restricts sources in the first two models when set. Every accepted
//! or refused update is logged for the audit trail by the caller.
use std::collections::HashSet;

use dns_core::proto::op::{Message, ResponseCode};
use dns_core::proto::rr::{DNSClass, LowerName, Name, RData, Record, RecordType};

use dns_config::update_policy::{UpdateMatch, UpdateRule};

use crate::store::{ZoneEntry, ZoneKind};
use crate::zone::Zone;

/// Outcome for the audit log.
#[derive(Debug, Clone)]
pub struct UpdateOutcome {
    pub rcode: ResponseCode,
    pub new_serial: Option<u32>,
    pub added: usize,
    pub removed: usize,
    pub reason: String,
}

fn fail(rcode: ResponseCode, reason: impl Into<String>) -> UpdateOutcome {
    UpdateOutcome { rcode, new_serial: None, added: 0, removed: 0, reason: reason.into() }
}

fn same_rdata(a: &RData, b: &RData) -> bool {
    // Domain names have case-insensitive equality in the parsed RDATA types.
    // Textual rendering is not a valid equality test for binary or TXT data:
    // TXT "Admin" and "admin" MUST remain distinct (RFC 2136).
    a == b
}

/// Check RFC 2136 section 3.2 prerequisites against `zone`.
fn check_prereqs(zone: &Zone, prereqs: &[Record]) -> Result<(), UpdateOutcome> {
    // value-dependent RRset prerequisites are grouped per (name, type)
    let mut value_sets: Vec<(LowerName, RecordType, Vec<RData>)> = Vec::new();
    for r in prereqs {
        let lname = LowerName::new(&r.name);
        if !zone.origin_lower().zone_of(&lname) {
            return Err(fail(ResponseCode::NotZone, format!("prerequisite {} outside zone", r.name)));
        }
        if r.ttl != 0 {
            return Err(fail(ResponseCode::FormErr, "prerequisite TTL must be 0"));
        }
        let rtype = r.record_type();
        match r.dns_class {
            DNSClass::ANY => {
                if rtype == RecordType::ANY {
                    if !zone.name_exists(&lname) {
                        return Err(fail(ResponseCode::NXDomain, format!("{} is not in use", r.name)));
                    }
                } else if zone.rrset(&lname, rtype).is_none_or(|s| s.records.is_empty()) {
                    return Err(fail(ResponseCode::NXRRSet, format!("{} {rtype} does not exist", r.name)));
                }
            }
            DNSClass::NONE => {
                if rtype == RecordType::ANY {
                    if zone.name_exists(&lname) {
                        return Err(fail(ResponseCode::YXDomain, format!("{} is in use", r.name)));
                    }
                } else if zone.rrset(&lname, rtype).is_some_and(|s| !s.records.is_empty()) {
                    return Err(fail(ResponseCode::YXRRSet, format!("{} {rtype} exists", r.name)));
                }
            }
            DNSClass::IN => match value_sets.iter_mut().find(|(n, t, _)| *n == lname && *t == rtype) {
                Some((_, _, v)) => v.push(r.data.clone()),
                None => value_sets.push((lname, rtype, vec![r.data.clone()])),
            },
            _ => return Err(fail(ResponseCode::FormErr, "bad prerequisite class")),
        }
    }
    for (name, rtype, want) in value_sets {
        let have: Vec<RData> = zone.rrset(&name, rtype).map(|s| s.records.iter().map(|r| r.data.clone()).collect()).unwrap_or_default();
        // Prerequisites describe an RRset, not a list/multiset. Match both
        // directions; duplicate prerequisite RRs neither add nor erase values.
        let ok = want.iter().all(|w| have.iter().any(|h| same_rdata(h, w))) && have.iter().all(|h| want.iter().any(|w| same_rdata(h, w)));
        if !ok {
            return Err(fail(ResponseCode::NXRRSet, format!("{name} {rtype} does not match")));
        }
    }
    Ok(())
}

/// Translate the update section into (removed, added) record lists (RFC 2136 section 3.4).
fn plan(zone: &Zone, updates: &[Record]) -> Result<(Vec<Record>, Vec<Record>), UpdateOutcome> {
    let apex = zone.origin_lower().clone();
    let mut removed: Vec<Record> = Vec::new();
    let mut added: Vec<Record> = Vec::new();
    let mut removed_keys: HashSet<(LowerName, RecordType, String)> = HashSet::new();
    let mut remove = |r: &Record, removed: &mut Vec<Record>| {
        let k = (LowerName::new(&r.name), r.record_type(), r.data.to_string());
        if removed_keys.insert(k) {
            removed.push(r.clone());
        }
    };
    for u in updates {
        let lname = LowerName::new(&u.name);
        if !zone.origin_lower().zone_of(&lname) {
            return Err(fail(ResponseCode::NotZone, format!("update {} outside zone", u.name)));
        }
        let rtype = u.record_type();
        if matches!(rtype, RecordType::AXFR | RecordType::IXFR | RecordType::OPT | RecordType::TSIG) {
            return Err(fail(ResponseCode::FormErr, format!("type {rtype} not allowed in updates")));
        }
        match u.dns_class {
            DNSClass::IN => {
                if rtype == RecordType::SOA {
                    // SOA changes are managed by the serial strategy; ignore (RFC 2136 section 3.4.2.2 allows).
                    continue;
                }
                added.push(u.clone());
            }
            DNSClass::ANY => {
                if u.ttl != 0 || !matches!(u.data, RData::Update0(_)) {
                    return Err(fail(ResponseCode::FormErr, "delete with ANY class must have TTL 0 and no RDATA"));
                }
                if rtype == RecordType::ANY {
                    for t in zone.rr_types_at(&lname) {
                        if t == RecordType::SOA || dns_core::dnssec::is_dnssec_type(t) || (lname == apex && t == RecordType::NS) {
                            continue;
                        }
                        if let Some(s) = zone.rrset(&lname, t) {
                            for r in &s.records {
                                remove(r, &mut removed);
                            }
                        }
                    }
                } else {
                    if lname == apex && matches!(rtype, RecordType::SOA | RecordType::NS) {
                        continue;
                    }
                    if let Some(s) = zone.rrset(&lname, rtype) {
                        for r in &s.records {
                            remove(r, &mut removed);
                        }
                    }
                }
            }
            DNSClass::NONE => {
                if u.ttl != 0 {
                    return Err(fail(ResponseCode::FormErr, "delete with NONE class must have TTL 0"));
                }
                if rtype == RecordType::SOA {
                    continue;
                }
                if let Some(s) = zone.rrset(&lname, rtype) {
                    let apex_ns_last = lname == apex && rtype == RecordType::NS && s.records.len() <= 1;
                    if apex_ns_last {
                        continue;
                    }
                    for r in s.records.iter().filter(|r| same_rdata(&r.data, &u.data)) {
                        remove(r, &mut removed);
                    }
                }
            }
            _ => return Err(fail(ResponseCode::FormErr, "bad update class")),
        }
    }
    Ok((removed, added))
}

/// Record types a rule without a type list does not cover (as in BIND).
const DEFAULT_EXCLUDED: &[RecordType] = &[RecordType::SOA, RecordType::NS, RecordType::RRSIG, RecordType::NSEC, RecordType::NSEC3];

#[derive(Debug, Clone)]
enum Types {
    Default,
    Any,
    List(Vec<RecordType>),
}

/// A compiled `update_policy` rule.
#[derive(Debug, Clone)]
pub struct PolicyRule {
    grant: bool,
    /// None = any valid key (`*`).
    identity: Option<LowerName>,
    matches: UpdateMatch,
    /// For `wildcard`: the base name below the `*` label.
    name: Option<LowerName>,
    types: Types,
}

fn abs_name(s: &str) -> Result<LowerName, String> {
    let mut n = Name::from_utf8(s).map_err(|e| format!("{s}: {e}"))?;
    n.set_fqdn(true);
    Ok(LowerName::new(&n))
}

/// Compile configured rules (names are absolute, as in named.conf).
pub fn compile_policy(rules: &[UpdateRule]) -> Result<Vec<PolicyRule>, String> {
    rules
        .iter()
        .map(|r| {
            let identity = if r.identity == "*" { None } else { Some(abs_name(&r.identity)?) };
            let name = match (&r.name, r.matches) {
                (Some(n), UpdateMatch::Wildcard) => Some(abs_name(n.trim_start_matches("*."))?),
                (Some(n), _) => Some(abs_name(n)?),
                (None, _) => None,
            };
            let types = if r.types.is_empty() {
                Types::Default
            } else if r.types.iter().any(|t| t == "ANY") {
                Types::Any
            } else {
                Types::List(
                    r.types
                        .iter()
                        .map(|t| dns_core::names::parse_rtype(t).ok_or_else(|| format!("{t}: unknown record type")))
                        .collect::<Result<_, _>>()?,
                )
            };
            Ok(PolicyRule { grant: r.grant, identity, matches: r.matches, name, types })
        })
        .collect()
}

impl PolicyRule {
    fn applies(&self, signer: &LowerName, owner: &LowerName, rtype: RecordType) -> bool {
        if self.identity.as_ref().is_some_and(|i| i != signer) {
            return false;
        }
        let name_ok = match (self.matches, &self.name) {
            (UpdateMatch::Name, Some(n)) => owner == n,
            (UpdateMatch::Subdomain, Some(n)) => n.zone_of(owner),
            (UpdateMatch::Wildcard, Some(base)) => base.zone_of(owner) && owner != base,
            (UpdateMatch::Zonesub, _) => true, // owner is already checked to be inside the zone
            (UpdateMatch::SelfName, _) => owner == signer,
            (UpdateMatch::Selfsub, _) => signer.zone_of(owner),
            _ => false,
        };
        name_ok
            && match &self.types {
                Types::Any => true,
                // deleting all RRsets at a name needs a rule covering every type
                Types::Default => rtype != RecordType::ANY && !DEFAULT_EXCLUDED.contains(&rtype),
                Types::List(l) => rtype != RecordType::ANY && l.contains(&rtype),
            }
    }
}

/// First matching rule decides; no match = not permitted.
pub fn policy_permits(rules: &[PolicyRule], signer: &LowerName, owner: &LowerName, rtype: RecordType) -> bool {
    rules.iter().find(|r| r.applies(signer, owner, rtype)).is_some_and(|r| r.grant)
}

/// Who is asking: the name of a valid TSIG key (any key known to the server), and whether
/// the source address is in `update_acl`.
#[derive(Debug, Clone, Copy)]
pub struct Requester<'a> {
    pub signer: Option<&'a Name>,
    pub addr_ok: bool,
}

fn authorize(entry: &ZoneEntry, msg: &Message, who: Requester<'_>) -> Result<(), UpdateOutcome> {
    let refuse = |m: String| Err(fail(ResponseCode::Refused, m));
    let acl_set = !entry.update_acl.is_empty();
    if !entry.update_policy.is_empty() {
        let Some(signer) = who.signer else {
            return refuse("update_policy requires a TSIG-signed update".into());
        };
        if acl_set && !who.addr_ok {
            return refuse("client address not in update_acl".into());
        }
        let signer = LowerName::new(signer);
        for r in &msg.authorities {
            let owner = LowerName::new(&r.name);
            if !policy_permits(&entry.update_policy, &signer, &owner, r.record_type()) {
                return refuse(format!("{} {} not permitted for key {} by update_policy", r.name, r.record_type(), Name::from(&signer)));
            }
        }
        return Ok(());
    }
    if !entry.update_keys.is_empty() {
        let key_ok = who.signer.is_some_and(|s| entry.update_keys.iter().any(|k| &k.name == s));
        if !key_ok {
            return refuse("update not signed with an authorised TSIG key".into());
        }
        if acl_set && !who.addr_ok {
            return refuse("client address not in update_acl".into());
        }
        return Ok(());
    }
    if acl_set {
        // IP-only model (BIND allow-update { addresses; })
        return if who.addr_ok { Ok(()) } else { refuse("client address not in update_acl".into()) };
    }
    refuse("dynamic updates are disabled for this zone".into())
}

/// Process an UPDATE message for `entry`.
pub fn apply(entry: &ZoneEntry, msg: &Message, who: Requester<'_>) -> UpdateOutcome {
    if entry.kind != ZoneKind::Primary {
        return fail(ResponseCode::NotImp, "updates are only accepted by the primary");
    }
    if let Err(o) = authorize(entry, msg, who) {
        return o;
    }
    // The prerequisites have to hold for the version that is changed (RFC 2136 section 3.7),
    // so a zone modified in between is checked again.
    for _ in 0..MAX_ATTEMPTS {
        if let Some(o) = attempt(entry, msg) {
            return o;
        }
    }
    fail(ResponseCode::ServFail, "zone keeps changing; try again")
}

const MAX_ATTEMPTS: usize = 10;

/// One try; `None` when somebody else changed the zone meanwhile.
fn attempt(entry: &ZoneEntry, msg: &Message) -> Option<UpdateOutcome> {
    let Some(zone) = entry.editing_view() else {
        return Some(fail(ResponseCode::ServFail, "zone not loaded"));
    };
    if let Err(o) = check_prereqs(&zone, &msg.answers) {
        return Some(o);
    }
    let (removed, added) = match plan(&zone, &msg.authorities) {
        Ok(p) => p,
        Err(o) => return Some(o),
    };
    if removed.is_empty() && added.is_empty() {
        return Some(UpdateOutcome {
            rcode: ResponseCode::NoError,
            new_serial: Some(zone.serial()),
            added: 0,
            removed: 0,
            reason: "no changes".into(),
        });
    }
    Some(match entry.modify_if_serial(zone.serial(), &removed, &added) {
        Ok(None) => return None,
        Ok(Some(serial)) => UpdateOutcome {
            rcode: ResponseCode::NoError,
            new_serial: Some(serial),
            added: added.len(),
            removed: removed.len(),
            reason: "applied".into(),
        },
        Err(e) => fail(ResponseCode::Refused, format!("update rejected: {e}")),
    })
}

/// Helper used by tools and tests: build an UPDATE message for `zone`.
pub fn build_update(zone: &Name, prereqs: Vec<Record>, updates: Vec<Record>) -> Message {
    use dns_core::proto::op::{MessageType, OpCode, Query};
    let mut m = Message::new(rand::random::<u16>(), MessageType::Query, OpCode::Update);
    let mut q = Query::query(zone.clone(), RecordType::SOA);
    q.set_query_class(DNSClass::IN);
    m.add_query(q);
    m.answers = prereqs;
    m.authorities = updates;
    m
}

#[cfg(test)]
mod tests {
    use super::*;
    use dns_core::proto::rr::rdata::{A, TXT};
    use dns_core::zonefile::parse_str;

    fn sample() -> Zone {
        let origin = Name::from_ascii("example.test.").unwrap();
        let text = "$TTL 300\n@ IN SOA ns admin 1 3600 600 86400 300\n@ IN NS ns\nns IN A 192.0.2.1\naddr IN A 192.0.2.10\naddr IN A 192.0.2.20\ntxt IN TXT \"Case\"\n_443._tcp IN TLSA 3 1 1 0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF\n";
        Zone::from_records(&origin, parse_str(text, &origin, None).unwrap()).unwrap()
    }

    #[test]
    fn txt_case_matters_for_prerequisites_and_deletes() {
        let zone = sample();
        let name = Name::from_ascii("txt.example.test.").unwrap();
        let want = Record::from_rdata(name.clone(), 0, RData::TXT(TXT::new(vec!["case".into()])));
        assert_eq!(check_prereqs(&zone, &[want.clone()]).unwrap_err().rcode, ResponseCode::NXRRSet);
        let mut del = want;
        del.dns_class = DNSClass::NONE;
        assert!(plan(&zone, &[del]).unwrap().0.is_empty());
        let exact = Record::from_rdata(name, 0, RData::TXT(TXT::new(vec!["Case".into()])));
        assert!(check_prereqs(&zone, std::slice::from_ref(&exact)).is_ok());
        let mut del = exact;
        del.dns_class = DNSClass::NONE;
        assert_eq!(plan(&zone, &[del]).unwrap().0.len(), 1);
    }

    #[test]
    fn rrset_prerequisites_ignore_duplicate_question_records() {
        let zone = sample();
        let owner = Name::from_ascii("addr.example.test.").unwrap();
        let a = Record::from_rdata(owner.clone(), 0, RData::A(A::new(192, 0, 2, 10)));
        let b = Record::from_rdata(owner, 0, RData::A(A::new(192, 0, 2, 20)));
        assert!(check_prereqs(&zone, &[a.clone(), b.clone()]).is_ok());
        assert!(check_prereqs(&zone, &[a.clone(), a.clone(), b]).is_ok());
        assert_eq!(check_prereqs(&zone, &[a.clone(), a]).unwrap_err().rcode, ResponseCode::NXRRSet);
    }

    #[test]
    fn any_any_deletes_uncommon_types() {
        let zone = sample();
        let name = Name::from_ascii("_443._tcp.example.test.").unwrap();
        let mut del = Record::update0(name, 0, RecordType::ANY);
        del.dns_class = DNSClass::ANY;
        let (removed, added) = plan(&zone, &[del]).unwrap();
        assert!(added.is_empty());
        assert!(removed.iter().any(|r| r.record_type() == RecordType::TLSA));
    }
}
