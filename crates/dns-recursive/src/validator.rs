//! DNSSEC validation (RFC 4035 section 5) for the iterative resolver.
//!
//! The chain of trust is built top-down from the trust anchors (by default the IANA root
//! KSKs 20326 and 38696): DNSKEY(root) -> DS(child) signed by parent -> DNSKEY(child)
//! matching a DS and self-signed -> RRSIGs over answer RRsets. Missing DS proven by signed
//! NSEC/NSEC3 -> insecure. Anything else that fails -> bogus (SERVFAIL unless CD=1).
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use dns_core::answer::Answer;
use dns_core::dnssec::{Denial, algorithm_supported, check_nsec, check_nsec3, dnskey_of, ds_matches, ds_of, rrsig_info, verify_rrset};
use dns_core::proto::dnssec::rdata::DNSKEY;
use dns_core::proto::dnssec::{PublicKey, TrustAnchors, Verifier};
use dns_core::proto::op::ResponseCode;
use dns_core::proto::rr::{Name, RData, Record, RecordType};

/// Security of the zone a name belongs to.
#[derive(Debug, Clone)]
pub enum KeyState {
    /// The name lies in this signed zone, whose DNSKEYs were validated.
    Secure(Name, Vec<DNSKEY>),
    Insecure,
    Bogus(String),
}

/// A configured trust anchor.
#[derive(Debug, Clone)]
pub enum Anchor {
    Key(DNSKEY),
    Ds(dns_core::proto::dnssec::rdata::DS),
}

pub struct Validator {
    /// Replaceable at run time (RFC 5011 updates).
    anchors: std::sync::RwLock<Vec<(Name, Anchor)>>,
    /// Domains not to validate (RFC 7646), with the Unix time when that ends.
    negative: Vec<(Name, Option<u64>)>,
    cache: Mutex<HashMap<Name, (KeyState, Instant)>>,
}

const KEY_CACHE_TTL: Duration = Duration::from_secs(300);
/// A failure can be a passing one: do not keep a whole zone bogus for minutes.
const BOGUS_CACHE_TTL: Duration = Duration::from_secs(30);
/// NSEC/NSEC3 owners checked per response (a proof needs at most three).
const MAX_DENIAL_OWNERS: usize = 12;

fn now32() -> u32 {
    dns_core::tsig::now() as u32
}

/// The closest negative trust anchor of `name` at `now`.
pub fn excluded_by<'a>(list: &'a [(Name, Option<u64>)], name: &Name, now: u64) -> Option<&'a Name> {
    list.iter().filter(|(n, until)| until.is_none_or(|u| now < u) && n.zone_of(name)).map(|(n, _)| n).max_by_key(|n| n.num_labels())
}

impl Validator {
    /// Built-in IANA root anchors.
    pub fn with_root_anchors() -> Self {
        let ta = TrustAnchors::default();
        let mut anchors = Vec::new();
        let mut i = 0;
        while let Some(pk) = ta.get(i) {
            anchors.push((Name::root(), Anchor::Key(DNSKEY::new(true, true, false, pk.clone()))));
            i += 1;
        }
        Self { anchors: std::sync::RwLock::new(anchors), negative: Vec::new(), cache: Mutex::new(HashMap::new()) }
    }

    /// Anchors from a zone-file formatted file with DS and/or DNSKEY records.
    pub fn from_records(records: &[Record]) -> Result<Self, String> {
        let mut anchors = Vec::new();
        for r in records {
            if let Some(k) = dnskey_of(r) {
                anchors.push((r.name.clone(), Anchor::Key(k.clone())));
            } else if let Some(d) = ds_of(r) {
                anchors.push((r.name.clone(), Anchor::Ds(d.clone())));
            }
        }
        if anchors.is_empty() {
            return Err("trust anchor file contains no DS or DNSKEY records".into());
        }
        Ok(Self { anchors: std::sync::RwLock::new(anchors), negative: Vec::new(), cache: Mutex::new(HashMap::new()) })
    }

    fn anchors(&self) -> std::sync::RwLockReadGuard<'_, Vec<(Name, Anchor)>> {
        self.anchors.read().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn set_negative(&mut self, list: Vec<(Name, Option<u64>)>) {
        self.negative = list;
    }

    /// Is `name` at or below a negative trust anchor? A trust anchor below it wins.
    pub fn is_excluded(&self, name: &Name) -> bool {
        if self.negative.is_empty() {
            return false;
        }
        let Some(n) = excluded_by(&self.negative, name, dns_core::tsig::now()) else { return false };
        self.closest_anchor(name).is_none_or(|a| a.num_labels() <= n.num_labels())
    }

    /// Current anchors (for RFC 5011 seeding and status).
    pub fn anchor_list(&self) -> Vec<(Name, Anchor)> {
        self.anchors().clone()
    }

    /// Replace the DNSKEY anchors of `zone` (DS anchors stay); clears the key cache.
    pub fn set_zone_keys(&self, zone: &Name, keys: Vec<DNSKEY>) {
        if keys.is_empty() {
            return; // never leave a zone without anchors
        }
        let mut a = self.anchors.write().unwrap_or_else(|e| e.into_inner());
        a.retain(|(n, x)| !(n.eq_ignore_root(zone) && matches!(x, Anchor::Key(_))));
        a.extend(keys.into_iter().map(|k| (zone.clone(), Anchor::Key(k))));
        drop(a);
        self.cache.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    pub fn anchor_names(&self) -> Vec<Name> {
        let mut v: Vec<Name> = self.anchors().iter().map(|(n, _)| n.clone()).collect();
        v.dedup();
        v
    }

    pub(crate) fn cached(&self, zone: &Name) -> Option<KeyState> {
        let c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        let ttl = |s: &KeyState| if matches!(s, KeyState::Bogus(_)) { BOGUS_CACHE_TTL } else { KEY_CACHE_TTL };
        c.get(zone).filter(|(s, t)| t.elapsed() < ttl(s)).map(|(s, _)| s.clone())
    }

    pub(crate) fn store(&self, zone: &Name, st: &KeyState) {
        let mut c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if c.len() > 10_000 {
            c.clear();
        }
        c.insert(zone.clone(), (st.clone(), Instant::now()));
    }

    /// Is `zone` a trust anchor point?
    pub fn is_anchor(&self, zone: &Name) -> bool {
        self.anchors().iter().any(|(n, _)| n.eq_ignore_root(zone))
    }

    /// Closest anchor at or above `name`.
    pub fn closest_anchor(&self, name: &Name) -> Option<Name> {
        self.anchors().iter().filter(|(n, _)| n.zone_of(name)).map(|(n, _)| n.clone()).max_by_key(|n| n.num_labels())
    }

    /// Validate a DNSKEY RRset for an anchored zone.
    pub fn validate_anchor_keys(&self, zone: &Name, answer: &[Record]) -> KeyState {
        let keys: Vec<Record> =
            answer.iter().filter(|r| r.record_type() == RecordType::DNSKEY && r.name.eq_ignore_root(zone)).cloned().collect();
        let sigs: Vec<Record> = answer.iter().filter(|r| r.record_type() == RecordType::RRSIG).cloned().collect();
        let dnskeys: Vec<DNSKEY> = keys.iter().filter_map(dnskey_of).cloned().collect();
        let anchors = self.anchors();
        let trusted: Vec<DNSKEY> = dnskeys
            .iter()
            .filter(|k| !k.revoke())
            .filter(|k| {
                anchors.iter().any(|(n, a)| {
                    n.eq_ignore_root(zone)
                        && match a {
                            Anchor::Key(ak) => {
                                ak.public_key().public_bytes() == k.public_key().public_bytes() && ak.algorithm() == k.algorithm()
                            }
                            Anchor::Ds(ds) => ds_matches(ds, zone, k),
                        }
                })
            })
            .cloned()
            .collect();
        if trusted.is_empty() {
            return KeyState::Bogus(format!("no DNSKEY of {zone} matches the trust anchor"));
        }
        match verify_rrset(zone, &keys, &sigs, &trusted, zone, now32()) {
            Ok(_) => KeyState::Secure(zone.clone(), dnskeys),
            Err(e) => KeyState::Bogus(format!("DNSKEY RRset of {zone}: {e}")),
        }
    }

    /// Given the keys of `parent`, the signed zone just above `zone`, and the answer to the
    /// DS query, derive the key state of `zone`. A name that is not a zone cut belongs to
    /// the parent zone and shares its state.
    pub fn child_state(
        &self,
        zone: &Name,
        parent: &Name,
        parent_keys: &[DNSKEY],
        ds_answer: &Answer,
        dnskey_answer: Option<&Answer>,
    ) -> KeyState {
        let ds: Vec<Record> =
            ds_answer.answers.iter().filter(|r| r.record_type() == RecordType::DS && r.name.eq_ignore_root(zone)).cloned().collect();
        let sigs: Vec<Record> =
            ds_answer.answers.iter().chain(ds_answer.authority.iter()).filter(|r| r.record_type() == RecordType::RRSIG).cloned().collect();
        if ds.is_empty() {
            // Need a signed denial from the parent.
            match self.verify_denial(parent, parent_keys, &ds_answer.authority, zone, RecordType::DS) {
                Ok(Denial::InsecureDelegation) => return KeyState::Insecure,
                Ok(Denial::NoData | Denial::NxDomain) => return KeyState::Secure(parent.clone(), parent_keys.to_vec()),
                Ok(Denial::Unproven(e)) | Err(e) => return KeyState::Bogus(format!("missing DS for {zone} not proven: {e}")),
            }
        }
        if let Err(e) = verify_rrset(zone, &ds, &sigs, parent_keys, parent, now32()) {
            return KeyState::Bogus(format!("DS RRset of {zone}: {e}"));
        }
        let ds_rd: Vec<_> =
            ds.iter().filter_map(ds_of).filter(|d| algorithm_supported(d.algorithm()) && d.digest_type().is_supported()).cloned().collect();
        if ds_rd.is_empty() {
            return KeyState::Insecure; // RFC 4035 section 5.2: unsupported algorithms -> insecure
        }
        let Some(ka) = dnskey_answer else { return KeyState::Bogus("no DNSKEY answer".into()) };
        let keys: Vec<Record> =
            ka.answers.iter().filter(|r| r.record_type() == RecordType::DNSKEY && r.name.eq_ignore_root(zone)).cloned().collect();
        let ksigs: Vec<Record> = ka.answers.iter().filter(|r| r.record_type() == RecordType::RRSIG).cloned().collect();
        let dnskeys: Vec<DNSKEY> = keys.iter().filter_map(dnskey_of).cloned().collect();
        let entry: Vec<DNSKEY> = dnskeys.iter().filter(|k| ds_rd.iter().any(|d| ds_matches(d, zone, k))).cloned().collect();
        if entry.is_empty() {
            return KeyState::Bogus(format!("no DNSKEY of {zone} matches its DS"));
        }
        match verify_rrset(zone, &keys, &ksigs, &entry, zone, now32()) {
            Ok(_) => KeyState::Secure(zone.clone(), dnskeys),
            Err(e) => KeyState::Bogus(format!("DNSKEY RRset of {zone}: {e}")),
        }
    }

    /// Verify the signatures of NSEC/NSEC3 records in `authority` and evaluate the denial.
    pub fn verify_denial(
        &self,
        zone: &Name,
        keys: &[DNSKEY],
        authority: &[Record],
        qname: &Name,
        qtype: RecordType,
    ) -> Result<Denial, String> {
        // Proofs of other zones (an earlier hop of a CNAME chain) are not ours to judge;
        // whatever claims to be signed by `zone` has to verify.
        let sigs: Vec<Record> = authority
            .iter()
            .filter(|r| rrsig_info(r).is_some_and(|(s, t, _)| s.eq_ignore_root(zone) && matches!(t, RecordType::NSEC | RecordType::NSEC3)))
            .cloned()
            .collect();
        let mut verified = Vec::new();
        let mut owners: Vec<(Name, RecordType)> = Vec::new();
        for (o, t) in sigs.iter().filter_map(|r| rrsig_info(r).map(|(_, t, _)| (&r.name, t))) {
            if owners.iter().any(|(n, x)| *x == t && n.eq_ignore_root(o)) {
                continue;
            }
            if owners.len() == MAX_DENIAL_OWNERS {
                return Err("too many NSEC/NSEC3 records in the response".into());
            }
            owners.push((o.clone(), t));
            let set: Vec<Record> = authority.iter().filter(|r| r.record_type() == t && r.name.eq_ignore_root(o)).cloned().collect();
            verify_rrset(o, &set, &sigs, keys, zone, now32()).map_err(|e| format!("{o} {t}: {e}"))?;
            verified.extend(set);
        }
        if verified.is_empty() {
            return Err("no signed NSEC/NSEC3 records in the response".into());
        }
        Ok(if verified.iter().any(|r| r.record_type() == RecordType::NSEC) {
            check_nsec(&verified, qname, qtype, zone)
        } else {
            check_nsec3(&verified, qname, qtype, zone)
        })
    }
}

/// Where the answer section leads from `qname`: the data asked for, or the last name of the
/// CNAME chain, for which the response has to be a proof of non-existence.
pub enum End {
    Data,
    Nothing(Name),
}

/// Follow `a` from `qname`.
pub fn end_of(a: &Answer, qname: &Name, qtype: RecordType) -> End {
    let mut cur = qname.clone();
    for _ in 0..=a.answers.len() {
        let mut at = a.answers.iter().filter(|r| r.name.eq_ignore_root(&cur));
        if a.rcode != ResponseCode::NXDomain && at.clone().any(|r| r.record_type() == qtype || qtype == RecordType::ANY) {
            return End::Data;
        }
        match at.find_map(|r| if let RData::CNAME(c) = &r.data { Some(c.0.clone()) } else { None }) {
            Some(t) => cur = t,
            None => break,
        }
    }
    End::Nothing(cur)
}
