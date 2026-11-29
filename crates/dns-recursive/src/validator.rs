//! DNSSEC validation (RFC 4035 section 5) for the iterative resolver.
//!
//! The chain of trust is built top-down from the trust anchors (by default the IANA root
//! KSKs 20326 and 38696): DNSKEY(root) -> DS(child) signed by parent -> DNSKEY(child)
//! matching a DS and self-signed -> RRSIGs over answer RRsets. Missing DS proven by signed
//! NSEC/NSEC3 -> insecure. Anything else that fails -> bogus (SERVFAIL unless CD=1).
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use dns_core::answer::{Answer, Security};
use dns_core::dnssec::{Denial, algorithm_supported, check_nsec, check_nsec3, dnskey_of, ds_matches, ds_of, rrsig_info, verify_rrset};
use dns_core::proto::dnssec::rdata::DNSKEY;
use dns_core::proto::dnssec::{PublicKey, TrustAnchors, Verifier};
use dns_core::proto::op::ResponseCode;
use dns_core::proto::rr::{Name, Record, RecordType};

/// Key state of a zone.
#[derive(Debug, Clone)]
pub enum KeyState {
    Secure(Vec<DNSKEY>),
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
    cache: Mutex<HashMap<Name, (KeyState, Instant)>>,
}

const KEY_CACHE_TTL: Duration = Duration::from_secs(300);

fn now32() -> u32 {
    dns_core::tsig::now() as u32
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
        Self { anchors: std::sync::RwLock::new(anchors), cache: Mutex::new(HashMap::new()) }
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
        Ok(Self { anchors: std::sync::RwLock::new(anchors), cache: Mutex::new(HashMap::new()) })
    }

    fn anchors(&self) -> std::sync::RwLockReadGuard<'_, Vec<(Name, Anchor)>> {
        self.anchors.read().unwrap_or_else(|e| e.into_inner())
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
        a.retain(|(n, x)| !(n.eq_ignore_root_case(zone) && matches!(x, Anchor::Key(_))));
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
        c.get(zone).filter(|(_, t)| t.elapsed() < KEY_CACHE_TTL).map(|(s, _)| s.clone())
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
        self.anchors().iter().any(|(n, _)| n.eq_ignore_root_case(zone))
    }

    /// Closest anchor at or above `name`.
    pub fn closest_anchor(&self, name: &Name) -> Option<Name> {
        self.anchors().iter().filter(|(n, _)| n.zone_of(name)).map(|(n, _)| n.clone()).max_by_key(|n| n.num_labels())
    }

    /// Validate a DNSKEY RRset for an anchored zone.
    pub fn validate_anchor_keys(&self, zone: &Name, answer: &[Record]) -> KeyState {
        let keys: Vec<Record> =
            answer.iter().filter(|r| r.record_type() == RecordType::DNSKEY && r.name.eq_ignore_root_case(zone)).cloned().collect();
        let sigs: Vec<Record> = answer.iter().filter(|r| r.record_type() == RecordType::RRSIG).cloned().collect();
        let dnskeys: Vec<DNSKEY> = keys.iter().filter_map(dnskey_of).cloned().collect();
        let anchors = self.anchors();
        let trusted: Vec<DNSKEY> = dnskeys
            .iter()
            .filter(|k| !k.revoke())
            .filter(|k| {
                anchors.iter().any(|(n, a)| {
                    n.eq_ignore_root_case(zone)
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
            Ok(_) => KeyState::Secure(dnskeys),
            Err(e) => KeyState::Bogus(format!("DNSKEY RRset of {zone}: {e}")),
        }
    }

    /// Given the parent's key state and the DS answer, derive the child's key state.
    pub fn child_state(
        &self,
        zone: &Name,
        parent: &Name,
        parent_keys: &[DNSKEY],
        ds_answer: &Answer,
        dnskey_answer: Option<&Answer>,
    ) -> KeyState {
        let ds: Vec<Record> =
            ds_answer.answers.iter().filter(|r| r.record_type() == RecordType::DS && r.name.eq_ignore_root_case(zone)).cloned().collect();
        let sigs: Vec<Record> =
            ds_answer.answers.iter().chain(ds_answer.authority.iter()).filter(|r| r.record_type() == RecordType::RRSIG).cloned().collect();
        if ds.is_empty() {
            // Need a signed denial from the parent.
            match self.verify_denial(parent, parent_keys, &ds_answer.authority, zone, RecordType::DS) {
                Ok(Denial::InsecureDelegation) | Ok(Denial::NoData) => return KeyState::Insecure,
                Ok(Denial::NxDomain) => return KeyState::Bogus(format!("{zone} does not exist (NXDOMAIN proven)")),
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
            ka.answers.iter().filter(|r| r.record_type() == RecordType::DNSKEY && r.name.eq_ignore_root_case(zone)).cloned().collect();
        let ksigs: Vec<Record> = ka.answers.iter().filter(|r| r.record_type() == RecordType::RRSIG).cloned().collect();
        let dnskeys: Vec<DNSKEY> = keys.iter().filter_map(dnskey_of).cloned().collect();
        let entry: Vec<DNSKEY> = dnskeys.iter().filter(|k| ds_rd.iter().any(|d| ds_matches(d, zone, k))).cloned().collect();
        if entry.is_empty() {
            return KeyState::Bogus(format!("no DNSKEY of {zone} matches its DS"));
        }
        match verify_rrset(zone, &keys, &ksigs, &entry, zone, now32()) {
            Ok(_) => KeyState::Secure(dnskeys),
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
        let sigs: Vec<Record> = authority.iter().filter(|r| r.record_type() == RecordType::RRSIG).cloned().collect();
        let mut verified = Vec::new();
        for t in [RecordType::NSEC, RecordType::NSEC3] {
            let mut owners: Vec<Name> = authority.iter().filter(|r| r.record_type() == t).map(|r| r.name.clone()).collect();
            owners.dedup();
            for o in owners {
                let set: Vec<Record> =
                    authority.iter().filter(|r| r.record_type() == t && r.name.eq_ignore_root_case(&o)).cloned().collect();
                verify_rrset(&o, &set, &sigs, keys, zone, now32()).map_err(|e| format!("{o} {t}: {e}"))?;
                verified.extend(set);
            }
        }
        if verified.is_empty() {
            return Err("no NSEC/NSEC3 records in the response".into());
        }
        Ok(if verified.iter().any(|r| r.record_type() == RecordType::NSEC) {
            check_nsec(&verified, qname, qtype, zone)
        } else {
            check_nsec3(&verified, qname, qtype, zone)
        })
    }

    /// Validate RRsets of a positive answer given a key-state lookup per signer.
    pub fn check_rrsets(answer: &Answer, state_of: &dyn Fn(&Name) -> Option<KeyState>) -> (Security, Option<String>) {
        let sigs: Vec<Record> = answer.answers.iter().filter(|r| r.record_type() == RecordType::RRSIG).cloned().collect();
        let mut groups: Vec<(Name, RecordType, Vec<Record>)> = Vec::new();
        for r in answer.answers.iter().filter(|r| r.record_type() != RecordType::RRSIG) {
            match groups.iter_mut().find(|(n, t, _)| n.eq_ignore_root_case(&r.name) && *t == r.record_type()) {
                Some(g) => g.2.push(r.clone()),
                None => groups.push((r.name.clone(), r.record_type(), vec![r.clone()])),
            }
        }
        let mut result = Security::Secure;
        for (owner, t, set) in &groups {
            let signer = sigs.iter().filter_map(rrsig_info).find(|(_, ct, _)| ct == t).map(|(s, _, _)| s);
            let signer = match signer {
                Some(s) => s,
                None => {
                    // unsigned RRset: fine only if its zone is insecure (caller checked)
                    result = Security::Insecure;
                    continue;
                }
            };
            match state_of(&signer) {
                Some(KeyState::Secure(keys)) => {
                    if let Err(e) = verify_rrset(owner, set, &sigs, &keys, &signer, now32()) {
                        return (Security::Bogus, Some(format!("{owner} {t}: {e}")));
                    }
                }
                Some(KeyState::Insecure) => result = Security::Insecure,
                Some(KeyState::Bogus(e)) => return (Security::Bogus, Some(e)),
                None => return (Security::Indeterminate, Some(format!("no key state for {signer}"))),
            }
        }
        (result, None)
    }
}

/// Is this response negative?
pub fn is_negative(a: &Answer) -> bool {
    a.rcode == ResponseCode::NXDomain
        || (a.rcode == ResponseCode::NoError
            && a.answers.iter().all(|r| matches!(r.record_type(), RecordType::CNAME | RecordType::DNAME | RecordType::RRSIG)))
}
