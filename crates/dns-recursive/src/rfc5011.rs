//! Automated updates of DNSSEC trust anchors (RFC 5011).
//!
//! The resolver periodically fetches the DNSKEY RRset of every zone with a key anchor
//! (normally the root). The set is accepted only when it is signed by a key that is
//! already trusted. Then, per key with the SEP flag:
//!
//! * a new key becomes **AddPend** and is trusted only after it has been seen
//!   continuously for the add hold-down time (30 days) - a stolen key published for a
//!   short time never becomes an anchor;
//! * a key with the REVOKE bit that signs the RRset itself becomes **Revoked** and is no
//!   longer trusted (dropped after the remove hold-down, 30 days);
//! * a trusted key that disappears becomes **Missing** and stays trusted (it may come back).
//!
//! An AddPend key that disappears is forgotten. The state is persisted (JSON) by the caller.
use std::collections::BTreeMap;

use data_encoding::BASE64;
use dns_core::dnssec::{dnskey_of, verify_rrset};
use dns_core::proto::dnssec::PublicKey;
use dns_core::proto::dnssec::Verifier as _;
use dns_core::proto::dnssec::rdata::DNSKEY;
use dns_core::proto::rr::{Name, Record, RecordType};
use serde::{Deserialize, Serialize};

/// RFC 5011 section 2.4.1: add hold-down.
pub const ADD_HOLD_DOWN: u64 = 30 * 86_400;
/// RFC 5011 section 2.4.2: remove hold-down.
pub const REMOVE_HOLD_DOWN: u64 = 30 * 86_400;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyState {
    AddPend,
    Valid,
    Missing,
    Revoked,
}

/// One managed key (public key material without the REVOKE bit identifies it).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedKey {
    pub algorithm: u8,
    pub public_key: String,
    /// Key tag without the REVOKE bit.
    pub tag: u16,
    pub state: KeyState,
    pub first_seen: u64,
    pub last_seen: u64,
    /// AddPend: trusted from this time. Revoked: dropped at this time.
    pub until: Option<u64>,
}

/// All managed zones.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedKeys {
    pub zones: BTreeMap<String, Vec<ManagedKey>>,
    /// Last successful refresh per zone (unix seconds).
    #[serde(default)]
    pub refreshed: BTreeMap<String, u64>,
}

fn id(k: &DNSKEY) -> (u8, String) {
    (u8::from(k.algorithm()), BASE64.encode(k.public_key().public_bytes()))
}

fn unrevoked(k: &DNSKEY) -> DNSKEY {
    DNSKEY::new(k.zone_key(), k.secure_entry_point(), false, k.public_key().clone())
}

fn zone_key(z: &Name) -> String {
    z.to_lowercase().to_ascii()
}

impl ManagedKey {
    fn to_dnskey(&self) -> Option<DNSKEY> {
        let alg = dns_core::proto::dnssec::Algorithm::from_u8(self.algorithm);
        let bytes = BASE64.decode(self.public_key.as_bytes()).ok()?;
        let pk = dns_core::proto::dnssec::PublicKeyBuf::new(bytes, alg);
        Some(DNSKEY::new(true, true, false, pk))
    }
    fn trusted(&self) -> bool {
        matches!(self.state, KeyState::Valid | KeyState::Missing)
    }
}

impl ManagedKeys {
    /// Start tracking `zone` with these keys as trusted (configured or built-in anchors).
    /// Zones already tracked are left as they are.
    pub fn seed(&mut self, zone: &Name, keys: &[DNSKEY], now: u64) {
        let z = zone_key(zone);
        if self.zones.contains_key(&z) || keys.is_empty() {
            return;
        }
        let v = keys
            .iter()
            .map(|k| {
                let (algorithm, public_key) = id(k);
                ManagedKey {
                    algorithm,
                    public_key,
                    tag: unrevoked(k).calculate_key_tag().unwrap_or(0),
                    state: KeyState::Valid,
                    first_seen: now,
                    last_seen: now,
                    until: None,
                }
            })
            .collect();
        self.zones.insert(z, v);
    }

    /// Keys currently trusted for `zone` (Valid and Missing).
    pub fn trusted(&self, zone: &Name) -> Vec<DNSKEY> {
        self.zones
            .get(&zone_key(zone))
            .map(|v| v.iter().filter(|k| k.trusted()).filter_map(ManagedKey::to_dnskey).collect())
            .unwrap_or_default()
    }

    pub fn zones(&self) -> Vec<Name> {
        self.zones.keys().filter_map(|z| Name::from_ascii(z).ok()).collect()
    }

    /// Process a fetched DNSKEY RRset (with RRSIGs). Returns log lines for state changes,
    /// or an error when the set is not signed by a trusted key (nothing is changed then).
    pub fn refresh(&mut self, zone: &Name, answer: &[Record], now: u64) -> Result<Vec<String>, String> {
        let z = zone_key(zone);
        let Some(list) = self.zones.get(&z) else { return Err(format!("{zone} is not a managed zone")) };
        let set: Vec<Record> =
            answer.iter().filter(|r| r.record_type() == RecordType::DNSKEY && r.name.eq_ignore_root_case(zone)).cloned().collect();
        let sigs: Vec<Record> = answer.iter().filter(|r| r.record_type() == RecordType::RRSIG).cloned().collect();
        let now32 = now as u32;
        let trusted: Vec<DNSKEY> = list.iter().filter(|k| k.trusted()).filter_map(ManagedKey::to_dnskey).collect();
        verify_rrset(zone, &set, &sigs, &trusted, zone, now32)
            .map_err(|e| format!("DNSKEY RRset of {zone} not signed by a trusted key: {e}"))?;
        let mut list = list.clone();
        let mut log = Vec::new();
        let keys: Vec<DNSKEY> = set.iter().filter_map(dnskey_of).filter(|k| k.secure_entry_point()).cloned().collect();
        let mut seen = vec![false; list.len()];
        for k in &keys {
            let (alg, pk) = id(k);
            let pos = list.iter().position(|m| m.algorithm == alg && m.public_key == pk);
            if k.revoke() {
                // RFC 5011 section 2.1: a revoked key must sign the RRset itself
                if dns_core::dnssec::verify_rrset_revoked(zone, &set, &sigs, std::slice::from_ref(k), zone, now32).is_err() {
                    continue;
                }
                if let Some(i) = pos {
                    seen[i] = true;
                    let m = &mut list[i];
                    if m.state != KeyState::Revoked {
                        m.state = KeyState::Revoked;
                        m.until = Some(now + REMOVE_HOLD_DOWN);
                        log.push(format!("key {} revoked; no longer trusted", m.tag));
                    }
                    m.last_seen = now;
                }
                continue;
            }
            match pos {
                Some(i) => {
                    seen[i] = true;
                    let m = &mut list[i];
                    m.last_seen = now;
                    match m.state {
                        KeyState::AddPend if m.until.is_some_and(|u| now >= u) => {
                            m.state = KeyState::Valid;
                            m.until = None;
                            log.push(format!("key {} completed the add hold-down; now trusted", m.tag));
                        }
                        KeyState::Missing => {
                            m.state = KeyState::Valid;
                            log.push(format!("key {} is back", m.tag));
                        }
                        _ => {}
                    }
                }
                None => {
                    let tag = k.calculate_key_tag().unwrap_or(0);
                    list.push(ManagedKey {
                        algorithm: alg,
                        public_key: pk,
                        tag,
                        state: KeyState::AddPend,
                        first_seen: now,
                        last_seen: now,
                        until: Some(now + ADD_HOLD_DOWN),
                    });
                    seen.push(true);
                    log.push(format!("new key {tag} seen; trusted after the add hold-down ({} days)", ADD_HOLD_DOWN / 86_400));
                }
            }
        }
        let mut out = Vec::with_capacity(list.len());
        for (m, s) in list.into_iter().zip(seen) {
            match (m.state, s) {
                (KeyState::AddPend, false) => log.push(format!("pending key {} disappeared; forgotten", m.tag)),
                (KeyState::Valid, false) => {
                    log.push(format!("trusted key {} missing from the DNSKEY RRset (still trusted)", m.tag));
                    out.push(ManagedKey { state: KeyState::Missing, ..m });
                }
                (KeyState::Revoked, _) if m.until.is_some_and(|u| now >= u) => log.push(format!("revoked key {} removed", m.tag)),
                _ => out.push(m),
            }
        }
        if !out.iter().any(ManagedKey::trusted) {
            return Err(format!("{zone}: the update would leave no trusted key; ignored"));
        }
        self.zones.insert(z.clone(), out);
        self.refreshed.insert(z, now);
        Ok(log)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use dns_core::dnssec::{KeyAlgorithm, ZoneKey};

    fn key() -> ZoneKey {
        ZoneKey::generate(KeyAlgorithm::Ed25519, true).unwrap().1
    }

    /// A key plus a revoked copy of it (same private key).
    fn key_with_revoked() -> (ZoneKey, ZoneKey) {
        let (pk, k) = ZoneKey::generate(KeyAlgorithm::Ed25519, true).unwrap();
        let mut r = ZoneKey::from_pkcs8(KeyAlgorithm::Ed25519, &pk, true).unwrap();
        r.revoke().unwrap();
        (k, r)
    }

    /// DNSKEY RRset of `keys` signed by `signers` (indices).
    fn rrset(zone: &Name, keys: &[&ZoneKey], signers: &[&ZoneKey], now: u32) -> Vec<Record> {
        let set: Vec<Record> = keys.iter().map(|k| k.dnskey_record(zone, 172_800)).collect();
        let mut out = set.clone();
        for s in signers {
            out.push(s.sign(zone, &set, now - 3600, now + 86_400).unwrap());
        }
        out
    }

    #[test]
    fn add_hold_down_revocation_and_missing() {
        let root = Name::root();
        let ((a, a_rev), b) = (key_with_revoked(), key());
        let mut m = ManagedKeys::default();
        let t0 = 1_800_000_000u64;
        m.seed(&root, std::slice::from_ref(&a.dnskey), t0);
        assert_eq!(m.trusted(&root).len(), 1);

        // B appears, signed by A: AddPend, not trusted yet
        let log = m.refresh(&root, &rrset(&root, &[&a, &b], &[&a], t0 as u32), t0).unwrap();
        assert!(log[0].contains("new key"), "{log:?}");
        assert_eq!(m.trusted(&root).len(), 1);
        // before the hold-down ends nothing changes
        m.refresh(&root, &rrset(&root, &[&a, &b], &[&a], (t0 + 10 * 86_400) as u32), t0 + 10 * 86_400).unwrap();
        assert_eq!(m.trusted(&root).len(), 1);
        // after 30 days B is trusted
        let t1 = t0 + ADD_HOLD_DOWN + 1;
        m.refresh(&root, &rrset(&root, &[&a, &b], &[&a], t1 as u32), t1).unwrap();
        assert_eq!(m.trusted(&root).len(), 2);

        // A is revoked (REVOKE bit, self-signed); the set is also signed by B
        let t2 = t1 + 86_400;
        let log = m.refresh(&root, &rrset(&root, &[&a_rev, &b], &[&a_rev, &b], t2 as u32), t2).unwrap();
        assert!(log.iter().any(|l| l.contains("revoked")), "{log:?}");
        let trusted = m.trusted(&root);
        assert_eq!(trusted.len(), 1);
        assert_eq!(BASE64.encode(trusted[0].public_key().public_bytes()), BASE64.encode(b.dnskey.public_key().public_bytes()));
    }

    #[test]
    fn unsigned_or_attacker_sets_change_nothing() {
        let root = Name::root();
        let ((a, a_rev), evil) = (key_with_revoked(), key());
        let mut m = ManagedKeys::default();
        let t0 = 1_800_000_000u64;
        m.seed(&root, std::slice::from_ref(&a.dnskey), t0);
        let before = m.clone();
        // signed only by an unknown key
        assert!(m.refresh(&root, &rrset(&root, &[&a, &evil], &[&evil], t0 as u32), t0).is_err());
        // a revoke of A forged without A's signature is ignored
        let mut set = rrset(&root, &[&a_rev, &a], &[&a], t0 as u32);
        set.retain(|r| r.record_type() != RecordType::RRSIG || dns_core::dnssec::rrsig_info(r).is_some_and(|(_, _, t)| t == a.tag));
        let _ = m.refresh(&root, &set, t0);
        assert_eq!(m.trusted(&root).len(), 1);
        assert_eq!(before.trusted(&root), m.trusted(&root));
        // a Valid key absent from a set signed by another trusted key becomes Missing but
        // stays trusted
        let b = key();
        m.seed(&Name::from_ascii("example.").unwrap(), &[a.dnskey.clone(), b.dnskey.clone()], t0);
        let ex = Name::from_ascii("example.").unwrap();
        m.refresh(&ex, &rrset(&ex, &[&b], &[&b], t0 as u32), t0).unwrap();
        assert_eq!(m.trusted(&ex).len(), 2);
        assert_eq!(m.zones["example."].iter().filter(|k| k.state == KeyState::Missing).count(), 1);
        // persisted form round-trips
        let j = serde_json::to_string(&m).unwrap();
        assert_eq!(serde_json::from_str::<ManagedKeys>(&j).unwrap(), m);
    }
}
