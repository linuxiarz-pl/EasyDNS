//! Aggressive use of DNSSEC-validated cache (RFC 8198).
//!
//! NSEC and NSEC3 records from **validated** negative answers are kept per zone together
//! with the zone's signed SOA. A later query for a name they prove absent (NXDOMAIN, or
//! NODATA for the type) is answered from them without asking the authoritative servers -
//! which also takes the load of random-subdomain floods off the authorities. The proof is
//! checked again with the same code that validates answers; nothing is synthesised beyond
//! the records' TTLs. NSEC3 opt-out spans are never used (RFC 8198 section 5.2) and wildcard
//! expansions are not synthesised (the zone is asked).
use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use dns_core::answer::{Answer, Security, Source};
use dns_core::dnssec::{Denial, check_nsec, check_nsec3};
use dns_core::proto::op::ResponseCode;
use dns_core::proto::rr::{Name, RData, Record, RecordType};

/// Zones remembered (memory bound) and denial records per zone.
const MAX_ZONES: usize = 10_000;
const MAX_PER_ZONE: usize = 2_000;

#[derive(Default)]
struct ZoneProofs {
    soa: Vec<Record>,
    soa_until: Option<Instant>,
    /// NSEC by owner (canonical order), with their RRSIGs.
    nsec: BTreeMap<Name, (Vec<Record>, Instant)>,
    /// NSEC3 by hash label (lowercase base32hex, i.e. hash order), with their RRSIGs.
    nsec3: BTreeMap<String, (Vec<Record>, Instant)>,
    /// Hash parameters of the stored NSEC3 chain (salt, iterations).
    nsec3_params: Option<(Vec<u8>, u16)>,
}

#[derive(Default)]
pub struct AggressiveCache {
    zones: Mutex<HashMap<Name, ZoneProofs>>,
    pub answers: AtomicU64,
}

fn ttl_of(recs: &[Record]) -> u32 {
    recs.iter().map(|r| r.ttl).min().unwrap_or(0)
}

fn with_sigs(all: &[Record], owner: &Name, t: RecordType) -> Vec<Record> {
    all.iter()
        .filter(|r| {
            r.name.eq_ignore_root(owner) && (r.record_type() == t || dns_core::dnssec::rrsig_info(r).is_some_and(|(_, ct, _)| ct == t))
        })
        .cloned()
        .collect()
}

impl AggressiveCache {
    /// Remember the denial records of a validated (secure) negative answer.
    pub fn learn(&self, a: &Answer) {
        if a.security != Security::Secure
            || !(a.rcode == ResponseCode::NXDomain || (a.rcode == ResponseCode::NoError && a.answers.is_empty()))
        {
            return;
        }
        let Some(soa) = a.authority.iter().find(|r| r.record_type() == RecordType::SOA) else { return };
        let zone = soa.name.to_lowercase();
        let now = Instant::now();
        let soa_set = with_sigs(&a.authority, &soa.name, RecordType::SOA);
        let soa_min = match &soa.data {
            RData::SOA(s) => s.minimum.min(soa.ttl),
            _ => soa.ttl,
        };
        let mut z = self.zones.lock().unwrap_or_else(|e| e.into_inner());
        if z.len() >= MAX_ZONES && !z.contains_key(&zone) {
            z.retain(|_, p| p.soa_until.is_some_and(|t| t > now));
            if z.len() >= MAX_ZONES {
                return;
            }
        }
        let p = z.entry(zone.clone()).or_default();
        p.soa = soa_set;
        p.soa_until = Some(now + Duration::from_secs(u64::from(soa_min)));
        for r in a.authority.iter().filter(|r| matches!(r.record_type(), RecordType::NSEC | RecordType::NSEC3)) {
            if !zone.zone_of(&r.name) {
                continue;
            }
            // only what validation has checked: records signed by this zone
            let set = with_sigs(&a.authority, &r.name, r.record_type());
            if !set.iter().filter_map(dns_core::dnssec::rrsig_info).any(|(s, _, _)| s.eq_ignore_root(&zone)) {
                continue;
            }
            // RFC 8198 section 5.4: TTL = min(record TTL, SOA minimum)
            let until = now + Duration::from_secs(u64::from(ttl_of(&set).min(soa_min)));
            let owner = r.name.to_lowercase();
            if r.record_type() == RecordType::NSEC {
                if p.nsec.len() >= MAX_PER_ZONE {
                    p.nsec.retain(|_, (_, t)| *t > now);
                }
                if p.nsec.len() < MAX_PER_ZONE {
                    p.nsec.insert(owner, (set, until));
                }
            } else {
                // opt-out NSEC3 cannot prove non-existence of unsigned delegations
                let RData::DNSSEC(dns_core::proto::dnssec::rdata::DNSSECRData::NSEC3(n)) = &r.data else { continue };
                if n.opt_out() {
                    continue;
                }
                let params = (n.salt().to_vec(), n.iterations());
                if p.nsec3_params.as_ref().is_some_and(|q| *q != params) {
                    // the zone changed its chain parameters: start over
                    p.nsec3.clear();
                }
                p.nsec3_params = Some(params);
                let Some(label) = r.name.iter().next().map(|l| String::from_utf8_lossy(l).to_ascii_lowercase()) else { continue };
                if p.nsec3.len() >= MAX_PER_ZONE {
                    p.nsec3.retain(|_, (_, t)| *t > now);
                }
                if p.nsec3.len() < MAX_PER_ZONE {
                    p.nsec3.insert(label, (set, until));
                }
            }
        }
    }

    /// Answer `qname`/`qtype` from remembered proofs, if they prove it does not exist.
    pub fn synthesize(&self, qname: &Name, qtype: RecordType) -> Option<Answer> {
        if qtype == RecordType::DS {
            return None; // DS lives in the parent; keep the normal path
        }
        let now = Instant::now();
        let z = self.zones.lock().unwrap_or_else(|e| e.into_inner());
        // closest enclosing zone we have proofs for
        let mut cur = qname.to_lowercase();
        let (zone, p) = loop {
            if let Some(p) = z.get(&cur) {
                break (cur.clone(), p);
            }
            if cur.is_root() {
                return None;
            }
            cur = cur.base_name();
        };
        let soa_left = p.soa_until?.checked_duration_since(now)?.as_secs() as u32;
        if soa_left == 0 {
            return None;
        }
        let q = qname.to_lowercase();
        let mut proof: Vec<Record> = Vec::new();
        let mut left = soa_left;
        let denial = if !p.nsec.is_empty() {
            // predecessor of the name, and of the wildcard at every possible encloser
            let mut pick = |n: &Name| {
                let found = p.nsec.range(..=n.clone()).next_back().or_else(|| p.nsec.iter().next_back());
                if let Some((_, (set, until))) = found.filter(|(_, (_, t))| *t > now) {
                    if !proof.iter().any(|x| x.name == set[0].name) {
                        left = left.min(until.saturating_duration_since(now).as_secs() as u32);
                        proof.extend(set.iter().cloned());
                    }
                }
            };
            pick(&q);
            let mut anc = q.base_name();
            while zone.zone_of(&anc) {
                if let Ok(w) = Name::from_ascii("*").and_then(|w| w.append_domain(&anc)) {
                    pick(&w);
                }
                if anc.num_labels() <= zone.num_labels() {
                    break;
                }
                anc = anc.base_name();
            }
            check_nsec(&proof, qname, qtype, &zone)
        } else {
            // only the records matching or covering the hashes a proof can need: every
            // name from the zone apex down to the qname, and the wildcard below each
            let (salt, iterations) = p.nsec3_params.clone()?;
            let mut picked: Vec<&String> = Vec::new();
            let mut pick = |n: &Name| {
                let Some(h) = dns_core::dnssec::nsec3_hash(n, &salt, iterations) else { return };
                let found = p.nsec3.range(..=h).next_back().or_else(|| p.nsec3.iter().next_back());
                if let Some((k, (set, until))) = found.filter(|(_, (_, t))| *t > now) {
                    if !picked.contains(&k) {
                        picked.push(k);
                        left = left.min(until.saturating_duration_since(now).as_secs() as u32);
                        proof.extend(set.iter().cloned());
                    }
                }
            };
            let mut n = q.clone();
            loop {
                pick(&n);
                if let Ok(w) = Name::from_ascii("*").and_then(|w| w.append_domain(&n)) {
                    pick(&w);
                }
                if n.num_labels() <= zone.num_labels() || n.is_root() {
                    break;
                }
                n = n.base_name();
            }
            check_nsec3(&proof, qname, qtype, &zone)
        };
        let rcode = match denial {
            Denial::NxDomain => ResponseCode::NXDomain,
            Denial::NoData => ResponseCode::NoError,
            _ => return None,
        };
        if left == 0 {
            return None;
        }
        let mut a = Answer::new(rcode, Source::Cache);
        a.authority = p
            .soa
            .iter()
            .chain(proof.iter())
            .cloned()
            .map(|mut r| {
                r.ttl = r.ttl.min(left);
                r
            })
            .collect();
        a.security = Security::Secure;
        a.ede = Some(dns_core::ede::Ede::new(dns_core::ede::SYNTHESIZED, ""));
        a.note = Some("synthesised from cached NSEC/NSEC3 (RFC 8198)".into());
        self.answers.fetch_add(1, Ordering::Relaxed);
        Some(a)
    }
}
