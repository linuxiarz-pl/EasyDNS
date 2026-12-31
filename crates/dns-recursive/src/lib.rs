//! Iterative recursive resolver.
//!
//! Starts at the closest cached delegation (or the root hints) and follows
//! referrals down to the authoritative servers, without any upstream resolver.
//!
//! Protections:
//! * bailiwick checks: only data within the zone of the queried server is accepted;
//!   glue is only accepted for names inside the delegating zone,
//! * random query IDs and source ports, question matching, mixed-case independent matching,
//! * QNAME minimisation (RFC 9156) with automatic fallback,
//! * per-resolution budgets: total upstream queries, referral depth, CNAME chain,
//!   sub-resolution depth (NS address lookups) and wall-clock deadline,
//! * per-server RTT tracking and back-off of unresponsive / lame servers,
//! * caching of final answers (positive and RFC 2308 negative) and of delegations.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod aggressive;
pub mod hints;
pub mod rfc5011;
pub mod validator;

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use dns_cache::{Cache, Key, Rank};
use dns_core::answer::{Answer, Source};
use dns_core::client::{QueryOptions, query};
use dns_core::proto::op::{Message, ResponseCode};
use dns_core::proto::rr::{LowerName, Name, RData, Record, RecordType};
use serde::Serialize;

/// Resolver settings (derived from `recursion:` config).
#[derive(Debug, Clone)]
pub struct Settings {
    pub max_depth: u32,
    pub max_queries: u32,
    pub max_cname: u32,
    pub query_timeout: Duration,
    pub total_timeout: Duration,
    pub port: u16,
    pub qname_minimization: bool,
    pub ipv6: bool,
    /// Maximum nesting of NS-address sub-resolutions.
    pub max_subqueries_depth: u32,
    /// Request DNSSEC records (DO bit) and validate answers.
    pub dnssec: bool,
    /// RFC 8198: synthesise negative answers from validated NSEC/NSEC3 in the cache.
    pub aggressive_nsec: bool,
}

impl Settings {
    pub fn from_config(c: &dns_config::RecursionConfig) -> Self {
        Self {
            max_depth: c.max_depth,
            max_queries: c.max_queries,
            max_cname: c.max_cname_chain,
            query_timeout: c.query_timeout,
            total_timeout: c.total_timeout,
            port: c.authority_port,
            qname_minimization: c.qname_minimization,
            ipv6: c.use_ipv6_transport,
            max_subqueries_depth: 4,
            dnssec: c.dnssec_validation,
            aggressive_nsec: c.aggressive_nsec,
        }
    }
}

/// One step of an iterative resolution (used by `etrace` and debug logging).
#[derive(Debug, Clone, Serialize)]
pub struct TraceStep {
    pub zone: String,
    pub server: String,
    pub server_name: Option<String>,
    pub qname: String,
    pub qtype: String,
    pub rcode: String,
    pub outcome: String,
    pub elapsed_ms: f64,
    pub depth: u32,
}

struct Ctx {
    queries_left: AtomicU32,
    deadline: Instant,
    trace: Option<Mutex<Vec<TraceStep>>>,
}

impl Ctx {
    fn take_query(&self) -> bool {
        let mut remaining = self.queries_left.load(Ordering::Acquire);
        loop {
            let Some(next) = remaining.checked_sub(1) else {
                return false;
            };
            match self.queries_left.compare_exchange_weak(
                remaining,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => remaining = actual,
            }
        }
    }
    fn expired(&self) -> bool {
        Instant::now() >= self.deadline
    }
    fn trace(&self, s: TraceStep) {
        if let Some(t) = &self.trace {
            t.lock().unwrap_or_else(|e| e.into_inner()).push(s);
        }
    }
}

#[derive(Debug, Clone, Default)]
struct ServerInfo {
    rtt_ms: Option<f64>,
    fails: u32,
    dead_until: Option<Instant>,
}

/// The iterative resolver.
pub struct Resolver {
    settings: Settings,
    roots: Vec<(Name, Vec<IpAddr>)>,
    cache: Arc<Cache>,
    ns: u16,
    servers: Mutex<HashMap<IpAddr, ServerInfo>>,
    pub queries_sent: AtomicU64,
    validator: Option<validator::Validator>,
    /// Validated denial records (RFC 8198).
    pub aggressive: aggressive::AggressiveCache,
}

/// What an authoritative server told us about the current question.
enum Step {
    /// Records that answer (owner == qname, type or CNAME).
    Answer(Message),
    Referral {
        zone: Name,
        ns: Vec<Record>,
        glue: Vec<Record>,
    },
    NxDomain(Message),
    NoData(Message),
    /// Try another server.
    Lame(String),
}

type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

fn rtype_matches(r: &Record, qtype: RecordType) -> bool {
    qtype == RecordType::ANY || r.record_type() == qtype || r.record_type() == RecordType::RRSIG
}

fn ns_names(ns: &[Record]) -> Vec<Name> {
    ns.iter()
        .filter_map(|r| match &r.data {
            RData::NS(n) => Some(n.0.clone()),
            _ => None,
        })
        .collect()
}

impl Resolver {
    pub fn new(settings: Settings, hints: Vec<Record>, cache: Arc<Cache>, cache_namespace: u16) -> Result<Self, String> {
        let roots = hints::root_servers(&hints)?;
        let validator = settings.dnssec.then(validator::Validator::with_root_anchors);
        Ok(Self {
            settings,
            roots,
            cache,
            ns: cache_namespace,
            servers: Mutex::new(HashMap::new()),
            queries_sent: AtomicU64::new(0),
            validator,
            aggressive: aggressive::AggressiveCache::default(),
        })
    }

    /// Replace the trust anchors (from a DS/DNSKEY file).
    pub fn set_trust_anchors(&mut self, records: &[Record]) -> Result<(), String> {
        self.validator = Some(validator::Validator::from_records(records)?);
        Ok(())
    }

    /// Domains whose DNSSEC is not checked, each with the Unix time when that ends. Call
    /// after `set_trust_anchors`.
    pub fn set_negative_trust_anchors(&mut self, list: Vec<(Name, Option<u64>)>) {
        if let Some(v) = &mut self.validator {
            v.set_negative(list);
        }
    }

    /// The DNSSEC validator (when validation is on).
    pub fn validator(&self) -> Option<&validator::Validator> {
        self.validator.as_ref()
    }

    /// Fetch the DNSKEY RRset of `zone` with its RRSIGs, unvalidated (RFC 5011 refresh).
    pub async fn fetch_dnskey(&self, zone: &Name) -> Answer {
        let ctx = self.new_ctx(false);
        self.resolve_inner(zone.clone(), RecordType::DNSKEY, 1, &ctx).await
    }

    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    fn new_ctx(&self, trace: bool) -> Ctx {
        Ctx {
            queries_left: AtomicU32::new(self.settings.max_queries),
            deadline: Instant::now() + self.settings.total_timeout,
            trace: trace.then(|| Mutex::new(Vec::new())),
        }
    }

    /// Resolve `name`/`qtype` iteratively (and validate when DNSSEC is enabled).
    pub async fn resolve(&self, name: &Name, qtype: RecordType) -> Answer {
        let ctx = self.new_ctx(false);
        if self.validator.is_none() {
            return self.resolve_inner(name.clone(), qtype, 0, &ctx).await;
        }
        let key = Key { ns: self.ns, name: LowerName::new(name), rtype: qtype, dnssec: true };
        if let Some(a) = self.cache.get(&key) {
            return a;
        }
        if self.settings.aggressive_nsec
            && let Some(a) = self.aggressive.synthesize(name, qtype)
        {
            self.cache.insert_answer(key, &a);
            return a;
        }
        let mut a = self.resolve_inner(name.clone(), qtype, 0, &ctx).await;
        if a.rcode == ResponseCode::ServFail {
            return a;
        }
        let vctx = self.validation_ctx();
        let (sec, note) = self.validate_answer(name, qtype, &a, &vctx).await;
        a.security = sec;
        if sec == dns_core::answer::Security::Bogus {
            tracing::warn!(qname = %name, qtype = %qtype, reason = note.as_deref().unwrap_or(""), "DNSSEC validation failed (bogus)");
            a.note = note;
            return a; // not cached (Cache::insert_answer refuses bogus data)
        }
        if self.settings.aggressive_nsec {
            self.aggressive.learn(&a);
        }
        self.cache.insert_answer(key, &a);
        a
    }

    /// Whether the cached answer for `name`/`qtype` should be refreshed now (prefetch).
    pub fn prefetch_due(&self, name: &Name, qtype: RecordType) -> bool {
        let key = Key { ns: self.ns, name: LowerName::new(name), rtype: qtype, dnssec: self.validator.is_some() };
        self.cache.prefetch_due(&key)
    }

    /// Resolve again without reading the top-level cache entry and store the fresh
    /// answer (prefetch). On failure the existing entry is left as it is.
    pub async fn refresh(&self, name: &Name, qtype: RecordType) {
        let ctx = self.new_ctx(false);
        let a = self.resolve_chain(name.clone(), qtype, 0, &ctx).await;
        if !matches!(a.rcode, ResponseCode::NoError | ResponseCode::NXDomain) {
            return;
        }
        self.cache.insert_answer(Key { ns: self.ns, name: LowerName::new(name), rtype: qtype, dnssec: false }, &a);
        if self.validator.is_some() {
            let mut a = a;
            let (sec, _) = self.validate_answer(name, qtype, &a, &self.validation_ctx()).await;
            if sec != dns_core::answer::Security::Bogus {
                a.security = sec;
                self.cache.insert_answer(Key { ns: self.ns, name: LowerName::new(name), rtype: qtype, dnssec: true }, &a);
            }
        }
    }

    fn validation_ctx(&self) -> Ctx {
        Ctx {
            queries_left: AtomicU32::new(self.settings.max_queries * 3),
            deadline: Instant::now() + self.settings.total_timeout * 2,
            trace: None,
        }
    }

    /// Validate an answer for `qname`/`qtype` (public entry used by `ednssec`).
    pub async fn validate(&self, qname: &Name, qtype: RecordType, a: &Answer) -> (dns_core::answer::Security, Option<String>) {
        let vctx = self.validation_ctx();
        self.validate_answer(qname, qtype, a, &vctx).await
    }

    /// Key state of a zone (public for diagnostics).
    pub async fn zone_key_state(&self, zone: &Name) -> validator::KeyState {
        let vctx = self.validation_ctx();
        self.key_state(zone.clone(), &vctx, 0).await
    }

    fn key_state<'a>(&'a self, zone: Name, ctx: &'a Ctx, depth: u32) -> BoxFut<'a, validator::KeyState> {
        use validator::KeyState;
        Box::pin(async move {
            let Some(v) = &self.validator else { return KeyState::Insecure };
            if v.is_excluded(&zone) {
                return KeyState::Insecure; // not kept: it has an end
            }
            if let Some(s) = v.cached(&zone) {
                return s;
            }
            if depth > 130 {
                return KeyState::Bogus("chain of trust too deep".into());
            }
            let st = if v.is_anchor(&zone) {
                let ans = self.resolve_inner(zone.clone(), RecordType::DNSKEY, 1, ctx).await;
                if ans.rcode != ResponseCode::NoError {
                    KeyState::Bogus(format!("cannot fetch DNSKEY for anchor {zone}: {}", ans.note.unwrap_or_default()))
                } else {
                    v.validate_anchor_keys(&zone, &ans.answers)
                }
            } else if v.closest_anchor(&zone).is_none() {
                KeyState::Insecure
            } else {
                // From the anchor downwards, one label at a time: which zone a name belongs
                // to is never taken from the response being validated.
                let (parent, keys) = match self.key_state(zone.base_name(), ctx, depth + 1).await {
                    KeyState::Secure(p, k) => (p, k),
                    other => return other, // everything below an unsigned zone is unsigned
                };
                let ds = self.resolve_inner(zone.clone(), RecordType::DS, 1, ctx).await;
                if ds.rcode == ResponseCode::ServFail {
                    KeyState::Bogus(format!("cannot fetch DS for {zone}"))
                } else if ds.answers.iter().any(|r| r.record_type() == RecordType::CNAME && r.name.eq_ignore_root(&zone)) {
                    KeyState::Secure(parent, keys) // an alias is not a zone cut
                } else {
                    let has_ds = ds.answers.iter().any(|r| r.record_type() == RecordType::DS);
                    let dk = if has_ds { Some(self.resolve_inner(zone.clone(), RecordType::DNSKEY, 1, ctx).await) } else { None };
                    v.child_state(&zone, &parent, &keys, &ds, dk.as_ref())
                }
            };
            v.store(&zone, &st);
            st
        })
    }

    /// Validate one RRset. The zone it has to be signed by comes from the chain of trust;
    /// the signer named in an RRSIG only decides where to look first, which saves asking
    /// for a DS at every owner name.
    async fn validate_rrset(
        &self,
        owner: &Name,
        set: &[Record],
        section: &[Record],
        ctx: &Ctx,
    ) -> Result<Option<(Name, Vec<dns_core::proto::dnssec::rdata::DNSKEY>)>, String> {
        use validator::KeyState;
        let Some(rtype) = set.first().map(Record::record_type) else { return Err("empty RRset".into()) };
        let sigs: Vec<Record> = section
            .iter()
            .filter(|r| r.name.eq_ignore_root(owner) && dns_core::dnssec::rrsig_info(r).is_some_and(|(_, t, _)| t == rtype))
            .cloned()
            .collect();
        // DS records belong to the zone above the cut
        let inside = if rtype == RecordType::DS && !owner.is_root() { owner.base_name() } else { owner.clone() };
        let verify = |zone: &Name, keys: &[dns_core::proto::dnssec::rdata::DNSKEY]| {
            dns_core::dnssec::verify_rrset(owner, set, &sigs, keys, zone, dns_core::tsig::now() as u32)
                .map_err(|e| format!("{owner} {rtype}: {e}"))
        };
        let signer = sigs.iter().filter_map(dns_core::dnssec::rrsig_info).map(|(s, _, _)| s).find(|s| s.zone_of(&inside));
        if let Some(signer) = signer {
            match self.key_state(signer.clone(), ctx, 0).await {
                KeyState::Secure(zone, keys) if zone.eq_ignore_root(&signer) && verify(&zone, &keys).is_ok() => {
                    return Ok(Some((zone, keys)));
                }
                _ => {}
            }
        }
        match self.key_state(inside, ctx, 0).await {
            KeyState::Insecure => Ok(None),
            KeyState::Bogus(e) => Err(e),
            KeyState::Secure(zone, _) if sigs.is_empty() => Err(format!("{owner} {rtype} is unsigned in signed zone {zone}")),
            KeyState::Secure(zone, keys) => verify(&zone, &keys).map(|_| Some((zone, keys))),
        }
    }

    async fn validate_answer(
        &self,
        qname: &Name,
        qtype: RecordType,
        a: &Answer,
        ctx: &Ctx,
    ) -> (dns_core::answer::Security, Option<String>) {
        use dns_core::answer::Security;
        use dns_core::dnssec::Denial;
        use validator::KeyState;
        let Some(v) = &self.validator else { return (Security::Indeterminate, None) };
        if v.closest_anchor(qname).is_none() {
            return (Security::Insecure, None);
        }
        let mut sec = Security::Secure;
        // A CNAME synthesised from a DNAME in the same answer is not signed (RFC 6672
        // section 5.3.3): it follows from the DNAME, which is validated below.
        let synthesized = |r: &Record| {
            r.record_type() == RecordType::CNAME
                && a.answers
                    .iter()
                    .filter(|d| d.record_type() == RecordType::DNAME)
                    .any(|d| matches!(dns_core::dname::synthesize(&r.name, d), Ok(Some(s)) if s.data == r.data))
        };
        let mut sets: Vec<Vec<Record>> = Vec::new();
        for r in a.answers.iter().filter(|r| r.record_type() != RecordType::RRSIG && !synthesized(r)) {
            match sets.iter_mut().find(|s| s[0].record_type() == r.record_type() && s[0].name.eq_ignore_root(&r.name)) {
                Some(s) => s.push(r.clone()),
                None => sets.push(vec![r.clone()]),
            }
        }
        for set in &sets {
            let owner = &set[0].name;
            let (zone, keys) = match self.validate_rrset(owner, set, &a.answers, ctx).await {
                Ok(Some(z)) => z,
                Ok(None) => {
                    sec = Security::Insecure;
                    continue;
                }
                Err(e) => return (Security::Bogus, Some(e)),
            };
            // wildcard expansions need a proof that no closer match exists
            let expanded = a.answers.iter().filter(|r| r.name.eq_ignore_root(owner)).any(|r| match &r.data {
                RData::DNSSEC(dns_core::proto::dnssec::rdata::DNSSECRData::RRSIG(sig)) => {
                    sig.input().type_covered == set[0].record_type() && sig.input().num_labels < owner.num_labels()
                }
                _ => false,
            });
            if expanded {
                match v.verify_denial(&zone, &keys, &a.authority, owner, set[0].record_type()) {
                    Ok(Denial::NxDomain) => {}
                    Ok(Denial::Unproven(m)) if m == "wildcard not denied" => {}
                    Ok(Denial::InsecureDelegation) => sec = Security::Insecure, // opt-out span
                    Ok(other) => return (Security::Bogus, Some(format!("wildcard proof for {owner}: {other:?}"))),
                    Err(e) => return (Security::Bogus, Some(format!("wildcard proof for {owner}: {e}"))),
                }
            }
        }
        let last = match validator::end_of(a, qname, qtype) {
            validator::End::Data => return (sec, None),
            validator::End::Nothing(last) => last,
        };
        // Negative answer: a signed SOA and NSEC/NSEC3 proof from the zone of the last name.
        let soa: Vec<Record> = a.authority.iter().filter(|r| r.record_type() == RecordType::SOA).cloned().collect();
        let inside = if qtype == RecordType::DS && !last.is_root() { last.base_name() } else { last.clone() };
        if v.is_excluded(&inside) {
            return (Security::Insecure, None);
        }
        let (zone, keys) = match soa.first().filter(|s| s.name.zone_of(&inside)) {
            Some(s) => match self.validate_rrset(&s.name, &soa, &a.authority, ctx).await {
                Ok(Some((z, k))) if z.eq_ignore_root(&s.name) => (z, k),
                Ok(Some((z, _))) => return (Security::Bogus, Some(format!("negative answer: SOA of {}, but the zone is {z}", s.name))),
                Ok(None) => return (Security::Insecure, None),
                Err(e) => return (Security::Bogus, Some(format!("negative answer SOA: {e}"))),
            },
            None => match self.key_state(inside, ctx, 0).await {
                KeyState::Insecure => return (Security::Insecure, None),
                KeyState::Bogus(e) => return (Security::Bogus, Some(e)),
                KeyState::Secure(zone, _) => return (Security::Bogus, Some(format!("negative answer without the SOA of signed zone {zone}"))),
            },
        };
        let want_nx = a.rcode == ResponseCode::NXDomain;
        match v.verify_denial(&zone, &keys, &a.authority, &last, qtype) {
            Ok(Denial::NxDomain) if want_nx => (sec, None),
            Ok(Denial::NoData) if !want_nx => (sec, None),
            // the proof that a DS is missing is itself secure
            Ok(Denial::InsecureDelegation) if qtype == RecordType::DS && !want_nx => (sec, None),
            // opt-out span, or more NSEC3 iterations than we compute (RFC 9276)
            Ok(Denial::InsecureDelegation) => (Security::Insecure, None),
            Ok(other) => (Security::Bogus, Some(format!("denial of existence does not match: {other:?}"))),
            Err(e) => (Security::Bogus, Some(format!("denial of existence: {e}"))),
        }
    }

    /// Resolve without using the answer cache for the final question and return the trace.
    pub async fn resolve_traced(&self, name: &Name, qtype: RecordType) -> (Answer, Vec<TraceStep>) {
        let ctx = self.new_ctx(true);
        let a = self.resolve_chain(name.clone(), qtype, 0, &ctx).await;
        let steps = ctx.trace.map(|m| m.into_inner().unwrap_or_else(|e| e.into_inner())).unwrap_or_default();
        (a, steps)
    }

    fn resolve_inner<'a>(&'a self, name: Name, qtype: RecordType, depth: u32, ctx: &'a Ctx) -> BoxFut<'a, Answer> {
        Box::pin(async move {
            let key = Key { ns: self.ns, name: LowerName::new(&name), rtype: qtype, dnssec: false };
            if let Some(a) = self.cache.get(&key) {
                return a;
            }
            let a = self.resolve_chain(name, qtype, depth, ctx).await;
            if matches!(a.rcode, ResponseCode::NoError | ResponseCode::NXDomain | ResponseCode::ServFail) {
                self.cache.insert_answer(key, &a);
            }
            a
        })
    }

    /// Follow CNAMEs across zones, accumulating the chain.
    async fn resolve_chain(&self, name: Name, qtype: RecordType, depth: u32, ctx: &Ctx) -> Answer {
        let mut chain: Vec<Record> = Vec::new();
        // proofs for wildcard expansions at earlier hops of the chain
        let mut proofs: Vec<Record> = Vec::new();
        let mut cur = name;
        for _ in 0..=self.settings.max_cname {
            // A cached answer for an intermediate CNAME target can finish the chain.
            if !chain.is_empty() {
                let key = Key { ns: self.ns, name: LowerName::new(&cur), rtype: qtype, dnssec: false };
                if let Some(mut a) = self.cache.get(&key) {
                    chain.append(&mut a.answers);
                    a.answers = chain;
                    add_new(&mut a.authority, proofs);
                    a.source = Source::Recursive;
                    return a;
                }
            }
            let msg = match self.iterate(&cur, qtype, depth, ctx).await {
                Ok(s) => s,
                Err(e) => return Answer::servfail(Source::Recursive, e),
            };
            let rcode = msg.0;
            let m = msg.1;
            // Walk the answer section following CNAMEs from `cur`.
            let mut found_final = false;
            let mut target = cur.clone();
            for _ in 0..=self.settings.max_cname {
                let owned: Vec<&Record> = m.answers.iter().filter(|r| r.name.eq_ignore_root(&target)).collect();
                let finals: Vec<Record> = owned
                    .iter()
                    .filter(|r| match dns_core::dnssec::rrsig_info(r) {
                        Some((_, ct, _)) => qtype == RecordType::ANY || ct == qtype,
                        None => rtype_matches(r, qtype),
                    })
                    .map(|r| (*r).clone())
                    .collect();
                if !finals.is_empty() && (qtype == RecordType::CNAME || finals.iter().any(|r| r.record_type() != RecordType::RRSIG)) {
                    chain.extend(finals);
                    found_final = true;
                    break;
                }
                let mut cname = owned.iter().find_map(|r| match &r.data {
                    RData::CNAME(c) => Some(((*r).clone(), c.0.clone())),
                    _ => None,
                });
                // DNAME above `target` (RFC 6672): keep it (and its signatures) for
                // validation; the CNAME is the server's synthesis or our own.
                if let Some(d) = m
                    .answers
                    .iter()
                    .filter(|r| r.record_type() == RecordType::DNAME)
                    .find(|d| d.name.zone_of(&target) && !d.name.eq_ignore_root(&target))
                {
                    match dns_core::dname::synthesize(&target, d) {
                        Ok(Some(synth)) => {
                            if !chain.iter().any(|r| r.record_type() == RecordType::DNAME && r.name.eq_ignore_root(&d.name)) {
                                chain.push(d.clone());
                                chain.extend(
                                    m.answers
                                        .iter()
                                        .filter(|r| {
                                            r.name.eq_ignore_root(&d.name)
                                                && dns_core::dnssec::rrsig_info(r).is_some_and(|(_, ct, _)| ct == RecordType::DNAME)
                                        })
                                        .cloned(),
                                );
                            }
                            let to = match &synth.data {
                                RData::CNAME(c) => c.0.clone(),
                                _ => target.clone(),
                            };
                            // a server CNAME that disagrees with the DNAME is ignored
                            if cname.as_ref().is_none_or(|(_, t)| !t.eq_ignore_root(&to)) {
                                cname = Some((synth, to));
                            }
                        }
                        Ok(None) => {}
                        Err(dns_core::dname::TooLong) => return Answer::new(ResponseCode::YXDomain, Source::Recursive),
                    }
                }
                match cname {
                    Some((rec, t)) => {
                        if chain.iter().any(|r| r.name.eq_ignore_root(&t)) || t.eq_ignore_root(&cur) {
                            return Answer::servfail(Source::Recursive, "CNAME loop");
                        }
                        chain.push(rec);
                        // keep the signatures over the CNAME for validation
                        chain.extend(
                            owned
                                .iter()
                                .filter(|r| dns_core::dnssec::rrsig_info(r).is_some_and(|(_, ct, _)| ct == RecordType::CNAME))
                                .map(|r| (*r).clone()),
                        );
                        target = t;
                    }
                    None => break,
                }
            }
            let dnssec_auth: Vec<Record> = if self.settings.dnssec {
                m.authorities
                    .iter()
                    .filter(|r| matches!(r.record_type(), RecordType::NSEC | RecordType::NSEC3 | RecordType::RRSIG))
                    .cloned()
                    .collect()
            } else {
                Vec::new()
            };
            if found_final {
                let mut a = Answer::new(ResponseCode::NoError, Source::Recursive);
                a.answers = chain;
                a.authority = dnssec_auth;
                add_new(&mut a.authority, proofs);
                return a;
            }
            if target != cur
                && !chain.is_empty()
                && (rcode == ResponseCode::NoError
                    || !m.authorities.iter().any(|r| r.record_type() == RecordType::SOA && r.name.zone_of(&target)))
                && m.answers.iter().all(|r| !r.name.eq_ignore_root(&target))
            {
                // CNAME points elsewhere: continue from the target.
                add_new(&mut proofs, dnssec_auth);
                cur = target;
                continue;
            }
            // Negative answer (for the last name in the chain).
            let mut a = Answer::new(rcode, Source::Recursive);
            a.answers = chain;
            a.authority = m.authorities.iter().filter(|r| r.record_type() == RecordType::SOA).cloned().collect();
            a.authority.extend(dnssec_auth);
            add_new(&mut a.authority, proofs);
            return a;
        }
        Answer::servfail(Source::Recursive, "CNAME chain too long")
    }

    /// Find the closest enclosing delegation known to the cache.
    fn closest_delegation(&self, qname: &Name) -> (Name, Vec<Name>) {
        for anc in dns_core::names::ancestors(qname) {
            if anc.is_root() {
                break;
            }
            if let Some(ns) = self.cache.get_rrset(self.ns, &anc, RecordType::NS) {
                let names = ns_names(&ns);
                if !names.is_empty() {
                    return (anc, names);
                }
            }
        }
        (Name::root(), self.roots.iter().map(|(n, _)| n.clone()).collect())
    }

    fn known_addresses(&self, ns: &Name) -> Vec<IpAddr> {
        if let Some((_, a)) = self.roots.iter().find(|(n, _)| n.eq_ignore_root(ns)) {
            return a.iter().copied().filter(|ip| self.settings.ipv6 || ip.is_ipv4()).collect();
        }
        let mut out = Vec::new();
        let types: &[RecordType] = if self.settings.ipv6 { &[RecordType::A, RecordType::AAAA] } else { &[RecordType::A] };
        for t in types {
            if let Some(rs) = self.cache.get_rrset(self.ns, ns, *t) {
                out.extend(rs.iter().filter_map(|r| r.data.ip_addr()));
            }
        }
        out
    }

    fn order_servers(&self, addrs: &mut Vec<(IpAddr, Option<Name>)>) {
        let map = self.servers.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        addrs.retain(|(ip, _)| !map.get(ip).and_then(|s| s.dead_until).is_some_and(|t| t > now));
        addrs.sort_by(|a, b| {
            let ra = map.get(&a.0).and_then(|s| s.rtt_ms).unwrap_or(rand::random::<f64>() * 50.0);
            let rb = map.get(&b.0).and_then(|s| s.rtt_ms).unwrap_or(rand::random::<f64>() * 50.0);
            ra.total_cmp(&rb)
        });
    }

    fn server_result(&self, ip: IpAddr, rtt: Option<Duration>) {
        let mut map = self.servers.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() > 50_000 {
            map.clear();
        }
        let s = map.entry(ip).or_default();
        match rtt {
            Some(d) => {
                let ms = d.as_secs_f64() * 1000.0;
                s.rtt_ms = Some(s.rtt_ms.map_or(ms, |o| o * 0.7 + ms * 0.3));
                s.fails = 0;
                s.dead_until = None;
            }
            None => {
                s.fails += 1;
                s.rtt_ms = Some(s.rtt_ms.unwrap_or(500.0) + 200.0);
                if s.fails >= 3 {
                    s.dead_until = Some(Instant::now() + Duration::from_secs(60u64.min(5 << s.fails.min(4))));
                }
            }
        }
    }

    /// Iterate from the closest delegation to an authoritative response for `qname`.
    /// Returns (rcode, message) where the answer section holds the data for `qname`.
    async fn iterate(&self, qname: &Name, qtype: RecordType, depth: u32, ctx: &Ctx) -> Result<(ResponseCode, Message), String> {
        // DS lives in the parent zone: start the search above the cut.
        let start = if qtype == RecordType::DS && !qname.is_root() { qname.base_name() } else { qname.clone() };
        let (mut zone, mut ns) = self.closest_delegation(&start);
        let mut minimise = self.settings.qname_minimization;
        let mut qmin_labels = zone.num_labels() + 1;
        for _ in 0..self.settings.max_depth {
            if ctx.expired() {
                return Err("resolution deadline exceeded".into());
            }
            let full = !minimise || qmin_labels >= qname.num_labels();
            let (ask_name, ask_type) = if full { (qname.clone(), qtype) } else { (qname.trim_to(qmin_labels as usize), RecordType::A) };
            let step = self.ask_zone(&zone, &ns, &ask_name, ask_type, depth, ctx).await?;
            match step {
                Step::Referral { zone: child, ns: nsrecs, glue } => {
                    if qtype == RecordType::DS && child.eq_ignore_root(qname) {
                        return Err(format!("parent {zone} referred the DS query for {qname} to the child"));
                    }
                    if !child.zone_of(qname) || child.num_labels() <= zone.num_labels() {
                        return Err(format!("bad referral from {zone} to {child}"));
                    }
                    self.cache.insert_rrset(self.ns, &nsrecs, Rank::Authority);
                    let mut by_name: HashMap<(LowerName, RecordType), Vec<Record>> = HashMap::new();
                    for g in glue {
                        by_name.entry((LowerName::new(&g.name), g.record_type())).or_default().push(g);
                    }
                    for (_, set) in by_name {
                        self.cache.insert_rrset(self.ns, &set, Rank::Glue);
                    }
                    ns = ns_names(&nsrecs);
                    zone = child;
                    qmin_labels = zone.num_labels() + 1;
                }
                Step::Answer(m) => {
                    if full {
                        return Ok((ResponseCode::NoError, m));
                    }
                    // Minimised name exists and has data: no cut there, go one label deeper.
                    if m.answers.iter().any(|r| r.record_type() == RecordType::CNAME) {
                        minimise = false;
                    }
                    qmin_labels += 1;
                }
                Step::NoData(m) => {
                    if full {
                        return Ok((ResponseCode::NoError, m));
                    }
                    qmin_labels += 1;
                }
                Step::NxDomain(m) => {
                    if full {
                        return Ok((ResponseCode::NXDomain, m));
                    }
                    // RFC 8020 says nothing exists below; re-ask with the full name for robustness
                    // against servers that mishandle empty non-terminals.
                    minimise = false;
                }
                Step::Lame(e) => return Err(e),
            }
        }
        Err("too many referrals".into())
    }

    /// Ask the servers of `zone` (trying several) and classify the answer.
    async fn ask_zone(&self, zone: &Name, ns: &[Name], qname: &Name, qtype: RecordType, depth: u32, ctx: &Ctx) -> Result<Step, String> {
        let mut addrs: Vec<(IpAddr, Option<Name>)> = Vec::new();
        for n in ns {
            for ip in self.known_addresses(n) {
                addrs.push((ip, Some(n.clone())));
            }
        }
        if addrs.is_empty() {
            // Resolve NS addresses (no glue). Skip NS names inside the zone itself (would loop).
            if depth >= self.settings.max_subqueries_depth {
                return Err(format!("NS address resolution too deep for {zone}"));
            }
            for n in ns.iter().take(3) {
                if zone.zone_of(n) && !zone.is_root() {
                    continue;
                }
                for t in if self.settings.ipv6 { vec![RecordType::A, RecordType::AAAA] } else { vec![RecordType::A] } {
                    let a = self.resolve_inner(n.clone(), t, depth + 1, ctx).await;
                    for r in &a.answers {
                        if r.name.eq_ignore_root(n) {
                            if let Some(ip) = r.data.ip_addr() {
                                addrs.push((ip, Some(n.clone())));
                            }
                        }
                    }
                }
                if !addrs.is_empty() {
                    break;
                }
            }
        }
        if addrs.is_empty() {
            return Err(format!("no usable name server addresses for {zone}"));
        }
        self.order_servers(&mut addrs);
        if addrs.is_empty() {
            return Err(format!("all name servers for {zone} are unresponsive"));
        }
        let mut errors = Vec::new();
        for (ip, nsname) in addrs.iter().take(6) {
            if ctx.expired() {
                break;
            }
            if !ctx.take_query() {
                return Err("query budget exhausted".into());
            }
            self.queries_sent.fetch_add(1, Ordering::Relaxed);
            let server = SocketAddr::new(*ip, self.settings.port);
            let opts = QueryOptions {
                timeout: self.settings.query_timeout,
                retries: 0,
                recursion_desired: false,
                dnssec_ok: self.settings.dnssec,
                cookies: true,
                ..Default::default()
            };
            let start = Instant::now();
            let res = query(server, qname, qtype, &opts).await;
            let elapsed = start.elapsed();
            let mut trace = TraceStep {
                zone: zone.to_string(),
                server: server.to_string(),
                server_name: nsname.as_ref().map(|n| n.to_string()),
                qname: qname.to_string(),
                qtype: qtype.to_string(),
                rcode: String::new(),
                outcome: String::new(),
                elapsed_ms: elapsed.as_secs_f64() * 1000.0,
                depth,
            };
            let m = match res {
                Ok(ex) => ex.message,
                Err(e) => {
                    self.server_result(*ip, None);
                    trace.outcome = format!("error: {e}");
                    ctx.trace(trace);
                    errors.push(format!("{server}: {e}"));
                    continue;
                }
            };
            trace.rcode = m.metadata.response_code.to_string();
            let step = classify(zone, qname, qtype, m);
            match &step {
                Step::Lame(e) => {
                    self.server_result(*ip, None);
                    trace.outcome = format!("lame: {e}");
                    ctx.trace(trace);
                    errors.push(format!("{server}: {e}"));
                    continue;
                }
                Step::Referral { zone: z, ns, .. } => {
                    trace.outcome = format!("referral to {z} ({} NS)", ns.len());
                }
                Step::Answer(m) => trace.outcome = format!("answer ({} records)", m.answers.len()),
                Step::NoData(_) => trace.outcome = "NODATA".into(),
                Step::NxDomain(_) => trace.outcome = "NXDOMAIN".into(),
            }
            self.server_result(*ip, Some(elapsed));
            ctx.trace(trace);
            return Ok(step);
        }
        Err(format!("no server for {zone} answered: {}", errors.join("; ")))
    }
}

/// Classify a response from a server authoritative for `zone`, applying bailiwick rules.
fn classify(zone: &Name, qname: &Name, qtype: RecordType, mut m: Message) -> Step {
    let rcode = m.metadata.response_code;
    match rcode {
        ResponseCode::NoError | ResponseCode::NXDomain => {}
        other => return Step::Lame(format!("rcode {other}")),
    }
    // Bailiwick: drop anything outside the server's zone.
    m.answers.retain(|r| zone.zone_of(&r.name));
    m.authorities.retain(|r| zone.zone_of(&r.name));
    m.additionals.retain(|r| zone.zone_of(&r.name) && matches!(r.record_type(), RecordType::A | RecordType::AAAA));

    let has_answer =
        m.answers.iter().any(|r| r.name.eq_ignore_root(qname) && (rtype_matches(r, qtype) || r.record_type() == RecordType::CNAME));
    if has_answer {
        return Step::Answer(m);
    }
    if rcode == ResponseCode::NXDomain {
        return Step::NxDomain(m);
    }
    // Referral: NS for a proper descendant of `zone` that encloses qname.
    let ns: Vec<Record> = m
        .authorities
        .iter()
        .filter(|r| r.record_type() == RecordType::NS && r.name.zone_of(qname) && r.name.num_labels() > zone.num_labels())
        .cloned()
        .collect();
    if let Some(first) = ns.first() {
        let child = first.name.clone();
        let ns: Vec<Record> = ns.into_iter().filter(|r| r.name.eq_ignore_root(&child)).collect();
        let targets = ns_names(&ns);
        let glue = m.additionals.iter().filter(|r| targets.iter().any(|t| t.eq_ignore_root(&r.name))).cloned().collect();
        return Step::Referral { zone: child, ns, glue };
    }
    if m.authorities.iter().any(|r| r.record_type() == RecordType::NS && r.name.eq_ignore_root(zone)) && !m.metadata.authoritative {
        return Step::Lame("upward/lame referral".into());
    }
    if !m.metadata.authoritative && m.authorities.iter().all(|r| r.record_type() != RecordType::SOA) {
        return Step::Lame("non-authoritative empty answer".into());
    }
    Step::NoData(m)
}

/// Append the records that are not there yet: the hops of a chain often bring the same proofs.
fn add_new(to: &mut Vec<Record>, from: Vec<Record>) {
    for r in from {
        if !to.contains(&r) {
            to.push(r);
        }
    }
}

#[cfg(test)]
mod case_tests {
    use super::*;
    use dns_core::proto::rr::rdata::NS;

    fn n(s: &str) -> Name {
        Name::from_ascii(s).unwrap()
    }

    #[test]
    fn names_in_capital_letters_are_the_same_names() {
        let ns = Record::from_rdata(n("EU.ORG."), 60, RData::NS(NS(n("NS1.EU.ORG."))));
        let glue = Record::from_rdata(n("ns1.eu.org."), 60, RData::A("192.0.2.1".parse().unwrap()));
        let mut m = Message::response(1, dns_core::proto::op::OpCode::Query);
        m.metadata.authoritative = true;
        m.answers.push(ns.clone());
        assert!(matches!(classify(&n("eu.org."), &n("eu.org."), RecordType::NS, m), Step::Answer(_)));
        let mut m = Message::response(1, dns_core::proto::op::OpCode::Query);
        m.authorities.push(ns);
        m.additionals.push(glue);
        match classify(&n("org."), &n("x.eu.org."), RecordType::A, m) {
            Step::Referral { glue, .. } => assert_eq!(glue.len(), 1),
            _ => panic!("not a referral"),
        }
    }
}
