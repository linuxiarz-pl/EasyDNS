//! Message dispatcher: one request in, zero or more encoded responses out.
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dns_authoritative::store::TransferEvent;
use dns_authoritative::{Lookup, ZoneKind};
use dns_config::BlockAction;
use dns_core::answer::{Answer, Source};
use dns_core::ede::{self, Ede};
use dns_core::proto::op::{Message, OpCode, ResponseCode};
use dns_core::proto::rr::rdata::{A, AAAA, TXT};
use dns_core::proto::rr::{DNSClass, LowerName, Name, RData, Record, RecordType};
use dns_core::tsig::{ResponseSigner, TsigStatus, verify_request};
use dns_core::wire;
use dns_policy::RateDecision;

use crate::runtime::{Runtime, Shared};

/// Transport a request arrived on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Udp,
    Tcp,
    Dot,
    /// DNS over TLS 1.2: everything but private zone transfers.
    Dot12,
    Doh,
    /// DNS over QUIC (RFC 9250).
    Doq,
    /// DNS over HTTP/3.
    Doh3,
}

impl Transport {
    pub fn as_str(self) -> &'static str {
        match self {
            Transport::Udp => "udp",
            Transport::Tcp => "tcp",
            Transport::Dot | Transport::Dot12 => "dot",
            Transport::Doh => "doh",
            Transport::Doq => "doq",
            Transport::Doh3 => "doh3",
        }
    }
    fn stream(self) -> bool {
        self != Transport::Udp
    }
    /// Good enough for `transfer_require_tls` (RFC 9103, RFC 9250).
    fn private_transfer(self) -> bool {
        matches!(self, Transport::Dot | Transport::Doq)
    }
}

/// Encoded reply.
#[derive(Debug)]
pub enum Reply {
    None,
    One(Vec<u8>),
    Many(Vec<Vec<u8>>),
}

/// Max CNAME hops when a local answer continues into resolution.
const MAX_CROSS_CNAME: usize = 8;

/// What the slow path learnt about cacheability of its response.
#[derive(Default)]
struct CacheSlot {
    /// Set by `Ctx::finish` for responses that may be stored in the packet cache.
    info: std::sync::OnceLock<(Source, &'static str)>,
    /// Data from resolution was mixed into an authoritative answer (CNAME leaving a zone).
    resolved: std::sync::atomic::AtomicBool,
    /// Query counter of the local zone that answered.
    zone: std::sync::OnceLock<Arc<std::sync::atomic::AtomicU64>>,
}

struct Ctx<'a> {
    shared: &'a Shared,
    rt: Arc<Runtime>,
    client: SocketAddr,
    transport: Transport,
    tsig: TsigStatus,
    start: Instant,
    slot: &'a CacheSlot,
}

impl Ctx<'_> {
    fn ip(&self) -> IpAddr {
        dns_policy::canonical_ip(self.client.ip())
    }

    /// Say why (RFC 8914), unless `server.extended_errors` is off.
    fn explain(&self, resp: &mut Message, code: u16, text: &str) {
        if self.rt.cfg.server.extended_errors {
            Ede::new(code, text).add_to(resp);
        }
    }

    /// Why there is no data of a local zone.
    fn explain_unloaded(&self, resp: &mut Message, entry: &dns_authoritative::ZoneEntry) {
        if entry.is_expired() {
            self.explain(resp, ede::INVALID_DATA, "the copy of the zone expired: no primary could be reached");
        } else {
            self.explain(resp, ede::NOT_READY, "the zone is not loaded yet");
        }
    }

    fn encode(&self, req: &Message, mut resp: Message) -> Reply {
        if let TsigStatus::Valid { key, mac } = &self.tsig {
            let mut signer = ResponseSigner::new(key.clone(), mac.clone());
            return match signer.sign(&mut resp) {
                Ok(b) if !self.transport.stream() && b.len() > wire::client_udp_limit(req, self.rt.cfg.server.max_udp_payload) => {
                    let mut t = resp.clone();
                    t.answers.clear();
                    t.authorities.clear();
                    t.additionals.clear();
                    t.metadata.truncation = true;
                    signer = ResponseSigner::new(key.clone(), mac.clone());
                    signer.sign(&mut t).map(Reply::One).unwrap_or(Reply::None)
                }
                Ok(b) => Reply::One(b),
                Err(e) => {
                    tracing::error!(error = %e, "failed to sign response");
                    Reply::None
                }
            };
        }
        let bytes = if self.transport.stream() {
            wire::encode_tcp(&resp)
        } else {
            wire::encode_udp(&resp, wire::client_udp_limit(req, self.rt.cfg.server.max_udp_payload))
        };
        bytes.map(Reply::One).unwrap_or(Reply::None)
    }

    fn finish(&self, req: &Message, resp: Message, source: Source, note: Option<&str>) -> Reply {
        let rcode = resp.metadata.response_code;
        let rcs = match rcode {
            ResponseCode::NoError => "NOERROR",
            ResponseCode::FormErr => "FORMERR",
            ResponseCode::ServFail => "SERVFAIL",
            ResponseCode::NXDomain => "NXDOMAIN",
            ResponseCode::NotImp => "NOTIMP",
            ResponseCode::Refused => "REFUSED",
            _ => "OTHER",
        };
        self.shared.metrics.response(rcs, source.as_str(), self.start.elapsed());
        if self.rt.cfg.logging.top_queries
            && let Some(q) = req.queries.first()
            && let Ok(wire) = dns_core::proto::serialize::binary::BinEncodable::to_bytes(&q.name)
        {
            self.shared.top.record(&wire, self.client.ip(), rcs, source.as_str(), self.rt.cfg.logging.resolver_query.anonymize_clients);
        }
        if matches!(self.tsig, TsigStatus::Unsigned)
            && matches!(rcode, ResponseCode::NoError | ResponseCode::NXDomain)
            && matches!(
                source,
                Source::Authoritative | Source::Cache | Source::Recursive | Source::Forward | Source::Blocked | Source::Local
            )
        {
            let _ = self.slot.info.set((source, rcs));
        }
        let log = if source == Source::Authoritative {
            self.shared.authoritative_log()
        } else {
            &self.shared.resolver_query_log
        };
        if log.should_record(source.as_str(), rcs) {
            let (qn, qt) = req.queries.first().map(|q| (q.name.to_string(), q.query_type.to_string())).unwrap_or_default();
            log.record_selected_owned(self.client.ip(), qn, qt, rcs, source.as_str(),
                self.transport.as_str(), self.start.elapsed().as_micros() as u64, note);
        }
        self.encode(req, resp)
    }
}

/// Outcome of the UDP fast path in the listener.
pub enum FastPath {
    /// Answered from the packet cache: send these bytes.
    Hit(Vec<u8>),
    /// Not answered; pass the rate-limit decision (if one was taken) to [`handle_with`].
    Miss(Option<RateDecision>),
}

#[inline]
fn count_top(shared: &Shared, rt: &Runtime, raw: &[u8], qname_end: usize, client: SocketAddr, rcode: &str, source: &str) {
    if rt.cfg.logging.top_queries
        && let Some(qname) = raw.get(12..qname_end)
    {
        shared.top.record(qname, client.ip(), rcode, source, rt.cfg.logging.resolver_query.anonymize_clients);
    }
}

fn cache_hit(shared: &Shared, rt: &Runtime, raw: &[u8], profile: u64, transport: Transport, client: SocketAddr, start: Instant) -> Option<(Vec<u8>, Instant)> {
    let hit = shared.packet_cache.lookup_at(raw, profile, start)?;
    let qtype: &'static str = RecordType::from(hit.qtype).into();
    let end = Instant::now();
    shared.metrics.query(transport.as_str(), qtype);
    shared.metrics.response(hit.rcode, hit.source, end.saturating_duration_since(start));
    count_top(shared, rt, raw, hit.qname_end, client, hit.rcode, hit.source);
    // A cached NXDOMAIN produced by a blocklist is still a blocked DNS request,
    // not an ordinary cache hit; preserve its policy decision for category logging.
    let log = if hit.source == Source::Authoritative.as_str() {
        shared.authoritative_log()
    } else {
        &shared.resolver_query_log
    };
    if log.should_record_cache(hit.source) {
        let log_source = if hit.source == "blocked" { "blocked" }
            else if hit.source == Source::Authoritative.as_str() { Source::Authoritative.as_str() }
            else { "cache" };
        // A cache hit has already validated this QNAME boundary. Pass the wire
        // bytes to the background formatter instead of parsing again here.
        if let Some(qname_wire) = raw.get(12..hit.qname_end) {
            log.record_selected_wire(client.ip(), qname_wire, qtype,
                hit.rcode, log_source, transport.as_str(), start.elapsed().as_micros() as u64, true);
        }
    }
    Some((hit.bytes, end))
}

/// Count and log an answer of [`crate::fastpath`]; returns the time.
#[inline]
#[allow(clippy::too_many_arguments)]
fn zone_answered(shared: &Shared, rt: &Runtime, raw: &[u8], p: &crate::fastpath::Parsed, transport: Transport, client: SocketAddr, rcode: &'static str, start: Instant) -> Instant {
    let end = Instant::now();
    let source = Source::Authoritative.as_str();
    let qtype: &'static str = p.qtype.into();
    shared.metrics.query(transport.as_str(), qtype);
    shared.metrics.response(rcode, source, end.saturating_duration_since(start));
    count_top(shared, rt, raw, p.qname_end, client, rcode, source);
    let log = shared.authoritative_log();
    if log.should_record_authoritative() {
        log.record_selected_wire(client.ip(), &raw[12..p.qname_end], qtype, rcode, source,
            transport.as_str(), start.elapsed().as_micros() as u64, false);
    }
    end
}

/// UDP fast path, run inline in the receive loop: rate limit, local zones and packet cache,
/// no task. Anything else goes to [`handle_with`]. `clock` is the time the packet's turn came
/// and moves on to the end of an answer: reading it once per packet is enough.
pub fn udp_fast_path(shared: &Shared, rt: &Runtime, raw: &[u8], client: SocketAddr, clock: &mut Instant) -> FastPath {
    let use_pc = shared.packet_cache.enabled();
    if !use_pc && !rt.cfg.server.authoritative_fast_path {
        return FastPath::Miss(None);
    }
    let decision = rt.ratelimit.check(client.ip());
    if decision == RateDecision::Allow {
        let start = *clock;
        // Local zones need no I/O: answer right here, without a task, and send in the receive
        // loop's batch.
        let own = if rt.zones.all().is_empty() { None } else { crate::fastpath::parse(raw) };
        let limit = own.as_ref().and_then(|p| p.edns).map_or(512, |(payload, _)| payload.max(512)).min(rt.cfg.server.max_udp_payload.max(512)) as usize;
        let ip = dns_policy::canonical_ip(client.ip());
        if let Some(p) = &own
            && let Some((bytes, rcode, _)) = crate::fastpath::answer_ready(rt, raw, p, ip, Some(limit))
        {
            *clock = zone_answered(shared, rt, raw, p, Transport::Udp, client, rcode, start);
            return FastPath::Hit(bytes);
        }
        let profile = if use_pc { rt.client_profile(client.ip(), false) } else { 0 };
        if use_pc && let Some((b, end)) = cache_hit(shared, rt, raw, profile, Transport::Udp, client, start) {
            *clock = end;
            return FastPath::Hit(b);
        }
        if let Some(p) = &own {
            let generation = shared.packet_cache.current_generation();
            if let Some((bytes, rcode, zone_queries)) = crate::fastpath::answer(rt, raw, p, ip, Some(limit)) {
                *clock = zone_answered(shared, rt, raw, p, Transport::Udp, client, rcode, start);
                let meta = crate::packet_cache::StoreMeta {
                    kind: crate::packet_cache::Kind::Authoritative,
                    generation,
                    rcode,
                    source: Source::Authoritative.as_str(),
                    zone: Some(Arc::clone(zone_queries)),
                };
                shared.packet_cache.store(raw, profile, &bytes, meta);
                return FastPath::Hit(bytes);
            }
        }
    }
    FastPath::Miss(Some(decision))
}

/// Response rate limiting of an encoded UDP reply: the reply, a truncated copy, or nothing.
pub fn rrl_filter(rt: &Runtime, client: SocketAddr, reply: Vec<u8>) -> Option<Vec<u8>> {
    if !rt.rrl.enabled() {
        return Some(reply);
    }
    match rt.rrl.check(client.ip(), &reply) {
        dns_policy::RrlAction::Send => Some(reply),
        dns_policy::RrlAction::Truncate => wire::truncated_copy(&reply),
        dns_policy::RrlAction::Drop => None,
    }
}

/// Handle one raw request.
pub async fn handle(shared: &Shared, raw: &[u8], client: SocketAddr, transport: Transport) -> Reply {
    match crate::cookies::take(shared, raw, client, transport) {
        crate::cookies::Taken::No => handle_with(shared, raw, client, transport, None).await,
        crate::cookies::Taken::Yes(c) => c.finish_reply(handle_with(shared, &c.raw, client, transport, None).await),
        crate::cookies::Taken::Done(b) => Reply::One(b),
    }
}

/// Handle one raw request. `rl` is a rate-limit decision already taken by the caller,
/// who then also already missed the packet cache ([`udp_fast_path`]).
pub async fn handle_with(shared: &Shared, raw: &[u8], client: SocketAddr, transport: Transport, rl: Option<RateDecision>) -> Reply {
    let rt = shared.rt();
    let start = Instant::now();
    let pc = &shared.packet_cache;
    let use_pc = pc.enabled();
    let mut rl = rl;
    let mut profile = 0;
    if use_pc {
        profile = rt.client_profile(client.ip(), transport != Transport::Udp);
        if rl.is_none() {
            let decision = if transport == Transport::Udp { rt.ratelimit.check(client.ip()) } else { RateDecision::Allow };
            if decision == RateDecision::Allow {
                if let Some((b, _)) = cache_hit(shared, &rt, raw, profile, transport, client, start) {
                    return Reply::One(b);
                }
            }
            rl = Some(decision);
        }
    }
    // read before computing: a zone change during the computation makes the entry stale
    let generation = pc.current_generation();
    let slot = CacheSlot::default();
    let reply = handle_inner(shared, Arc::clone(&rt), raw, client, transport, rl, &slot, start).await;
    if use_pc && let (Reply::One(bytes), Some((source, rcode))) = (&reply, slot.info.get()) {
        let kind = match source {
            Source::Authoritative | Source::Local if !slot.resolved.load(std::sync::atomic::Ordering::Relaxed) => {
                crate::packet_cache::Kind::Authoritative
            }
            _ => crate::packet_cache::Kind::Resolved,
        };
        // resolved data only when caching is enabled at all
        if kind == crate::packet_cache::Kind::Authoritative || rt.cfg.cache.enabled {
            pc.store(raw, profile, bytes, crate::packet_cache::StoreMeta { kind, generation, rcode, source: source.as_str(), zone: slot.zone.get().cloned() });
        }
    }
    reply
}

#[allow(clippy::too_many_arguments)]
async fn handle_inner(
    shared: &Shared,
    rt: Arc<Runtime>,
    raw: &[u8],
    client: SocketAddr,
    transport: Transport,
    rl: Option<RateDecision>,
    slot: &CacheSlot,
    start: Instant,
) -> Reply {
    // Authoritative fast path: no Message decode/encode for plain queries to local zones.
    let decision = if transport == Transport::Udp { rl.unwrap_or_else(|| rt.ratelimit.check(client.ip())) } else { RateDecision::Allow };
    if decision == RateDecision::Allow
        && let Some(p) = crate::fastpath::parse(raw)
    {
        let ip = dns_policy::canonical_ip(client.ip());
        let limit = (transport == Transport::Udp).then(|| {
            let client_max = p.edns.map_or(512, |(payload, _)| payload.max(512));
            client_max.min(rt.cfg.server.max_udp_payload.max(512)) as usize
        });
        if let Some((bytes, rcode, zone_queries)) = crate::fastpath::answer(&rt, raw, &p, ip, limit) {
            let _ = slot.zone.set(Arc::clone(zone_queries));
            zone_answered(shared, &rt, raw, &p, transport, client, rcode, start);
            let _ = slot.info.set((Source::Authoritative, rcode));
            return Reply::One(bytes);
        }
    }
    let req = match Message::from_vec(raw) {
        Ok(m) => m,
        Err(_) => {
            shared.metrics.malformed.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return wire::formerr_from_raw(raw).map(Reply::One).unwrap_or(Reply::None);
        }
    };
    if req.metadata.message_type == dns_core::proto::op::MessageType::Response {
        return Reply::None;
    }
    if transport == Transport::Udp {
        match decision {
            RateDecision::Allow => {}
            RateDecision::Slip => {
                shared.metrics.rate_limited.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let mut r = wire::response_for(&req);
                r.metadata.truncation = true;
                return r.to_vec().map(Reply::One).unwrap_or(Reply::None);
            }
            RateDecision::Drop => {
                shared.metrics.rate_limited.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return Reply::None;
            }
        }
    }
    let tsig = verify_request(raw, &req, &rt.ring);
    let ctx = Ctx { shared, rt: Arc::clone(&rt), client, transport, tsig, start, slot };
    // static name: no allocation per query
    let qtype_s: &'static str = req.queries.first().map_or("OTHER", |q| q.query_type.into());
    shared.metrics.query(transport.as_str(), qtype_s);

    let mut resp = wire::response_for(&req);
    if !matches!(ctx.tsig, TsigStatus::Unsigned) {
        crate::cookies::add_to_signed(shared, &req, &mut resp, client);
    }
    // A secondary relays UPDATE unchanged (TSIG included) to its primary, which
    // authenticates it: the secondary need not know the key.
    if req.metadata.op_code == OpCode::Update
        && req.queries.len() == 1
        && let Some(entry) = rt.zones.get(&req.queries[0].name)
        && entry.forwards_update_from(ctx.ip())
    {
        return Box::pin(forward_update(&ctx, &entry, raw, &req, resp)).await;
    }
    if let TsigStatus::Invalid(e) = &ctx.tsig {
        shared.metrics.tsig_failures.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        tracing::warn!(client = %client, error = %e, "TSIG verification failed");
        resp.metadata.response_code = ResponseCode::NotAuth;
        return ctx.finish(&req, resp, Source::Refused, Some(e));
    }
    if req.edns.as_ref().is_some_and(|e| e.version() > 0) {
        resp.metadata.response_code = ResponseCode::BADVERS;
        return ctx.finish(&req, resp, Source::Local, None);
    }
    if req.queries.len() != 1 {
        resp.metadata.response_code = ResponseCode::FormErr;
        return ctx.finish(&req, resp, Source::Local, None);
    }
    match req.metadata.op_code {
        OpCode::Query => handle_query(&ctx, &req, resp).await,
        OpCode::Notify => handle_notify(&ctx, &req, resp),
        OpCode::Update => handle_update(&ctx, &req, resp),
        _ => {
            resp.metadata.response_code = ResponseCode::NotImp;
            ctx.explain(&mut resp, ede::NOT_SUPPORTED, "operation not supported");
            ctx.finish(&req, resp, Source::Local, None)
        }
    }
}

fn chaos(ctx: &Ctx<'_>, req: &Message, mut resp: Message) -> Reply {
    let q = &req.queries[0];
    let name = q.name.to_lowercase().to_string();
    let txt = match (&ctx.rt.cfg.server.identity, name.as_str(), q.query_type) {
        (Some(id), "id.server." | "hostname.bind.", RecordType::TXT) => Some(id.clone()),
        (Some(_), "version.bind." | "version.server.", RecordType::TXT) => Some(format!("EasyDNS {}", ctx.shared.version)),
        _ => None,
    };
    match txt {
        Some(t) => {
            let mut r = Record::from_rdata(q.name.clone(), 0, RData::TXT(TXT::new(vec![t])));
            r.dns_class = DNSClass::CH;
            resp.metadata.authoritative = true;
            resp.add_answer(r);
        }
        None => resp.metadata.response_code = ResponseCode::Refused,
    }
    ctx.finish(req, resp, Source::Local, None)
}

async fn handle_query(ctx: &Ctx<'_>, req: &Message, mut resp: Message) -> Reply {
    let q = req.queries[0].clone();
    if q.query_class == DNSClass::CH {
        return chaos(ctx, req, resp);
    }
    if q.query_class != DNSClass::IN && q.query_class != DNSClass::ANY {
        resp.metadata.response_code = ResponseCode::Refused;
        ctx.explain(&mut resp, ede::NOT_SUPPORTED, "class not supported");
        return ctx.finish(req, resp, Source::Refused, None);
    }
    if matches!(q.query_type, RecordType::AXFR | RecordType::IXFR) {
        return handle_xfr(ctx, req, resp);
    }
    if matches!(q.query_type, RecordType::OPT | RecordType::TSIG) {
        resp.metadata.response_code = ResponseCode::FormErr;
        return ctx.finish(req, resp, Source::Local, None);
    }
    let ip = ctx.ip();
    let rt = &ctx.rt;
    let dnssec_ok = req.edns.as_ref().is_some_and(|e| e.flags().dnssec_ok);
    let view = rt.views.classify(ip);
    let may_resolve = rt.router.may_resolve(view, rt.recursion_acl.contains(ip));
    resp.metadata.recursion_available = may_resolve;
    let qname = q.name.clone();

    // 0. Hosts files (dnsmasq-style), for clients allowed to resolve.
    if rt.hosts.enabled() && rt.recursion_acl.contains(ip) {
        if let Some(records) = rt.hosts.table().lookup(&qname, q.query_type, rt.hosts.ttl) {
            resp.metadata.authoritative = true;
            resp.answers = records;
            return ctx.finish(req, resp, Source::Local, Some("hosts file"));
        }
    }

    // 1. Local authoritative data.
    if let Some(entry) = rt.zones.find_for(&LowerName::new(&qname), q.query_type, view) {
        entry.queries.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let _ = ctx.slot.zone.set(Arc::clone(&entry.queries));
        let Some(zone) = entry.current() else {
            resp.metadata.response_code = ResponseCode::ServFail;
            ctx.explain_unloaded(&mut resp, &entry);
            return ctx.finish(req, resp, Source::Authoritative, Some("zone not loaded or expired"));
        };
        match zone.lookup(&qname, q.query_type, dnssec_ok) {
            Lookup::Answer { answers, additional, authority, .. } => {
                resp.metadata.authoritative = true;
                resp.answers = answers;
                resp.authorities = authority;
                resp.additionals = additional;
            }
            Lookup::NoData { soa, proof } => {
                resp.metadata.authoritative = true;
                resp.authorities.push(soa);
                resp.authorities.extend(proof);
            }
            Lookup::NxDomain { soa, answers, proof } => {
                resp.metadata.authoritative = true;
                resp.metadata.response_code = ResponseCode::NXDomain;
                resp.answers = answers;
                resp.authorities.push(soa);
                resp.authorities.extend(proof);
            }
            Lookup::YxDomain { answers } => {
                resp.metadata.authoritative = true;
                resp.metadata.response_code = ResponseCode::YXDomain;
                resp.answers = answers;
            }
            Lookup::Referral { ns, glue, ds } => {
                if may_resolve && req.metadata.recursion_desired {
                    let a = rt.router.resolve(&qname, q.query_type, ip, view, dnssec_ok, req.metadata.checking_disabled).await;
                    return finish_answer(ctx, req, resp, a);
                }
                resp.authorities = ns;
                resp.authorities.extend(ds);
                resp.additionals = glue;
            }
            Lookup::CnameOut { answers, target, authority } => {
                resp.metadata.authoritative = true;
                resp.answers = answers;
                resp.authorities = authority;
                if may_resolve && req.metadata.recursion_desired {
                    ctx.slot.resolved.store(true, std::sync::atomic::Ordering::Relaxed);
                    let a = resolve_target(ctx, &target, q.query_type, ip, dnssec_ok, req.metadata.checking_disabled, view).await;
                    if a.answers_empty_negative() || a.rcode == ResponseCode::NXDomain || dnssec_ok {
                        resp.authorities.extend(a.authority);
                    }
                    resp.answers.extend(a.answers);
                    resp.metadata.response_code = a.rcode;
                    if let Some(e) = &a.ede {
                        ctx.explain(&mut resp, e.code, &e.text);
                    }
                }
            }
        }
        if q.query_type == RecordType::AAAA && resp.metadata.response_code == ResponseCode::NoError {
            let signed = zone.is_signed();
            dns64_fill(ctx, req, &qname, &mut resp.answers, &mut resp.authorities, signed, view).await;
        }
        return ctx.finish(req, resp, Source::Authoritative, None);
    }
    // The reverse name of an address made by DNS64 leads to that of the IPv4 address.
    if q.query_type == RecordType::PTR
        && let Some(v4) = rt.dns64.reverse(ip, &qname)
    {
        let target = Name::from(v4);
        resp.add_answer(Record::from_rdata(qname, 600, RData::CNAME(dns_core::proto::rr::rdata::CNAME(target.clone()))));
        ctx.slot.resolved.store(true, std::sync::atomic::Ordering::Relaxed);
        if may_resolve && req.metadata.recursion_desired {
            let a = resolve_target(ctx, &target, RecordType::PTR, ip, false, req.metadata.checking_disabled, view).await;
            resp.answers.extend(a.answers);
            resp.metadata.response_code = a.rcode;
        }
        return ctx.finish(req, resp, Source::Local, Some("dns64"));
    }

    // 2. Resolution is only for permitted clients.
    if !may_resolve || !req.metadata.recursion_desired {
        resp.metadata.response_code = ResponseCode::Refused;
        if may_resolve {
            ctx.explain(&mut resp, ede::NOT_AUTHORITATIVE, "no such zone here, and recursion was not asked for");
        } else if req.metadata.recursion_desired {
            ctx.explain(&mut resp, ede::PROHIBITED, "recursion is not allowed for this address");
        } else {
            ctx.explain(&mut resp, ede::NOT_AUTHORITATIVE, "");
        }
        return ctx.finish(req, resp, Source::Refused, None);
    }
    // 3. Local-only names never leave the host.
    if rt.local_only.matches(&qname) {
        resp.metadata.response_code = ResponseCode::NXDomain;
        return ctx.finish(req, resp, Source::Local, Some("local-only name"));
    }
    // 4. Policy: response policy zones, then block lists.
    let mut passthru = false;
    if !rt.rpz.is_empty()
        && let Some(hit) = rt.rpz.check_query(&qname, ip)
    {
        match apply_rpz(ctx, req, &resp, &hit, &qname, q.query_type, dnssec_ok, view).await {
            Some(reply) => return reply,
            None => passthru = hit.action == crate::rpz::Action::Passthru,
        }
    }
    if !passthru
        && ctx.shared.blocking_paused_until().is_none()
        && let Some(m) = rt.policy.check(&qname, q.query_type, ip) {
        ctx.shared.metrics.blocked.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if rt.policy.log {
            tracing::info!(target: "policy", qname = %qname, list = %m.list, rule = %m.rule, category = m.category.as_deref().unwrap_or(""), "blocked");
        }
        apply_block(rt, m.action, &q.name, q.query_type, &mut resp);
        ctx.explain(&mut resp, ede::BLOCKED, &format!("block list {}", m.list));
        let note = format!("blocked by {} ({})", m.list, m.rule);
        return ctx.finish(req, resp, Source::Blocked, Some(&note));
    }
    // 5. Forwarding / recursion.
    let mut a = rt.router.resolve(&qname, q.query_type, ip, view, dnssec_ok, req.metadata.checking_disabled).await;
    if q.query_type == RecordType::AAAA
        && matches!(a.rcode, ResponseCode::NoError | ResponseCode::ServFail)
        && a.security != dns_core::answer::Security::Bogus
    {
        let secure = a.security == dns_core::answer::Security::Secure;
        if dns64_fill(ctx, req, &qname, &mut a.answers, &mut a.authority, secure, view).await {
            a.rcode = ResponseCode::NoError;
            a.security = dns_core::answer::Security::Insecure;
            a.ede = None;
        }
    }
    if !passthru
        && !rt.rpz.is_empty()
        && let Some(hit) = rpz_after(ctx, &a, &qname, view).await
        && let Some(reply) = apply_rpz(ctx, req, &resp, &hit, &qname, q.query_type, dnssec_ok, view).await
    {
        return reply;
    }
    finish_answer(ctx, req, resp, a)
}

trait NegExt {
    fn answers_empty_negative(&self) -> bool;
}
impl NegExt for Answer {
    fn answers_empty_negative(&self) -> bool {
        self.answers.is_empty() && matches!(self.rcode, ResponseCode::NXDomain | ResponseCode::NoError)
    }
}

/// Continue a CNAME chain that left a local zone: other local zones first, then resolution.
async fn resolve_target(
    ctx: &Ctx<'_>,
    target: &Name,
    qtype: RecordType,
    ip: IpAddr,
    dnssec_ok: bool,
    cd: bool,
    view: Option<&str>,
) -> Answer {
    let mut out = Answer::new(ResponseCode::NoError, Source::Authoritative);
    let mut cur = target.clone();
    for _ in 0..MAX_CROSS_CNAME {
        if ctx.rt.hosts.enabled()
            && ctx.rt.recursion_acl.contains(ip)
            && let Some(records) = ctx.rt.hosts.table().lookup(&cur, qtype, ctx.rt.hosts.ttl)
        {
            out.answers.extend(records);
            return out;
        }
        if let Some(entry) = ctx.rt.zones.find_for(&LowerName::new(&cur), qtype, view) {
            let Some(zone) = entry.current() else { return Answer::servfail(Source::Authoritative, "zone unavailable") };
            match zone.lookup(&cur, qtype, dnssec_ok) {
                Lookup::Answer { answers, authority, .. } => {
                    out.answers.extend(answers);
                    out.authority.extend(authority);
                    return out;
                }
                Lookup::CnameOut { answers, target, authority } => {
                    out.answers.extend(answers);
                    out.authority.extend(authority);
                    cur = target;
                    continue;
                }
                Lookup::NoData { soa, proof } => {
                    out.authority.push(soa);
                    out.authority.extend(proof);
                    return out;
                }
                Lookup::NxDomain { soa, answers, proof } => {
                    out.answers.extend(answers);
                    out.authority.push(soa);
                    out.authority.extend(proof);
                    out.rcode = ResponseCode::NXDomain;
                    return out;
                }
                Lookup::YxDomain { answers } => {
                    out.answers.extend(answers);
                    out.rcode = ResponseCode::YXDomain;
                    return out;
                }
                Lookup::Referral { .. } => break,
            }
        } else {
            break;
        }
    }
    let blocked = if ctx.shared.blocking_paused_until().is_none() { ctx.rt.policy.check(&cur, qtype, ip) } else { None };
    if ctx.rt.local_only.matches(&cur) || blocked.is_some() {
        out.ede = blocked.map(|m| Ede::new(ede::BLOCKED, format!("block list {}", m.list)));
        out.rcode = ResponseCode::NXDomain;
        return out;
    }
    let mut a = ctx.rt.router.resolve(&cur, qtype, ip, view, dnssec_ok, cd).await;
    out.answers.append(&mut a.answers);
    out.authority.append(&mut a.authority);
    out.rcode = a.rcode;
    out.ede = a.ede;
    if a.security == dns_core::answer::Security::Bogus && !cd {
        // bogus data is not returned, not as the end of a CNAME chain either
        out.answers.clear();
        out.authority.clear();
        out.rcode = ResponseCode::ServFail;
        out.ede = Some(Ede::dnssec(a.note.as_deref().unwrap_or("DNSSEC validation failed")));
    }
    out
}

/// DNS64: when there is no usable AAAA record, put ones made from the A records into
/// `answers`. True if that was done.
async fn dns64_fill(
    ctx: &Ctx<'_>,
    req: &Message,
    qname: &Name,
    answers: &mut Vec<Record>,
    authority: &mut Vec<Record>,
    secure: bool,
    view: Option<&str>,
) -> bool {
    let Some(rule) = ctx.rt.dns64.rule(ctx.ip()) else { return false };
    if answers.iter().any(|r| rule.usable(r)) {
        return false;
    }
    let dnssec_ok = req.edns.as_ref().is_some_and(|e| e.flags().dnssec_ok);
    let cd = req.metadata.checking_disabled;
    if dnssec_ok && (secure || cd) && !rule.cfg.break_dnssec {
        return false; // a client that checks for itself would refuse the made-up record
    }
    let mut last = qname.clone();
    for _ in 0..answers.len() {
        let next = answers.iter().find_map(|r| match &r.data {
            RData::CNAME(c) if r.name.eq_ignore_root(&last) => Some(c.0.clone()),
            _ => None,
        });
        match next {
            Some(n) => last = n,
            None => break,
        }
    }
    ctx.slot.resolved.store(true, std::sync::atomic::Ordering::Relaxed);
    let a = resolve_target(ctx, &last, RecordType::A, ctx.ip(), false, cd, view).await;
    if a.rcode != ResponseCode::NoError
        || ctx.rt.rpz.check_answer(&a.answers).is_some_and(|(_, h)| !matches!(h.action, crate::rpz::Action::Passthru | crate::rpz::Action::Log))
    {
        return false;
    }
    let made = rule.synthesize(&a.answers, authority);
    if made.is_empty() {
        return false;
    }
    answers.retain(|r| matches!(r.record_type(), RecordType::CNAME | RecordType::DNAME));
    answers.extend(made);
    authority.clear();
    true
}

/// RPZ triggers that need the answer: its addresses, and the name servers behind it. The
/// zone that comes first in the configuration decides.
async fn rpz_after(ctx: &Ctx<'_>, a: &Answer, qname: &Name, view: Option<&str>) -> Option<crate::rpz::Hit> {
    let rpz = &ctx.rt.rpz;
    let by_address = rpz.check_answer(&a.answers);
    let end = by_address.as_ref().map_or(usize::MAX, |(i, _)| *i);
    let (by_name, by_ip) = rpz.ns_rules(end);
    if by_name || by_ip {
        // servers that do not answer must not hold up the client for long
        let look = Box::pin(servers_behind(ctx, a, qname, by_ip, view));
        match tokio::time::timeout(Duration::from_secs(3), look).await {
            Ok((names, addresses)) => {
                if let Some(hit) = rpz.check_servers(&names, &addresses, end) {
                    return Some(hit);
                }
            }
            Err(_) => tracing::warn!(target: "rpz", qname = %qname, "name servers not found in time; rules about them not applied"),
        }
    }
    by_address.map(|(_, h)| h)
}

/// Name servers of the zones that `qname` and the last name of its CNAME chain are in, and
/// of the zones above, but not of top-level domains; with their addresses if asked for.
async fn servers_behind(ctx: &Ctx<'_>, a: &Answer, qname: &Name, addresses: bool, view: Option<&str>) -> (Vec<Name>, Vec<IpAddr>) {
    const LEVELS: usize = 6;
    const SERVERS: usize = 16;
    let ip = ctx.ip();
    let mut starts = vec![qname.clone()];
    if let Some(r) = a.answers.iter().rev().find(|r| r.record_type() != RecordType::RRSIG) {
        starts.push(match &r.data {
            RData::CNAME(c) => c.0.clone(),
            _ => r.name.clone(),
        });
    }
    let mut zones: Vec<Name> = Vec::new();
    for s in starts {
        let mut n = s.to_lowercase();
        while n.num_labels() > LEVELS as u8 {
            n = n.base_name();
        }
        while n.num_labels() >= 2 {
            if !zones.contains(&n) {
                zones.push(n.clone());
            }
            n = n.base_name();
        }
    }
    let mut names: Vec<Name> = Vec::new();
    for z in &zones {
        let r = ctx.rt.router.resolve(z, RecordType::NS, ip, view, false, true).await;
        for r in &r.answers {
            if let RData::NS(n) = &r.data
                && names.len() < SERVERS
                && !names.iter().any(|x| x.eq_ignore_root(&n.0))
            {
                names.push(n.0.clone());
            }
        }
    }
    let mut found = Vec::new();
    if addresses {
        for n in &names {
            let (v4, v6) = tokio::join!(
                ctx.rt.router.resolve(n, RecordType::A, ip, view, false, true),
                ctx.rt.router.resolve(n, RecordType::AAAA, ip, view, false, true)
            );
            found.extend(v4.answers.iter().chain(&v6.answers).filter_map(|r| match &r.data {
                RData::A(a) => Some(IpAddr::V4(a.0)),
                RData::AAAA(a) => Some(IpAddr::V6(a.0)),
                _ => None,
            }));
        }
    }
    (names, found)
}

/// Carry out an RPZ action; `None` = continue normally (passthru, log-only).
#[allow(clippy::too_many_arguments)]
async fn apply_rpz(
    ctx: &Ctx<'_>,
    req: &Message,
    resp: &Message,
    hit: &crate::rpz::Hit,
    qname: &Name,
    qtype: RecordType,
    dnssec_ok: bool,
    view: Option<&str>,
) -> Option<Reply> {
    use crate::rpz::Action;
    if hit.log {
        tracing::info!(target: "rpz", client = %ctx.client.ip(), qname = %qname, zone = %hit.zone, trigger = %hit.trigger, action = ?hit.action, "rpz match");
    }
    let mut out = resp.clone(); // `resp` stays untouched for passthru / log-only
    match &hit.action {
        Action::Passthru | Action::Log => return None,
        Action::Drop => {
            ctx.shared.metrics.blocked.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return Some(Reply::None);
        }
        Action::TcpOnly if ctx.transport == Transport::Udp => out.metadata.truncation = true,
        Action::TcpOnly => return None,
        Action::NxDomain => out.metadata.response_code = ResponseCode::NXDomain,
        Action::NoData => {}
        Action::Local(records) => {
            let (answers, target) = crate::rpz::local_answer(records, qname, qtype);
            out.answers = answers;
            if let Some(t) = target
                && qtype != RecordType::CNAME
            {
                let a = resolve_target(ctx, &t, qtype, ctx.ip(), dnssec_ok, req.metadata.checking_disabled, view).await;
                out.answers.extend(a.answers);
                out.metadata.response_code = a.rcode;
            }
        }
    }
    ctx.shared.metrics.blocked.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    ctx.explain(&mut out, ede::BLOCKED, &format!("response policy zone {}", hit.zone));
    let note = format!("rpz {} ({})", hit.zone, hit.trigger);
    Some(ctx.finish(req, out, Source::Blocked, Some(&note)))
}

fn apply_block(rt: &Runtime, action: BlockAction, name: &Name, qtype: RecordType, resp: &mut Message) {
    let ttl = rt.policy.ttl;
    match action {
        BlockAction::Nxdomain => resp.metadata.response_code = ResponseCode::NXDomain,
        BlockAction::Refused => resp.metadata.response_code = ResponseCode::Refused,
        BlockAction::Nodata => {}
        BlockAction::Null | BlockAction::Address => {
            let (v4, v6) = if action == BlockAction::Null {
                (std::net::Ipv4Addr::UNSPECIFIED, std::net::Ipv6Addr::UNSPECIFIED)
            } else {
                (rt.policy.v4.unwrap_or(std::net::Ipv4Addr::UNSPECIFIED), rt.policy.v6.unwrap_or(std::net::Ipv6Addr::UNSPECIFIED))
            };
            match qtype {
                RecordType::A => resp.add_answer(Record::from_rdata(name.clone(), ttl, RData::A(A::from(v4)))),
                RecordType::AAAA => resp.add_answer(Record::from_rdata(name.clone(), ttl, RData::AAAA(AAAA::from(v6)))),
                _ => resp, // NODATA
            };
        }
    }
}

fn finish_answer(ctx: &Ctx<'_>, req: &Message, mut resp: Message, mut a: Answer) -> Reply {
    if a.security == dns_core::answer::Security::Bogus && !req.metadata.checking_disabled {
        // RFC 4035 section 5.5: bogus data is not returned unless the client disabled checking.
        ctx.shared.metrics.dnssec_bogus.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        resp.metadata.response_code = ResponseCode::ServFail;
        resp.metadata.authoritative = false;
        let note = a.note.take().unwrap_or_else(|| "DNSSEC validation failed".into());
        let e = Ede::dnssec(&note);
        ctx.explain(&mut resp, e.code, &e.text);
        return ctx.finish(req, resp, a.source, Some(&note));
    }
    resp.metadata.response_code = a.rcode;
    resp.metadata.authoritative = false; // never AA for resolved data
    resp.answers = a.answers;
    resp.authorities = a.authority;
    resp.additionals = a.additional;
    let dnssec_ok = req.edns.as_ref().is_some_and(|e| e.flags().dnssec_ok);
    if !dnssec_ok {
        let strip =
            |v: &mut Vec<Record>| v.retain(|r| !matches!(r.record_type(), RecordType::RRSIG | RecordType::NSEC | RecordType::NSEC3));
        strip(&mut resp.answers);
        strip(&mut resp.authorities);
    }
    resp.metadata.authentic_data = a.security == dns_core::answer::Security::Secure && (dnssec_ok || req.metadata.authentic_data);
    match a.security {
        dns_core::answer::Security::Secure => ctx.shared.metrics.dnssec_secure.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        dns_core::answer::Security::Insecure => ctx.shared.metrics.dnssec_insecure.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        dns_core::answer::Security::Bogus => ctx.shared.metrics.dnssec_bogus.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        dns_core::answer::Security::Indeterminate => 0,
    };
    if a.source == Source::Forward || a.source == Source::Recursive {
        if a.rcode == ResponseCode::ServFail {
            ctx.shared.metrics.upstream_errors.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        } else {
            ctx.shared.metrics.upstream_latency.observe(ctx.start.elapsed());
        }
    }
    let note = a.note.clone();
    match &a.ede {
        Some(e) => ctx.explain(&mut resp, e.code, &e.text),
        None if a.rcode == ResponseCode::ServFail && a.source == Source::Recursive => {
            ctx.explain(&mut resp, ede::NO_REACHABLE_AUTHORITY, note.as_deref().unwrap_or(""))
        }
        None if a.rcode == ResponseCode::Refused => ctx.explain(&mut resp, ede::NOT_AUTHORITATIVE, "no such zone here"),
        None => {}
    }
    ctx.finish(req, resp, a.source, note.as_deref())
}

fn xfr_refuse(ctx: &Ctx<'_>, req: &Message, mut resp: Message, rcode: ResponseCode, why: &str) -> Reply {
    ctx.shared.metrics.xfr_out_refused.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    tracing::warn!(client = %ctx.client, zone = %req.queries[0].name, reason = why, "zone transfer refused");
    resp.metadata.response_code = rcode;
    let code = match rcode {
        ResponseCode::NotAuth => ede::NOT_AUTHORITATIVE,
        ResponseCode::Refused => ede::PROHIBITED,
        _ => ede::NOT_READY,
    };
    ctx.explain(&mut resp, code, why);
    ctx.finish(req, resp, Source::Refused, Some(why))
}

fn handle_xfr(ctx: &Ctx<'_>, req: &Message, mut resp: Message) -> Reply {
    let q = &req.queries[0];
    let rt = &ctx.rt;
    let Some(entry) = rt.zones.get(&q.name) else {
        return xfr_refuse(ctx, req, resp, ResponseCode::NotAuth, "not authoritative for zone");
    };
    // Authorisation: ACL, plus TSIG with the configured key when one is set.
    let ip = ctx.ip();
    let acl_ok = entry.transfer_allowed_from(ip);
    let allowed = match (&entry.transfer_key, &ctx.tsig) {
        (Some(k), TsigStatus::Valid { key, .. }) => key.name == k.name && (entry.transfer_acl.is_empty() || acl_ok),
        (Some(_), _) => false,
        (None, _) => acl_ok,
    };
    if !allowed {
        return xfr_refuse(ctx, req, resp, ResponseCode::Refused, "client not authorised for transfer");
    }
    if entry.config.transfer_require_tls && !ctx.transport.private_transfer() {
        return xfr_refuse(ctx, req, resp, ResponseCode::Refused, "zone is transferred only over TLS 1.3 or QUIC");
    }
    let Some(zone) = entry.current() else {
        return xfr_refuse(ctx, req, resp, ResponseCode::ServFail, "zone not loaded");
    };
    let start = Instant::now();
    let (records, kind) = if q.query_type == RecordType::AXFR {
        if ctx.transport == Transport::Udp {
            return xfr_refuse(ctx, req, resp, ResponseCode::Refused, "AXFR over UDP");
        }
        (dns_authoritative::xfr::axfr_records(&zone), "AXFR")
    } else {
        let client_serial = req.authorities.iter().find_map(|r| match &r.data {
            RData::SOA(s) => Some(s.serial),
            _ => None,
        });
        let Some(cs) = client_serial else {
            resp.metadata.response_code = ResponseCode::FormErr;
            return ctx.finish(req, resp, Source::Authoritative, Some("IXFR without SOA"));
        };
        let journal = entry.journal.lock().unwrap_or_else(|e| e.into_inner());
        let (recs, incremental) = dns_authoritative::xfr::ixfr_records(&zone, &journal, cs);
        drop(journal);
        if ctx.transport == Transport::Udp && recs.len() > 1 {
            // Too big for UDP: tell the client to retry over TCP (RFC 1995 section 2).
            resp.metadata.authoritative = true;
            resp.answers.push(zone.soa().clone());
            return ctx.finish(req, resp, Source::Authoritative, Some("IXFR via TCP"));
        }
        (recs, if incremental { "IXFR" } else { "IXFR(AXFR-style)" })
    };
    let count = records.len();
    let messages = dns_authoritative::xfr::chunk(req, records);
    let mut out = Vec::with_capacity(messages.len());
    let mut signer = match &ctx.tsig {
        TsigStatus::Valid { key, mac } => Some(ResponseSigner::new(key.clone(), mac.clone())),
        _ => None,
    };
    for mut m in messages {
        let b = match signer.as_mut() {
            Some(s) => s.sign(&mut m).ok(),
            None => m.to_vec().ok(),
        };
        match b {
            Some(b) => out.push(b),
            None => return xfr_refuse(ctx, req, wire::response_for(req), ResponseCode::ServFail, "encoding failed"),
        }
    }
    ctx.shared.metrics.xfr_out_ok.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    ctx.shared.metrics.response("NOERROR", "authoritative", start.elapsed());
    tracing::info!(zone = %entry.name, client = %ctx.client, kind, records = count, serial = zone.serial(), "zone transfer served");
    entry.record_transfer(TransferEvent {
        time_unix: dns_core::tsig::now(),
        direction: "out",
        kind: kind.into(),
        peer: ctx.client.to_string(),
        serial: Some(zone.serial()),
        records: count,
        ok: true,
        error: None,
        duration_ms: start.elapsed().as_millis() as u64,
    });
    // an up-to-date IXFR client asks over UDP and expects its answer there
    if ctx.transport == Transport::Udp && out.len() == 1 {
        return Reply::One(out.remove(0));
    }
    Reply::Many(out)
}

fn handle_notify(ctx: &Ctx<'_>, req: &Message, mut resp: Message) -> Reply {
    let q = &req.queries[0];
    resp.metadata.authoritative = true;
    let entry = ctx.rt.zones.get(&q.name).filter(|e| e.kind == ZoneKind::Secondary);
    let Some(entry) = entry else {
        ctx.shared.metrics.notify_refused.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        resp.metadata.response_code = ResponseCode::NotAuth;
        return ctx.finish(req, resp, Source::Refused, Some("NOTIFY for unknown zone"));
    };
    let ip = ctx.ip();
    let key_required = entry.client_key.is_some();
    let key_ok = match (&entry.client_key, &ctx.tsig) {
        (Some(k), TsigStatus::Valid { key, .. }) => key.name == k.name,
        (Some(_), _) => false,
        (None, _) => true,
    };
    // Accept from allowed sources; with a TSIG key configured a correctly signed NOTIFY is also accepted.
    if !(entry.notify_allowed_from(ip) && (key_ok || !key_required) || key_required && key_ok) {
        ctx.shared.metrics.notify_refused.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        tracing::warn!(zone = %entry.name, client = %ctx.client, "NOTIFY refused");
        resp.metadata.response_code = ResponseCode::Refused;
        ctx.explain(&mut resp, ede::PROHIBITED, "NOTIFY not allowed from this address");
        return ctx.finish(req, resp, Source::Refused, Some("NOTIFY not allowed"));
    }
    ctx.shared.metrics.notify_received.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    tracing::info!(zone = %entry.name, client = %ctx.client, "NOTIFY received; scheduling refresh");
    entry.refresh_trigger.notify_one();
    ctx.finish(req, resp, Source::Authoritative, None)
}

/// Relay an UPDATE to the zone's primaries over TCP and return the primary's answer.
async fn forward_update(ctx: &Ctx<'_>, entry: &dns_authoritative::ZoneEntry, raw: &[u8], req: &Message, mut resp: Message) -> Reply {
    let actor = format!("forwarded for {}", ctx.client.ip());
    // the way the zone comes from the primary is also the way changes go there
    let tls = match entry.transfer_tls.as_ref().map(|t| t.target()).transpose() {
        Ok(t) => t,
        Err(e) => {
            tracing::error!(zone = %entry.name, error = %e, "UPDATE forwarding failed");
            resp.metadata.response_code = ResponseCode::ServFail;
            return ctx.finish(req, resp, Source::Forward, Some("UPDATE forwarding: TLS settings"));
        }
    };
    for p in &entry.config.primaries {
        match dns_core::client::stream_exchange_raw(*p, tls.as_ref(), raw, Duration::from_secs(5)).await {
            Ok(answer) if answer.len() >= 12 && answer[..2] == raw[..2] && answer[2] & 0x80 != 0 => {
                let rcode = answer[3] & 0x0f;
                ctx.shared.audit.record(
                    &actor,
                    "dns-update-forward",
                    &entry.name.to_string(),
                    if rcode == 0 { "ok" } else { "refused" },
                    &format!("primary {p}, rcode {rcode}"),
                );
                if rcode == 0 {
                    ctx.shared.metrics.updates_ok.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    entry.refresh_trigger.notify_one(); // pick the change up without waiting for NOTIFY
                } else {
                    ctx.shared.metrics.updates_refused.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                ctx.shared.metrics.response(if rcode == 0 { "NOERROR" } else { "OTHER" }, Source::Forward.as_str(), ctx.start.elapsed());
                return Reply::One(answer);
            }
            Ok(_) => tracing::warn!(zone = %entry.name, primary = %p, "UPDATE forwarding: invalid answer from the primary"),
            Err(e) => tracing::warn!(zone = %entry.name, primary = %p, error = %e, "UPDATE forwarding failed"),
        }
    }
    ctx.shared.audit.record(&actor, "dns-update-forward", &entry.name.to_string(), "error", "no primary answered");
    resp.metadata.response_code = ResponseCode::ServFail;
    ctx.finish(req, resp, Source::Forward, Some("UPDATE forwarding: no primary answered"))
}

fn handle_update(ctx: &Ctx<'_>, req: &Message, mut resp: Message) -> Reply {
    let q = &req.queries[0];
    resp.answers.clear();
    let Some(entry) = ctx.rt.zones.get(&q.name) else {
        resp.metadata.response_code = ResponseCode::NotAuth;
        ctx.shared.metrics.updates_refused.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        return ctx.finish(req, resp, Source::Refused, Some("UPDATE for unknown zone"));
    };
    let actor = match &ctx.tsig {
        TsigStatus::Valid { key, .. } => format!("tsig:{} from {}", key.name, ctx.client.ip()),
        _ => format!("unsigned from {}", ctx.client.ip()),
    };
    let signer = match &ctx.tsig {
        TsigStatus::Valid { key, .. } => Some(&key.name),
        _ => None,
    };
    let who = dns_authoritative::update::Requester { signer, addr_ok: entry.update_allowed_from(ctx.ip()) };
    let outcome = dns_authoritative::update::apply(&entry, req, who);
    resp.metadata.response_code = outcome.rcode;
    let ok = outcome.rcode == ResponseCode::NoError;
    ctx.shared.audit.record(
        &actor,
        "dns-update",
        &entry.name.to_string(),
        if ok { "ok" } else { "refused" },
        &format!("{} (+{} -{} serial {:?})", outcome.reason, outcome.added, outcome.removed, outcome.new_serial),
    );
    if ok {
        ctx.shared.metrics.updates_ok.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if outcome.added + outcome.removed > 0 {
            entry.send_notifies();
        }
    } else {
        ctx.shared.metrics.updates_refused.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    ctx.finish(req, resp, Source::Authoritative, Some(&outcome.reason))
}
