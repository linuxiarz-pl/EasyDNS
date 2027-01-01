//! Cache of complete, encoded responses ("packet cache").
//!
//! A repeated query is answered by copying the stored response bytes and patching the
//! message ID, the case of the question name (resolvers randomise it, "0x20") and - for
//! data that did not come from a local zone - the TTLs, which are lowered by the time
//! the response spent in the cache. No parsing, policy evaluation, zone lookup or
//! encoding happens on a hit, and the UDP listener answers hits inline without spawning
//! a task. This is the main per-core speed-up of the authoritative fast path.
//!
//! Correctness rules:
//! * The key is the whole query after the ID (flags, question with a lower-cased name,
//!   EDNS record incl. DO bit, UDP size and options) plus a **client profile**: the view,
//!   whether the client may use recursion, whether it is exempt from block lists, which
//!   client-restricted forward rules match it, and whether the transport is UDP or a
//!   stream. Two clients with the same profile get byte-identical answers from the slow
//!   path, so sharing is safe.
//! * Only plain queries are cached: opcode QUERY, one question, no answer/authority
//!   records and at most one additional record, which must be OPT - so TSIG-signed
//!   requests always take the slow path. Only NOERROR/NXDOMAIN responses are stored.
//! * Entries are invalidated by a server-scoped generation that changes whenever one
//!   of that server's zone snapshots is published or a zone expires, and when the
//!   configuration is reloaded or the cache is flushed. Independent server instances
//!   do not invalidate each other's packet caches.
//! * Answers from local zones live at most `authoritative_max_age`; resolved and
//!   forwarded answers at most their smallest TTL (capped at 60 s), with TTLs counted down.
//! * Memory is bounded by `max_entries` (LRU per shard). Once a shard is one
//!   eighth full it takes a new answer only when its query comes for the second time: names
//!   asked once (random names, scans) would push out the popular ones, and cost memory and
//!   the work of storing for nothing.
use std::hash::BuildHasher;
use std::sync::atomic::{AtomicU64, Ordering::{Acquire, Relaxed}};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use foldhash::quality::RandomState;
use lru::LruCache;

const SHARDS: usize = 16;
/// Upper bound for how long a resolved answer is reused (TTLs are counted down anyway).
const MAX_RESOLVED_AGE: u32 = 60;
/// Largest response kept.
const MAX_RESPONSE: usize = 4096;

/// How a stored response may be reused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// From local zone data: TTLs are fixed; invalidated by zone changes.
    Authoritative,
    /// Resolved/forwarded/cached data: TTLs are decremented while cached.
    Resolved,
}

#[derive(Debug)]
struct Entry {
    /// The key, the response and the offsets of the 32-bit TTL fields of all non-OPT records
    /// (native-endian `u16`), one after the other: a single block of memory per entry.
    data: Box<[u8]>,
    /// Where the response starts and ends in `data`.
    response: (u16, u16),
    /// End of the question section (the part copied from the query on a hit).
    question_end: u16,
    stored: Instant,
    max_age: u32,
    decrement: bool,
    generation: u64,
    rcode: &'static str,
    source: &'static str,
    zone: Option<Arc<AtomicU64>>,
}

impl Entry {
    fn response(&self) -> &[u8] {
        &self.data[usize::from(self.response.0)..usize::from(self.response.1)]
    }
    fn ttl_offsets(&self) -> impl Iterator<Item = usize> {
        self.data[usize::from(self.response.1)..].as_chunks::<2>().0.iter().map(|b| usize::from(u16::from_ne_bytes(*b)))
    }
}

/// An entry in the map, found by its key.
struct Item(Arc<Entry>);

impl Item {
    fn key(&self) -> &[u8] {
        &self.0.data[..usize::from(self.0.response.0)]
    }
}
impl std::borrow::Borrow<[u8]> for Item {
    fn borrow(&self) -> &[u8] {
        self.key()
    }
}
impl std::hash::Hash for Item {
    fn hash<H: std::hash::Hasher>(&self, h: &mut H) {
        self.key().hash(h);
    }
}
impl PartialEq for Item {
    fn eq(&self, o: &Self) -> bool {
        self.key() == o.key()
    }
}
impl Eq for Item {}

struct Shard {
    /// Grows with use up to `cap`: a bounded `LruCache` would take the memory for its table at once.
    entries: LruCache<Item, ()>,
    cap: usize,
    /// Hashes of queries turned away, each in the slot it points to.
    seen: Box<[u32]>,
}

impl Shard {
    fn new(cap: usize) -> Self {
        Self { entries: LruCache::unbounded(), cap, seen: vec![0; (cap * 2).next_power_of_two()].into() }
    }

    /// Whether an answer to the query with this hash is worth a place now.
    fn admits(&mut self, hash: u64) -> bool {
        if self.entries.len() < self.cap / 8 {
            return true;
        }
        let mark = (hash >> 32) as u32 | 1;
        let i = (hash >> 4) as usize & (self.seen.len() - 1);
        std::mem::replace(&mut self.seen[i], mark) == mark
    }
}

/// Counters for metrics and status.
#[derive(Debug, Default)]
pub struct PacketCacheStats {
    pub hits: AtomicU64,
    pub misses: AtomicU64,
    pub inserts: AtomicU64,
}

/// How a response being stored may be reused, and its metric labels.
#[derive(Debug, Clone)]
pub struct StoreMeta {
    pub kind: Kind,
    /// From [`PacketCache::current_generation`], read before the answer was computed.
    pub generation: u64,
    pub rcode: &'static str,
    pub source: &'static str,
    /// Query counter of the local zone that answered; hits keep counting there.
    pub zone: Option<Arc<AtomicU64>>,
}

/// A hit: response bytes ready to send, plus labels for metrics.
#[derive(Debug)]
pub struct Hit {
    pub bytes: Vec<u8>,
    pub qtype: u16,
    pub rcode: &'static str,
    pub source: &'static str,
    /// End of the wire-format QNAME (exclusive). The cache already parsed the
    /// question, so logging does not need to parse the whole DNS request again.
    pub qname_end: usize,
}

pub struct PacketCache {
    shards: Box<[Mutex<Shard>]>,
    hasher: RandomState,
    /// Local part of the generation (reloads, flushes); combined with the zone generation.
    local_generation: AtomicU64,
    /// Shared with the owning server's ZoneStore; not process-global.
    zone_generation: Arc<AtomicU64>,
    authoritative_max_age: u32,
    pub stats: PacketCacheStats,
}

/// Parsed facts about a cacheable query.
struct QueryShape {
    /// End of the question section.
    question_end: usize,
    qtype: u16,
}

/// Validate that `raw` is a plain, cacheable query and find its question.
fn query_shape(raw: &[u8]) -> Option<QueryShape> {
    if raw.len() < 17 || raw.len() > 1024 {
        return None;
    }
    let flags = u16::from_be_bytes([raw[2], raw[3]]);
    // QR=0, opcode QUERY (0)
    if flags & 0x8000 != 0 || (flags >> 11) & 0xF != 0 {
        return None;
    }
    let count = |i: usize| u16::from_be_bytes([raw[i], raw[i + 1]]);
    if count(4) != 1 || count(6) != 0 || count(8) != 0 || count(10) > 1 {
        return None;
    }
    // question name: plain labels only (queries are not compressed)
    let mut i = 12;
    loop {
        let len = *raw.get(i)? as usize;
        if len == 0 {
            i += 1;
            break;
        }
        if len > 63 {
            return None;
        }
        i += 1 + len;
    }
    let qtype = u16::from_be_bytes([*raw.get(i)?, *raw.get(i + 1)?]);
    let qclass = u16::from_be_bytes([*raw.get(i + 2)?, *raw.get(i + 3)?]);
    let question_end = i + 4;
    // IN only; no zone transfers, OPT, TSIG or meta types
    if qclass != 1 || matches!(qtype, 251 | 252 | 41 | 250 | 249) {
        return None;
    }
    if count(10) == 1 {
        // the additional record must be OPT: root name, type 41
        if raw.get(question_end..question_end + 3)? != [0, 0, 41] {
            return None;
        }
        // ...and must end exactly at the end of the packet
        let rdlen = u16::from_be_bytes([*raw.get(question_end + 9)?, *raw.get(question_end + 10)?]) as usize;
        if question_end + 11 + rdlen != raw.len() {
            return None;
        }
    } else if raw.len() != question_end {
        return None;
    }
    Some(QueryShape { question_end, qtype })
}

/// Skip a (possibly compressed) name in a message; returns the offset after it.
fn skip_name(m: &[u8], mut i: usize) -> Option<usize> {
    loop {
        let b = *m.get(i)?;
        match b & 0xC0 {
            0x00 if b == 0 => return Some(i + 1),
            0x00 => i += 1 + b as usize,
            0xC0 => return Some(i + 2),
            _ => return None,
        }
    }
}

/// Offsets of TTL fields (except OPT) and the smallest TTL in a response.
fn ttl_layout(m: &[u8], question_end: usize) -> Option<(Vec<u16>, u32)> {
    let count = |i: usize| -> Option<usize> { Some(u16::from_be_bytes([*m.get(i)?, *m.get(i + 1)?]) as usize) };
    let total = count(6)? + count(8)? + count(10)?;
    let mut i = question_end;
    let mut offsets = Vec::with_capacity(total);
    let mut min_ttl = u32::MAX;
    for _ in 0..total {
        i = skip_name(m, i)?;
        let rtype = u16::from_be_bytes([*m.get(i)?, *m.get(i + 1)?]);
        let ttl_at = i + 4;
        let ttl = u32::from_be_bytes(m.get(ttl_at..ttl_at + 4)?.try_into().ok()?);
        let rdlen = u16::from_be_bytes([*m.get(i + 8)?, *m.get(i + 9)?]) as usize;
        if rtype != 41 {
            offsets.push(u16::try_from(ttl_at).ok()?);
            min_ttl = min_ttl.min(ttl);
        }
        i += 10 + rdlen;
        if i > m.len() {
            return None;
        }
    }
    (i == m.len()).then_some((offsets, min_ttl))
}

impl PacketCache {
    /// `max_entries == 0` disables the cache.
    pub fn new(max_entries: usize, authoritative_max_age: Duration) -> Self {
        Self::with_zone_generation(max_entries, authoritative_max_age, Arc::new(AtomicU64::new(1)))
    }

    /// Bind invalidation to the server's own zone generation (including future reloads).
    pub fn with_zone_generation(max_entries: usize, authoritative_max_age: Duration, zone_generation: Arc<AtomicU64>) -> Self {
        let n = if max_entries == 0 { 0 } else { (max_entries / 64).clamp(1, SHARDS).next_power_of_two().min(SHARDS) };
        let shards = (0..n)
            .map(|i| {
                let cap = max_entries / n + usize::from(i < max_entries % n);
                Mutex::new(Shard::new(cap.max(1)))
            })
            .collect();
        Self {
            shards,
            hasher: RandomState::default(),
            local_generation: AtomicU64::new(0),
            zone_generation,
            authoritative_max_age: authoritative_max_age.as_secs().min(u64::from(u32::MAX)) as u32,
            stats: PacketCacheStats::default(),
        }
    }

    pub fn enabled(&self) -> bool {
        !self.shards.is_empty()
    }

    fn generation(&self) -> u64 {
        // the two counters only ever grow; any change of either invalidates
        self.local_generation.load(Relaxed).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ self.zone_generation.load(Acquire)
    }

    /// Drop everything (configuration reload, cache flush).
    pub fn invalidate(&self) {
        self.local_generation.fetch_add(1, Relaxed);
    }

    pub fn len(&self) -> usize {
        self.shards.iter().map(|s| s.lock().unwrap_or_else(|e| e.into_inner()).entries.len()).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Write the key of a query to `k`, which has `raw.len() + 6` bytes.
    fn write_key(k: &mut [u8], raw: &[u8], shape: &QueryShape, profile: u64) {
        k[..8].copy_from_slice(&profile.to_be_bytes());
        k[8..].copy_from_slice(&raw[2..]);
        k[18..shape.question_end + 6].make_ascii_lowercase();
    }

    fn shard(&self, hash: u64) -> std::sync::MutexGuard<'_, Shard> {
        let i = (hash as usize) & (self.shards.len() - 1);
        self.shards[i].lock().unwrap_or_else(|e| e.into_inner())
    }

    #[cfg(test)]
    fn lookup(&self, raw: &[u8], profile: u64) -> Option<Hit> {
        self.lookup_at(raw, profile, Instant::now())
    }

    /// Answer `raw` from the cache, if possible. `now`: the time the caller has read already.
    pub fn lookup_at(&self, raw: &[u8], profile: u64, now: Instant) -> Option<Hit> {
        if !self.enabled() {
            return None;
        }
        let shape = query_shape(raw)?;
        let (mut short, mut long);
        let key: &mut [u8] = if raw.len() + 6 <= 256 {
            short = [0; 256];
            &mut short[..raw.len() + 6]
        } else {
            long = vec![0; raw.len() + 6];
            &mut long
        };
        Self::write_key(key, raw, &shape, profile);
        let key: &[u8] = key;
        let generation = self.generation();
        let entry = {
            let mut s = self.shard(self.hasher.hash_one(key));
            match s.entries.get_key_value(key).map(|(i, ())| &i.0) {
                Some(e) if e.generation == generation && now.saturating_duration_since(e.stored).as_secs() < u64::from(e.max_age) => Arc::clone(e),
                found => {
                    if found.is_some() {
                        s.entries.pop(key);
                    }
                    drop(s);
                    self.stats.misses.fetch_add(1, Relaxed);
                    return None;
                }
            }
        };
        let mut out = entry.response().to_vec();
        out[0] = raw[0];
        out[1] = raw[1];
        // the question as the client sent it (same length; only letter case can differ)
        let qe = usize::from(entry.question_end);
        if qe == shape.question_end {
            out[12..qe].copy_from_slice(&raw[12..qe]);
        }
        if entry.decrement {
            let age = now.saturating_duration_since(entry.stored).as_secs() as u32;
            for o in entry.ttl_offsets() {
                let ttl = u32::from_be_bytes([out[o], out[o + 1], out[o + 2], out[o + 3]]);
                out[o..o + 4].copy_from_slice(&ttl.saturating_sub(age).to_be_bytes());
            }
        }
        self.stats.hits.fetch_add(1, Relaxed);
        if let Some(z) = &entry.zone {
            z.fetch_add(1, Relaxed);
        }
        Some(Hit { bytes: out, qtype: shape.qtype, rcode: entry.rcode, source: entry.source,
            qname_end: shape.question_end - 4 })
    }

    /// Remember the response to `raw`. `meta.generation` must be taken *before* the response
    /// was computed, so a zone change during the computation is never cached as current.
    pub fn store(&self, raw: &[u8], profile: u64, response: &[u8], meta: StoreMeta) {
        let StoreMeta { kind, generation, rcode, source, zone } = meta;
        if !self.enabled() || response.len() > MAX_RESPONSE || response.len() < 12 {
            return;
        }
        let Some(shape) = query_shape(raw) else { return };
        // response question must mirror the query (it always does for our encoder)
        if response.get(12..shape.question_end).map(|q| q.eq_ignore_ascii_case(&raw[12..shape.question_end])) != Some(true) {
            return;
        }
        let Some((offsets, min_ttl)) = ttl_layout(response, shape.question_end) else { return };
        let max_age = match kind {
            Kind::Authoritative => self.authoritative_max_age,
            Kind::Resolved if offsets.is_empty() => 5, // negative answer without SOA: keep briefly
            Kind::Resolved => min_ttl.min(MAX_RESOLVED_AGE),
        };
        if max_age == 0 {
            return;
        }
        let split = raw.len() + 6;
        let mut data = Vec::with_capacity(split + response.len() + 2 * offsets.len());
        data.resize(split, 0);
        Self::write_key(&mut data, raw, &shape, profile);
        let hash = self.hasher.hash_one(&data[..]);
        if !self.shard(hash).admits(hash) {
            return;
        }
        data.extend_from_slice(response);
        data.extend(offsets.iter().flat_map(|o| o.to_ne_bytes()));
        let entry = Item(Arc::new(Entry {
            data: data.into_boxed_slice(),
            response: (split as u16, (split + response.len()) as u16), // at most 1030 and 5126
            question_end: shape.question_end as u16,
            stored: Instant::now(),
            max_age,
            decrement: kind == Kind::Resolved,
            generation,
            rcode,
            source,
            zone,
        }));
        let evicted = {
            let mut s = self.shard(hash);
            // taken out first: the map would keep the old entry as the key
            let old = s.entries.pop_entry(entry.key());
            s.entries.push(entry, ());
            if s.entries.len() > s.cap { s.entries.pop_lru() } else { old }
        };
        drop(evicted); // the lock is free by now
        self.stats.inserts.fetch_add(1, Relaxed);
    }

    /// Prometheus text for the packet cache.
    pub fn render_metrics(&self) -> String {
        let mut s = String::new();
        for (name, help, v) in [
            ("dns_answer_cache_hits_total", "Queries answered from the encoded-answer cache", &self.stats.hits),
            ("dns_answer_cache_misses_total", "Cacheable queries not found in the encoded-answer cache", &self.stats.misses),
            ("dns_answer_cache_inserts_total", "Answers stored in the encoded-answer cache", &self.stats.inserts),
        ] {
            s.push_str(&format!("# HELP {name} {help}\n# TYPE {name} counter\n{name} {}\n", v.load(Relaxed)));
        }
        s.push_str(&format!(
            "# HELP dns_answer_cache_entries Entries in the encoded-answer cache\n# TYPE dns_answer_cache_entries gauge\ndns_answer_cache_entries {}\n",
            self.len()
        ));
        s
    }

    /// Generation to pass to [`PacketCache::store`] (read before computing an answer).
    pub fn current_generation(&self) -> u64 {
        self.generation()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use dns_core::client::{QueryOptions, build_query};
    use dns_core::proto::op::{Message, ResponseCode};
    use dns_core::proto::rr::rdata::A;
    use dns_core::proto::rr::{Name, RData, Record, RecordType};
    use dns_core::proto::serialize::binary::BinDecodable;

    fn query(name: &str, dnssec: bool) -> Vec<u8> {
        let o = QueryOptions { dnssec_ok: dnssec, ..Default::default() };
        build_query(&Name::from_ascii(name).unwrap(), RecordType::A, &o).to_vec().unwrap()
    }

    fn response(q: &[u8], ttl: u32) -> Vec<u8> {
        let m = Message::from_vec(q).unwrap();
        let mut r = dns_core::wire::response_for(&m);
        r.metadata.response_code = ResponseCode::NoError;
        r.answers.push(Record::from_rdata(m.queries[0].name.clone(), ttl, RData::A(A::new(192, 0, 2, 1))));
        r.to_vec().unwrap()
    }

    #[test]
    fn hit_patches_id_case_and_ttl() {
        let c = PacketCache::new(1000, Duration::from_secs(30));
        let q = query("www.example.com.", false);
        let g = c.current_generation();
        c.store(&q, 1, &response(&q, 300), StoreMeta { kind: Kind::Resolved, generation: g, rcode: "NOERROR", source: "recursive", zone: None });
        // same question, other ID and 0x20 case
        let mut q2 = query("WwW.ExAmPlE.CoM.", false);
        q2[0] = 0xAB;
        q2[1] = 0xCD;
        let hit = c.lookup(&q2, 1).unwrap();
        let m = Message::from_vec(&hit.bytes).unwrap();
        assert_eq!(m.metadata.id, 0xABCD);
        assert_eq!(m.queries[0].name.to_ascii(), "WwW.ExAmPlE.CoM.");
        assert!(m.answers[0].ttl <= 300 && m.answers[0].ttl >= 299);
        assert_eq!(hit.qtype, 1);
        // Use the already parsed QNAME boundary when logging a cache hit;
        // no need to re-run fastpath::parse on the complete wire packet.
        let qname = Name::from_bytes(&q2[12..hit.qname_end]).unwrap();
        assert_eq!(qname.to_ascii(), "WwW.ExAmPlE.CoM.");
        // other profile, DO bit or name: miss
        assert!(c.lookup(&q2, 2).is_none());
        assert!(c.lookup(&query("www.example.com.", true), 1).is_none());
        assert!(c.lookup(&query("mail.example.com.", false), 1).is_none());
    }

    #[test]
    fn generation_and_age_invalidate() {
        let c = PacketCache::new(1000, Duration::from_secs(30));
        let q = query("a.example.", false);
        c.store(
            &q,
            0,
            &response(&q, 300),
            StoreMeta { kind: Kind::Authoritative, generation: c.current_generation(), rcode: "NOERROR", source: "authoritative", zone: None },
        );
        assert!(c.lookup(&q, 0).is_some());
        c.invalidate();
        assert!(c.lookup(&q, 0).is_none());
        // stored with a stale generation (zone changed while computing): never served
        let g = c.current_generation();
        c.invalidate();
        c.store(
            &q,
            0,
            &response(&q, 300),
            StoreMeta { kind: Kind::Authoritative, generation: g, rcode: "NOERROR", source: "authoritative", zone: None },
        );
        assert!(c.lookup(&q, 0).is_none());
        // TTL 0 is not cached
        c.store(
            &q,
            0,
            &response(&q, 0),
            StoreMeta { kind: Kind::Resolved, generation: c.current_generation(), rcode: "NOERROR", source: "recursive", zone: None },
        );
        assert!(c.lookup(&q, 0).is_none());
        // authoritative TTLs are not changed
        c.store(
            &q,
            0,
            &response(&q, 300),
            StoreMeta { kind: Kind::Authoritative, generation: c.current_generation(), rcode: "NOERROR", source: "authoritative", zone: None },
        );
        assert_eq!(Message::from_vec(&c.lookup(&q, 0).unwrap().bytes).unwrap().answers[0].ttl, 300);
    }

    #[test]
    fn only_plain_queries_are_cacheable() {
        let q = query("x.example.", false);
        assert!(query_shape(&q).is_some());
        let mut resp_flag = q.clone();
        resp_flag[2] |= 0x80; // QR=1
        assert!(query_shape(&resp_flag).is_none());
        let mut notify = q.clone();
        notify[2] |= 4 << 3; // opcode NOTIFY
        assert!(query_shape(&notify).is_none());
        let mut trailing = query("x.example.", false);
        trailing.extend_from_slice(&[1, 2, 3]); // garbage, no additional record declared
        assert!(query_shape(&trailing).is_none());
        // a TSIG-signed query has an additional record that is not OPT
        let key = dns_core::tsig::TsigKey::new("k", "hmac-sha256", "c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0").unwrap();
        let mut m = Message::from_vec(&query("x.example.", false)).unwrap();
        m.edns = None;
        let signed = key.sign_request(&mut m).unwrap();
        assert!(query_shape(&signed).is_none());
        let c = PacketCache::new(0, Duration::from_secs(1));
        assert!(!c.enabled() && c.lookup(&q, 0).is_none());
    }

    #[test]
    fn bounded_memory() {
        let c = PacketCache::new(256, Duration::from_secs(30));
        for i in 0..5000 {
            let q = query(&format!("h{i}.example."), false);
            c.store(
                &q,
                0,
                &response(&q, 300),
                StoreMeta { kind: Kind::Resolved, generation: c.current_generation(), rcode: "NOERROR", source: "recursive", zone: None },
            );
        }
        assert!(c.len() <= 256 / 8, "asked once each: {}", c.len());
        for i in (0..2000).flat_map(|i| [i, i]) {
            let q = query(&format!("t{i}.example."), false);
            let meta = StoreMeta { kind: Kind::Resolved, generation: c.current_generation(), rcode: "NOERROR", source: "recursive", zone: None };
            c.store(&q, 0, &response(&q, 300), meta);
        }
        assert_eq!(c.len(), 256);
        // over an eighth full: a query gets its place when it comes again
        let inserts = c.stats.inserts.load(Relaxed);
        let q = query("again.example.", false);
        for cached in [false, true] {
            let meta = StoreMeta { kind: Kind::Resolved, generation: c.current_generation(), rcode: "NOERROR", source: "recursive", zone: None };
            c.store(&q, 0, &response(&q, 300), meta);
            assert_eq!(c.lookup(&q, 0).is_some(), cached);
        }
        assert_eq!(c.stats.inserts.load(Relaxed), inserts + 1);
        assert!(c.len() <= 256, "{}", c.len());
    }
}
