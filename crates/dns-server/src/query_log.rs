//! Sharded bounded query log. DNS workers enqueue raw values without serializing them,
//! and never touch files. Format workers feed one file writer to preserve whole log lines.
//! No global lock is acquired on the DNS query hot path.
use std::borrow::Cow;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dns_config::{QueryLogFormat, QueryLoggingConfig};
use dns_core::proto::rr::Name;
use dns_core::proto::serialize::binary::BinDecodable;
use serde::Serialize;
use serde_json::{Value, json};

#[derive(Default)]
struct Counters {
    written: AtomicU64,
    errors: AtomicU64,
    last_write_unix_ms: AtomicU64,
}

/// Queue-depth accounting is sharded too: a single global pending counter
/// otherwise bounces between DNS and formatter/writer cores for every log row.
#[derive(Default)]
#[repr(align(64))]
struct ShardCounters {
    pending: AtomicUsize,
    dropped: AtomicU64,
}

const ALLOWED: u8 = 1;
const BLOCKED: u8 = 2;
const CACHED: u8 = 4;
const ERRORS: u8 = 8;

// A stable shard per DNS worker avoids a single global producer lock.
static NEXT_PRODUCER_ID: AtomicUsize = AtomicUsize::new(0);
std::thread_local! {
    static PRODUCER_ID: usize = NEXT_PRODUCER_ID.fetch_add(1, Ordering::Relaxed);
}

// Short DNS QNAMEs are copied directly into the queued event (no heap
// allocation or `Name::to_string()` on DNS workers). Long names use one boxed
// slice. The formatter uses the same Name::Display rules as before.
const INLINE_QNAME: usize = 64;
enum RawName {
    Text(String),
    WireInline { len: u8, data: [u8; INLINE_QNAME] },
    WireLong(Box<[u8]>),
}

impl RawName {
    fn from_wire(wire: &[u8]) -> Self {
        if wire.len() <= INLINE_QNAME {
            let mut data = [0; INLINE_QNAME];
            data[..wire.len()].copy_from_slice(wire);
            Self::WireInline { len: wire.len() as u8, data }
        } else {
            Self::WireLong(wire.into())
        }
    }

    fn formatted(&self) -> Result<Cow<'_, str>, String> {
        let wire: &[u8] = match self {
            Self::Text(text) => return Ok(Cow::Borrowed(text)),
            Self::WireInline { len, data } => &data[..usize::from(*len)],
            Self::WireLong(data) => data,
        };
        let name = Name::from_bytes(wire).map_err(|e| e.to_string())?;
        Ok(Cow::Owned(name.to_string()))
    }
}

// UTC formatting, QNAME decoding, anonymization and JSON serialization are
// performed by the formatter threads, not the DNS response workers.
struct RawEvent {
    timestamp_ms: u64,
    client: IpAddr,
    qname: RawName,
    // Hot DNS paths pass static labels (zero allocations). Administrative/test
    // callers may still provide dynamic strings without leaking their memory.
    qtype: Cow<'static, str>,
    rcode: Cow<'static, str>,
    source: Cow<'static, str>,
    transport: Cow<'static, str>,
    latency_us: u64,
    note: Option<String>,
    cached: bool,
}

enum RawCommand {
    Event(RawEvent),
    Barrier(mpsc::Sender<()>),
}

enum Command {
    Event { line: String, shard: usize },
    Reopen(mpsc::Sender<Result<(), String>>),
}

struct State {
    config: QueryLoggingConfig,
    // Only administrative changes/reopen require this control sender.
    sender: Option<SyncSender<Command>>,
}

#[repr(align(64))]
struct Shard {
    sender: RwLock<Option<SyncSender<RawCommand>>>,
    counters: Arc<ShardCounters>,
    // Per-worker counters avoid a cache-line hotspot at high sampling ratios.
    sample_sequence: AtomicU64,
    sampled_out: AtomicU64,
}

pub struct QueryLog {
    data_dir: PathBuf,
    state: Mutex<State>,
    // No shard objects, channels, threads or log files are created until a
    // configuration actually selects a category. Once initialized, shards are
    // retained so runtime enable/disable never invalidates concurrent readers.
    shards: OnceLock<Vec<Shard>>,
    shard_count: usize,
    // Zero = disabled; one acquire load replaces separate enabled + mask loads.
    active_mask: AtomicU8,
    // Effective writer activity; the requested enabled flag lives in State.
    enabled: AtomicBool,
    sample_every: AtomicU32,
    counters: Arc<Counters>,
}

/// One row in a query log. Versions allow clients to evolve without guessing fields.
#[derive(Debug, Serialize)]
pub struct QueryEvent<'a> {
    pub schema_version: u8,
    pub timestamp: String,
    pub client: String,
    pub qname: &'a str,
    pub qtype: &'a str,
    pub qclass: &'static str,
    pub rcode: &'a str,
    pub decision: &'static str,
    pub source: &'a str,
    pub transport: &'a str,
    pub latency_us: u64,
    pub cached: bool,
    pub blocked_by: Option<&'a str>,
}

#[derive(Debug, Default)]
pub struct TailFilter<'a> {
    pub qname: Option<&'a str>,
    pub qtype: Option<&'a str>,
    pub client: Option<&'a str>,
    pub rcode: Option<&'a str>,
    pub decision: Option<&'a str>,
    pub source: Option<&'a str>,
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64
}

// Gregorian conversion from civil date; avoids bringing a calendar dependency into the DNS hot path.
fn utc_timestamp(ms: u64) -> String {
    let secs = ms / 1000;
    let z = (secs / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    if month <= 2 { y += 1; }
    let sec = secs % 86_400;
    format!("{y:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z", sec / 3600, sec / 60 % 60, sec % 60, ms % 1000)
}

fn private_client(ip: IpAddr) -> String {
    match dns_policy::canonical_ip(ip) {
        IpAddr::V4(v) => { let o = v.octets(); format!("{}.{}.{}.0/24", o[0], o[1], o[2]) }
        IpAddr::V6(v) => { let o = v.segments(); format!("{:x}:{:x}:{:x}::/48", o[0], o[1], o[2]) }
    }
}

fn file_path(root: &Path, config: &QueryLoggingConfig) -> PathBuf {
    if config.path.is_absolute() { config.path.clone() } else { root.join(&config.path) }
}

fn open_file(path: &Path) -> Result<File, String> {
    if path.as_os_str().is_empty() { return Err("query log path is empty".into()); }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err("query log file must not be a symlink".into());
    }
    let file = OpenOptions::new().create(true).append(true).open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    #[cfg(unix)] {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(std::fs::Permissions::from_mode(0o640));
    }
    Ok(file)
}

fn writer_loop(
    rx: Receiver<Command>, file: File, path: PathBuf, config: QueryLoggingConfig,
    counters: Arc<Counters>, shards: Arc<Vec<Arc<ShardCounters>>>,
) {
    let mut writer = BufWriter::with_capacity(64 * 1024, file);
    let mut batch = 0usize;
    loop {
        match rx.recv_timeout(config.flush_interval) {
            Ok(Command::Event { line, shard }) => {
                let written = writer.write_all(line.as_bytes()).and_then(|_| writer.write_all(b"\n"));
                shards[shard].pending.fetch_sub(1, Ordering::Relaxed);
                if written.is_ok() {
                    counters.written.fetch_add(1, Ordering::Relaxed);
                    counters.last_write_unix_ms.store(now_ms(), Ordering::Relaxed);
                } else {
                    let n = counters.errors.fetch_add(1, Ordering::Relaxed) + 1;
                    if n <= 3 || n.is_multiple_of(1000) {
                        tracing::error!(path = %path.display(), error = ?written.err(), "query log write failed");
                    }
                }
                batch += 1;
                if batch >= config.batch_size {
                    if let Err(e) = writer.flush() {
                        counters.errors.fetch_add(1, Ordering::Relaxed);
                        tracing::error!(path = %path.display(), error = %e, "query log flush failed");
                    }
                    batch = 0;
                }
            }
            Ok(Command::Reopen(ack)) => {
                if let Err(e) = writer.flush() { counters.errors.fetch_add(1, Ordering::Relaxed); tracing::warn!(error = %e, "query log flush before reopen failed"); }
                let reopened = open_file(&path);
                let result = match reopened {
                    Ok(file) => { writer = BufWriter::with_capacity(64 * 1024, file); batch = 0; Ok(()) }
                    Err(e) => { counters.errors.fetch_add(1, Ordering::Relaxed); Err(e) }
                };
                let _ = ack.send(result);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if batch > 0 {
                    if let Err(e) = writer.flush() { counters.errors.fetch_add(1, Ordering::Relaxed); tracing::error!(error = %e, "query log periodic flush failed"); }
                    batch = 0;
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => { break; }
        }
    }
    if let Err(e) = writer.flush() { counters.errors.fetch_add(1, Ordering::Relaxed); tracing::error!(error = %e, "query log final flush failed"); }
}

fn include_mask(cfg: &QueryLoggingConfig) -> u8 {
    (if cfg.include.allowed { ALLOWED } else { 0 })
        | (if cfg.include.blocked { BLOCKED } else { 0 })
        | (if cfg.include.cached { CACHED } else { 0 })
        | (if cfg.include.errors { ERRORS } else { 0 })
}

fn event_kind(source: &str, rcode: &str) -> u8 {
    if source == "blocked" { BLOCKED }
    else if matches!(rcode, "SERVFAIL" | "FORMERR" | "REFUSED" | "NOTAUTH" | "NOTIMP" | "OTHER") { ERRORS }
    else if source == "cache" { CACHED }
    else { ALLOWED }
}

fn serialize_event(raw: &RawEvent, cfg: &QueryLoggingConfig) -> Result<String, String> {
    let qname = raw.qname.formatted()?;
    let cached = raw.cached || raw.source == "cache";
    let decision = match event_kind(&raw.source, &raw.rcode) {
        BLOCKED => "blocked",
        ERRORS => "error",
        _ => "allowed",
    };
    let event = QueryEvent {
        schema_version: 1,
        timestamp: utc_timestamp(raw.timestamp_ms),
        client: if cfg.anonymize_clients { private_client(raw.client) } else { raw.client.to_string() },
        qname: qname.as_ref(),
        qtype: &raw.qtype,
        qclass: "IN",
        rcode: &raw.rcode,
        decision,
        source: &raw.source,
        transport: &raw.transport,
        latency_us: raw.latency_us,
        cached,
        blocked_by: raw.note.as_deref().and_then(|n| n.strip_prefix("blocked by ")).and_then(|n| n.split_once(" (").map(|(list, _)| list)),
    };
    match cfg.format {
        QueryLogFormat::Jsonl => serde_json::to_string(&event).map_err(|e| e.to_string()),
        QueryLogFormat::Text => {
            // Preserve key=value filtering and protect one-line log structure.
            let clean = |value: &str| value.chars().map(|c| if c.is_control() { '_' } else { c }).collect::<String>();
            Ok(format!("{} client={} qname={} qtype={} rcode={} decision={} source={} transport={} latency_us={}",
                event.timestamp, event.client, clean(event.qname), clean(event.qtype),
                clean(event.rcode), decision, clean(event.source), clean(event.transport), event.latency_us))
        }
    }
}

fn serializer_loop(
    rx: Receiver<RawCommand>, tx: SyncSender<Command>, cfg: QueryLoggingConfig,
    counters: Arc<Counters>, shard_index: usize, shard: Arc<ShardCounters>,
) {
    for command in rx {
        match command {
            RawCommand::Event(event) => {
                match serialize_event(&event, &cfg) {
                    Ok(line) if !line.is_empty() => {
                        // The shared writer queue is only touched by background formatters.
                        if tx.try_send(Command::Event { line, shard: shard_index }).is_err() {
                            shard.pending.fetch_sub(1, Ordering::Relaxed);
                            shard.dropped.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    _ => {
                        shard.pending.fetch_sub(1, Ordering::Relaxed);
                        counters.errors.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            RawCommand::Barrier(ack) => { let _ = ack.send(()); }
        }
    }
}

impl QueryLog {
    pub fn new(cfg: QueryLoggingConfig, data_dir: PathBuf) -> Result<Self, String> {
        // Limit thread overhead even on machines with many logical CPUs.
        let count = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4).clamp(1, 16);
        let logger = Self {
            data_dir,
            state: Mutex::new(State { config: QueryLoggingConfig::default(), sender: None }),
            shards: OnceLock::new(),
            shard_count: count,
            active_mask: AtomicU8::new(0),
            enabled: AtomicBool::new(false),
            sample_every: AtomicU32::new(1),
            counters: Arc::new(Counters::default()),
        };
        logger.configure(cfg)?;
        Ok(logger)
    }

    pub fn is_enabled(&self) -> bool { self.enabled.load(Ordering::Acquire) }

    fn allocated_shards(&self) -> &[Shard] {
        self.shards.get().map(Vec::as_slice).unwrap_or(&[])
    }

    fn ensure_shards(&self) -> &[Shard] {
        self.shards.get_or_init(|| (0..self.shard_count).map(|_| Shard {
            sender: RwLock::new(None),
            counters: Arc::new(ShardCounters::default()),
            sample_sequence: AtomicU64::new(0),
            sampled_out: AtomicU64::new(0),
        }).collect())
    }

    /// Authoritative fast path can only return NOERROR or NXDOMAIN. It cannot
    /// produce a blocked/error decision, so the common blocked/errors mode
    /// incurs only a single bit check, without string comparisons or sampling.
    #[inline]
    pub fn should_record_authoritative(&self) -> bool {
        self.should_record_kind(ALLOWED)
    }

    /// Packet cache only stores NOERROR/NXDOMAIN; avoid even checking source
    /// when neither cached nor blocked requests are selected.
    #[inline]
    pub fn should_record_cache(&self, source: &str) -> bool {
        let mask = self.active_mask.load(Ordering::Acquire);
        if mask & (BLOCKED | CACHED) == 0 { return false; }
        let kind = if source == "blocked" { BLOCKED } else { CACHED };
        if mask & kind == 0 { return false; }
        self.sample_selected_kind(kind)
    }

    #[inline]
    fn should_record_kind(&self, kind: u8) -> bool {
        // One atomic check on disabled and no-category hot paths.
        if self.active_mask.load(Ordering::Acquire) & kind == 0 { return false; }
        self.sample_selected_kind(kind)
    }

    #[inline]
    fn sample_selected_kind(&self, kind: u8) -> bool {
        if matches!(kind, ALLOWED | CACHED) {
            let every = self.sample_every.load(Ordering::Relaxed) as u64;
            if every > 1 {
                let index = PRODUCER_ID.with(|id| *id % self.shard_count);
                let shard = &self.ensure_shards()[index];
                if shard.sample_sequence.fetch_add(1, Ordering::Relaxed) % every != 0 {
                    shard.sampled_out.fetch_add(1, Ordering::Relaxed);
                    return false;
                }
            }
        }
        true
    }

    /// Cheap inclusion check for configuration views and tests. DNS handlers use
    /// should_record() instead so sampling happens before parsing the QNAME.
    pub fn wants(&self, source: &str, rcode: &str) -> bool {
        self.active_mask.load(Ordering::Acquire) & event_kind(source, rcode) != 0
    }

    /// Call before converting a QNAME to String or parsing a packet-cache hit.
    /// Sampling applies here, so excluded requests pay no log formatting cost.
    pub fn should_record(&self, source: &str, rcode: &str) -> bool {
        // Resolve the kind only when at least one category is enabled.
        // This is the only test on the general response path in default mode.
        let mask = self.active_mask.load(Ordering::Acquire);
        if mask == 0 { return false; }
        let kind = event_kind(source, rcode);
        if mask & kind == 0 { return false; }
        self.sample_selected_kind(kind)
    }

    pub fn config(&self) -> QueryLoggingConfig {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).config.clone()
    }

    /// Validate and open a writer before replacing any active sender. Old shard
    /// channels drain to their original writer without stopping DNS processing.
    pub fn configure(&self, cfg: QueryLoggingConfig) -> Result<(), String> {
        if !(1..=65536).contains(&cfg.queue_capacity) || cfg.batch_size == 0 || cfg.batch_size > cfg.queue_capacity || cfg.batch_size > 8192 {
            return Err("invalid queue_capacity/batch_size".into());
        }
        if !(1..=10_000).contains(&cfg.sample_every) {
            return Err("sample_every must be 1..10000".into());
        }
        if cfg.flush_interval < Duration::from_millis(100) || cfg.flush_interval > Duration::from_secs(60) {
            return Err("flush_interval must be 100ms..60s".into());
        }
        let requested_mask = if cfg.enabled { include_mask(&cfg) } else { 0 };
        // "enabled + zero categories" is an idle configuration: it must NOT
        // create a file, writer, formatter, queue, or any expensive DNS work.
        let shards = if requested_mask != 0 { self.ensure_shards() } else { self.allocated_shards() };
        let mut next_shards = Vec::with_capacity(shards.len());
        let sender = if requested_mask != 0 {
            let path = file_path(&self.data_dir, &cfg);
            let file = open_file(&path)?;
            let (tx, rx) = mpsc::sync_channel(cfg.queue_capacity);
            let c = Arc::clone(&self.counters);
            let shard_counters: Arc<Vec<Arc<ShardCounters>>> =
                Arc::new(shards.iter().map(|s| Arc::clone(&s.counters)).collect());
            let next = cfg.clone();
            std::thread::Builder::new().name("easydns-query-log".into())
                .spawn(move || writer_loop(rx, file, path, next, c, shard_counters))
                .map_err(|e| format!("cannot spawn query writer: {e}"))?;
            // Every active worker owns a bounded queue and formats off-DNS.
            let per_shard = cfg.queue_capacity.div_ceil(shards.len());
            for i in 0..shards.len() {
                let (raw_tx, raw_rx) = mpsc::sync_channel(per_shard);
                let output = tx.clone();
                let c = Arc::clone(&self.counters);
                let shard_counter = Arc::clone(&shards[i].counters);
                let next = cfg.clone();
                std::thread::Builder::new().name(format!("easydns-query-format-{i}"))
                    .spawn(move || serializer_loop(raw_rx, output, next, c, i, shard_counter))
                    .map_err(|e| format!("cannot spawn query formatter: {e}"))?;
                next_shards.push(Some(raw_tx));
            }
            Some(tx)
        } else {
            next_shards.resize_with(shards.len(), || None);
            None
        };
        let mut current = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.active_mask.store(0, Ordering::Release);
        self.enabled.store(false, Ordering::Release);
        for (shard, next) in shards.iter().zip(next_shards) {
            *shard.sender.write().unwrap_or_else(|e| e.into_inner()) = next;
        }
        current.config = cfg.clone();
        let previous = std::mem::replace(&mut current.sender, sender);
        self.sample_every.store(cfg.sample_every, Ordering::Relaxed);
        self.active_mask.store(if current.sender.is_some() { requested_mask } else { 0 }, Ordering::Release);
        self.enabled.store(current.sender.is_some(), Ordering::Release);
        drop(current);
        drop(previous);
        Ok(())
    }

    /// Public producer that checks category and sampling before enqueueing.
    #[allow(clippy::too_many_arguments)]
    pub fn record(&self, client: IpAddr, qname: &str, qtype: &str, rcode: &str, source: &str, transport: &str, latency_us: u64, note: Option<&str>) {
        if self.should_record(source, rcode) {
            self.record_selected(client, qname, qtype, rcode, source, transport, latency_us, note);
        }
    }

    /// Use after should_record() to avoid sampling twice on the DNS hot path.
    #[allow(clippy::too_many_arguments)]
    pub fn record_selected(&self, client: IpAddr, qname: &str, qtype: &str, rcode: &str, source: &str, transport: &str, latency_us: u64, note: Option<&str>) {
        self.enqueue(client, qname, qtype, rcode, source, transport, latency_us, note, false);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_packet_cache(&self, client: IpAddr, qname: &str, qtype: &str, rcode: &str, source: &str, transport: &str, latency_us: u64) {
        if self.should_record(source, rcode) {
            self.record_packet_cache_selected(client, qname, qtype, rcode, source, transport, latency_us);
        }
    }

    /// Packet-cache hits retain original blocking decision as well as cached=true.
    /// Use only after should_record(), before parsing the cached DNS wire packet.
    #[allow(clippy::too_many_arguments)]
    pub fn record_packet_cache_selected(&self, client: IpAddr, qname: &str, qtype: &str, rcode: &str, source: &str, transport: &str, latency_us: u64) {
        self.enqueue(client, qname, qtype, rcode, source, transport, latency_us, None, true);
    }

    /// Slow-path response: QNAME and QTYPE are already formatted by the DNS
    /// handler. Move them into the queue; avoid cloning either String and keep
    /// the static response/source/transport labels allocation-free.
    #[allow(clippy::too_many_arguments)]
    pub fn record_selected_owned(
        &self, client: IpAddr, qname: String, qtype: String, rcode: &'static str,
        source: &'static str, transport: &'static str, latency_us: u64, note: Option<&str>,
    ) {
        if !self.is_enabled() { return; }
        self.enqueue_event(RawEvent {
            timestamp_ms: now_ms(), client, qname: RawName::Text(qname),
            qtype: Cow::Owned(qtype), rcode: Cow::Borrowed(rcode),
            source: Cow::Borrowed(source), transport: Cow::Borrowed(transport),
            latency_us, note: note.map(str::to_owned), cached: false,
        });
    }

    /// Fast-path enqueue: consume the QNAME produced by the DNS parser instead
    /// of cloning it. All protocol labels are static; the only mandatory heap
    /// allocation for these requests is the QNAME itself.
    #[allow(clippy::too_many_arguments)]
    pub fn record_selected_fast(
        &self, client: IpAddr, qname: String, qtype: &'static str, rcode: &'static str,
        source: &'static str, transport: &'static str, latency_us: u64,
        note: Option<&str>, cached: bool,
    ) {
        if !self.is_enabled() { return; }
        self.enqueue_event(RawEvent {
            timestamp_ms: now_ms(), client, qname: RawName::Text(qname),
            qtype: Cow::Borrowed(qtype), rcode: Cow::Borrowed(rcode),
            source: Cow::Borrowed(source), transport: Cow::Borrowed(transport),
            latency_us, note: note.map(str::to_owned), cached,
        });
    }

    /// DNS fast path: queue validated QNAME bytes without decoding or allocating
    /// for the common case of wire names up to 64 bytes. Only call after a
    /// successful packet-cache / fastpath validation and should_record().
    #[allow(clippy::too_many_arguments)]
    pub fn record_selected_wire(
        &self, client: IpAddr, qname_wire: &[u8], qtype: &'static str,
        rcode: &'static str, source: &'static str, transport: &'static str,
        latency_us: u64, cached: bool,
    ) {
        if !self.is_enabled() { return; }
        self.enqueue_event(RawEvent {
            timestamp_ms: now_ms(), client, qname: RawName::from_wire(qname_wire),
            qtype: Cow::Borrowed(qtype), rcode: Cow::Borrowed(rcode),
            source: Cow::Borrowed(source), transport: Cow::Borrowed(transport),
            latency_us, note: None, cached,
        });
    }

    /// Compatibility path for callers with dynamic labels (e.g. unknown QTYPE).
    #[allow(clippy::too_many_arguments)]
    fn enqueue(&self, client: IpAddr, qname: &str, qtype: &str, rcode: &str, source: &str, transport: &str, latency_us: u64, note: Option<&str>, cached: bool) {
        if !self.is_enabled() { return; }
        self.enqueue_event(RawEvent {
            timestamp_ms: now_ms(), client,
            qname: RawName::Text(qname.into()), qtype: Cow::Owned(qtype.into()), rcode: Cow::Owned(rcode.into()),
            source: Cow::Owned(source.into()), transport: Cow::Owned(transport.into()),
            latency_us, note: note.map(str::to_owned), cached,
        });
    }

    /// Nonblocking and bounded; no disk I/O or serialization on the DNS worker.
    fn enqueue_event(&self, event: RawEvent) {
        let index = PRODUCER_ID.with(|id| *id % self.shard_count);
        let shard = &self.ensure_shards()[index];
        let sender = shard.sender.read().unwrap_or_else(|e| e.into_inner());
        let Some(tx) = sender.as_ref() else { return; };
        shard.counters.pending.fetch_add(1, Ordering::Relaxed);
        if tx.try_send(RawCommand::Event(event)).is_err() {
            shard.counters.pending.fetch_sub(1, Ordering::Relaxed);
            shard.counters.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn reopen(&self) -> Result<(), String> {
        // Administrative barrier: drain formatter queues before asking the writer
        // to flush and reopen. Otherwise a direct reopen after record() can race
        // with JSON encoding and return before the events reach the file.
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(tx) = state.sender.as_ref() else { return Ok(()); };
        let mut acks = Vec::new();
        for shard in self.allocated_shards() {
            let producer = shard.sender.read().unwrap_or_else(|e| e.into_inner());
            if let Some(producer) = producer.as_ref() {
                let (ack, result) = mpsc::channel();
                producer.try_send(RawCommand::Barrier(ack))
                    .map_err(|_| "query log formatter queue is busy; retry reopen".to_string())?;
                acks.push(result);
            }
        }
        for ack in acks {
            ack.recv_timeout(Duration::from_secs(5))
                .map_err(|_| "query log formatter drain timed out".to_string())?;
        }
        let (ack, result) = mpsc::channel();
        tx.try_send(Command::Reopen(ack)).map_err(|_| "query log writer is busy; retry reopen".to_string())?;
        result.recv_timeout(Duration::from_secs(5)).map_err(|_| "query log reopen timed out".to_string())?
    }

    pub fn status(&self) -> Value {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let path = file_path(&self.data_dir, &state.config);
        let (size, generation) = file_metadata(&path).unwrap_or((0, String::new()));
        json!({
            // Keep the requested config visible even in enabled-but-idle mode.
            "enabled": state.config.enabled, "active": self.is_enabled(),
            "path": path, "format": state.config.format,
            "anonymize_clients": state.config.anonymize_clients, "include": state.config.include,
            "sample_every": state.config.sample_every,
            "workers": if self.is_enabled() { self.allocated_shards().len() } else { 0 },
            "sampled_out_total": self.allocated_shards().iter().map(|s| s.sampled_out.load(Ordering::Relaxed)).sum::<u64>(),
            "queue": {"capacity": state.config.queue_capacity,
                "pending": self.allocated_shards().iter().map(|s| s.counters.pending.load(Ordering::Relaxed)).sum::<usize>(),
                "dropped_total": self.allocated_shards().iter().map(|s| s.counters.dropped.load(Ordering::Relaxed)).sum::<u64>()},
            "written_total": self.counters.written.load(Ordering::Relaxed),
            "write_errors_total": self.counters.errors.load(Ordering::Relaxed),
            "last_write_unix_ms": self.counters.last_write_unix_ms.load(Ordering::Relaxed),
            "file": {"size_bytes": size, "generation": generation},
        })
    }

    /// A bounded backwards scan. Uses file offsets, not full-file reads or an index database.
    pub fn tail(&self, limit: usize, cursor: Option<&str>, filter: &TailFilter<'_>) -> Result<Value, String> {
        let cfg = self.config();
        let path = file_path(&self.data_dir, &cfg);
        let mut file = match File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(json!({"items": [], "next_cursor": null, "has_more": false, "rotated": false, "generation": null})),
            Err(e) => return Err(format!("query log unavailable: {e}")),
        };
        let (size, generation) = file_metadata(&path)?;
        let mut rotated = false;
        let mut offset = size;
        if let Some(cursor) = cursor {
            let (g, n) = cursor.rsplit_once('@').ok_or("invalid cursor")?;
            let pos = n.parse::<u64>().map_err(|_| "invalid cursor")?;
            if g == generation {
                if pos > size { return Err("cursor offset exceeds file length".into()); }
                offset = pos;
            } else { rotated = true; }
        }
        let mut items: Vec<Value> = Vec::new();
        let mut carry: Vec<u8> = Vec::new();
        let mut bytes_scanned = 0usize;
        let mut response_bytes = 0usize;
        let mut last_position = offset;
        let initial_offset = offset;
        let limit = limit.clamp(1, 200);
        const MAX_SCAN: usize = 4 * 1024 * 1024;
        while offset > 0 && items.len() < limit && bytes_scanned < MAX_SCAN && response_bytes < 1_000_000 {
            let count = (offset as usize).min(8192).min(MAX_SCAN - bytes_scanned);
            if count == 0 { break; }
            let start = offset - count as u64;
            file.seek(SeekFrom::Start(start)).map_err(|e| e.to_string())?;
            let mut chunk = vec![0u8; count];
            file.read_exact(&mut chunk).map_err(|e| e.to_string())?;
            chunk.extend_from_slice(&carry);
            offset = start;
            bytes_scanned += count;
            let mut end = chunk.len();
            while let Some(pos) = chunk[..end].iter().rposition(|b| *b == b'\n') {
                let line = &chunk[pos + 1..end];
                last_position = start + pos as u64 + 1;
                if !line.is_empty() && line.len() <= 65536 {
                    if let Some(item) = parse_line(line, cfg.format, filter) {
                        response_bytes += line.len();
                        items.push(item);
                    }
                }
                end = pos;
                if items.len() >= limit || response_bytes >= 1_000_000 { break; }
            }
            carry = if end > 65536 { Vec::new() } else { chunk[..end].to_vec() };
            if items.len() >= limit || response_bytes >= 1_000_000 { break; }
        }
        if offset == 0 && !carry.is_empty() && items.len() < limit && response_bytes < 1_000_000 {
            last_position = 0;
            if let Some(v) = parse_line(&carry, cfg.format, filter) { items.push(v); }
        }
        // If a filtered scan returned no items and hit the scan cap, advance the
        // cursor anyway. Otherwise a client can loop forever over the same region.
        if items.is_empty() && last_position == initial_offset { last_position = offset; }
        let has_more = last_position > 0 && size > 0;
        let next_cursor = if has_more { Some(format!("{generation}@{last_position}")) } else { None };
        Ok(json!({"items": items, "next_cursor": next_cursor, "has_more": has_more,
            "rotated": rotated, "generation": generation, "scanned_bytes": bytes_scanned}))
    }
}

fn parse_line(line: &[u8], format: QueryLogFormat, filter: &TailFilter<'_>) -> Option<Value> {
    let raw = std::str::from_utf8(line).ok()?;
    match format {
        QueryLogFormat::Jsonl => {
            let v: Value = serde_json::from_str(raw).ok()?;
            for (key, term) in [("qname", filter.qname), ("qtype", filter.qtype), ("client", filter.client),
                ("rcode", filter.rcode), ("decision", filter.decision), ("source", filter.source)] {
                if let Some(term) = term {
                    let value = v.get(key)?.as_str()?;
                    if key == "qname" { if !value.to_ascii_lowercase().contains(&term.to_ascii_lowercase()) { return None; } }
                    else if !value.eq_ignore_ascii_case(term) { return None; }
                }
            }
            Some(v)
        }
        QueryLogFormat::Text => {
            for (key, term) in [("qname", filter.qname), ("qtype", filter.qtype), ("client", filter.client),
                ("rcode", filter.rcode), ("decision", filter.decision), ("source", filter.source)] {
                if let Some(term) = term {
                    if !raw.to_ascii_lowercase().contains(&format!("{key}={}", term.to_ascii_lowercase())) { return None; }
                }
            }
            Some(json!({"text": raw}))
        }
    }
}

#[cfg(unix)]
fn file_metadata(path: &Path) -> Result<(u64, String), String> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(path).map_err(|e| e.to_string())?;
    Ok((m.len(), format!("{:x}:{:x}", m.dev(), m.ino())))
}
#[cfg(not(unix))]
fn file_metadata(path: &Path) -> Result<(u64, String), String> {
    let m = std::fs::metadata(path).map_err(|e| e.to_string())?;
    Ok((m.len(), format!("{}", m.len())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps_are_rfc3339_utc() {
        assert_eq!(utc_timestamp(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(utc_timestamp(1_735_689_600_123), "2025-01-01T00:00:00.123Z");
    }

    #[test]
    fn filters_and_ipv6_privacy() {
        let f = TailFilter { qname: Some("example"), ..Default::default() };
        assert!(parse_line(b"{\"qname\":\"www.example.org.\"}", QueryLogFormat::Jsonl, &f).is_some());
        assert!(parse_line(b"{\"qname\":\"else.net.\"}", QueryLogFormat::Jsonl, &f).is_none());
        assert_eq!(private_client("2001:db8:abcd:1234::1".parse().unwrap()), "2001:db8:abcd::/48");
    }

    #[test]
    fn no_file_created_while_logging_disabled() {
        let dir = std::env::temp_dir().join(format!("easydns-off-{}-{}", std::process::id(), now_ms()));
        std::fs::create_dir_all(&dir).unwrap();
        let log = QueryLog::new(QueryLoggingConfig::default(), dir.clone()).unwrap();
        log.record("192.0.2.1".parse().unwrap(), "ads.example", "A", "NXDOMAIN", "blocked", "udp", 10, None);
        assert!(!dir.join("query.log").exists());
        assert_eq!(log.status()["written_total"], 0);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn masks_client_ips_and_preserves_filters() {
        assert_eq!(private_client("192.0.2.50".parse().unwrap()), "192.0.2.0/24");
        let filter = TailFilter { qtype: Some("AAAA"), ..Default::default() };
        let line = br#"{"qname":"ads.example","qtype":"A","client":"192.0.2.0/24","decision":"blocked"}"#;
        assert!(parse_line(line, QueryLogFormat::Jsonl, &filter).is_none());
        let filter = TailFilter { qtype: Some("A"), ..Default::default() };
        assert!(parse_line(line, QueryLogFormat::Jsonl, &filter).is_some());
    }

    #[test]
    fn selected_categories_and_sampling_preserve_blocked_and_errors() {
        let path = std::env::temp_dir().join(format!("easydns-sample-{}-{}", std::process::id(), now_ms()));
        let cfg = QueryLoggingConfig {
            enabled: true,
            path: path.clone(),
            queue_capacity: 1024,
            batch_size: 1,
            sample_every: 10,
            include: dns_config::QueryLogInclude {
                allowed: true, blocked: true, cached: true, errors: true,
            },
            ..Default::default()
        };
        let log = QueryLog::new(cfg, std::env::temp_dir()).unwrap();
        assert!(log.wants("forwarder", "NOERROR"));
        assert!(log.wants("blocked", "NXDOMAIN"));
        for i in 0..20 {
            log.record("192.0.2.1".parse().unwrap(), &format!("allowed-{i}.example."),
                "A", "NOERROR", "forwarder", "udp", 8, None);
        }
        log.record("192.0.2.1".parse().unwrap(), "ads.example.", "A",
            "NXDOMAIN", "blocked", "udp", 9, Some("blocked by ads (feed)"));
        log.record("192.0.2.1".parse().unwrap(), "failed.example.", "A",
            "SERVFAIL", "forwarder", "udp", 9, None);
        assert_eq!(log.status()["sampled_out_total"], 18);
        log.reopen().unwrap();
        let page = log.tail(50, None, &TailFilter::default()).unwrap();
        let items = page["items"].as_array().unwrap();
        assert_eq!(items.len(), 4, "20 eligible -> 2 sampled + block + error");
        assert_eq!(items.iter().filter(|v| v["decision"] == "blocked").count(), 1);
        assert_eq!(items.iter().filter(|v| v["decision"] == "error").count(), 1);
        log.configure(QueryLoggingConfig::default()).unwrap();
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn blocked_packet_cache_events_remain_visible_with_blocked_only_logging() {
        let path = std::env::temp_dir().join(format!("easydns-packet-block-{}-{}", std::process::id(), now_ms()));
        let log = QueryLog::new(QueryLoggingConfig {
            enabled: true, path: path.clone(), queue_capacity: 32, batch_size: 1,
            include: dns_config::QueryLogInclude { blocked: true, ..Default::default() },
            ..Default::default()
        }, std::env::temp_dir()).unwrap();
        assert!(log.wants("blocked", "NXDOMAIN"));
        assert!(!log.wants("cache", "NXDOMAIN"));
        log.record_packet_cache("192.0.2.1".parse().unwrap(), "ads.example.", "A",
            "NXDOMAIN", "blocked", "udp", 8);
        log.reopen().unwrap();
        let page = log.tail(20, None, &TailFilter::default()).unwrap();
        assert_eq!(page["items"].as_array().unwrap().len(), 1);
        assert_eq!(page["items"][0]["decision"], "blocked");
        assert_eq!(page["items"][0]["cached"], true);
        log.configure(QueryLoggingConfig::default()).unwrap();
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn explicit_blocked_errors_exclude_regular_and_packet_cache_events() {
        let mut cfg = QueryLoggingConfig::default();
        cfg.enabled = true;
        cfg.include.blocked = true;
        cfg.include.errors = true;
        cfg.queue_capacity = 32;
        cfg.batch_size = 1;
        let path = std::env::temp_dir().join(format!("easydns-defaults-{}-{}", std::process::id(), now_ms()));
        cfg.path = path.clone();
        let log = QueryLog::new(cfg, std::env::temp_dir()).unwrap();
        assert!(!log.wants("forwarder", "NOERROR"));
        assert!(!log.wants("cache", "NOERROR"));
        assert!(log.wants("blocked", "NXDOMAIN"));
        assert!(log.wants("forwarder", "SERVFAIL"));
        log.record("192.0.2.1".parse().unwrap(), "regular.example.", "A",
            "NOERROR", "forwarder", "udp", 8, None);
        log.record("192.0.2.1".parse().unwrap(), "blocked.example.", "A",
            "NXDOMAIN", "blocked", "udp", 8, None);
        log.reopen().unwrap();
        let page = log.tail(20, None, &TailFilter::default()).unwrap();
        assert_eq!(page["items"].as_array().unwrap().len(), 1);
        assert_eq!(page["items"][0]["decision"], "blocked");
        log.configure(QueryLoggingConfig::default()).unwrap();
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn enabled_without_selected_categories_still_reports_enabled() {
        let path = std::env::temp_dir().join(format!("easydns-no-categories-{}-{}", std::process::id(), now_ms()));
        let cfg = QueryLoggingConfig {
            enabled: true,
            path: path.clone(),
            include: dns_config::QueryLogInclude {
                allowed: false, blocked: false, cached: false, errors: false,
            },
            ..Default::default()
        };
        let log = QueryLog::new(cfg, std::env::temp_dir()).unwrap();
        assert_eq!(log.status()["enabled"], true);
        assert_eq!(log.status()["active"], false);
        assert_eq!(log.status()["workers"], 0);
        assert!(!path.exists(), "idle mode must not open the log file");
        assert!(!log.wants("blocked", "NXDOMAIN"));
        assert!(!log.wants("authoritative", "NOERROR"));
        log.record("192.0.2.1".parse().unwrap(), "unused.example.", "A",
            "NOERROR", "authoritative", "udp", 0, None);
        log.reopen().unwrap();
        assert_eq!(log.status()["queue"]["pending"], 0);
        assert_eq!(log.status()["written_total"], 0);
        log.configure(QueryLoggingConfig::default()).unwrap();
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn default_configuration_is_completely_idle_and_opt_in_can_be_toggled() {
        let path = std::env::temp_dir().join(format!("easydns-zero-log-{}-{}", std::process::id(), now_ms()));
        let mut cfg = QueryLoggingConfig { path: path.clone(), ..Default::default() };
        let log = QueryLog::new(cfg.clone(), std::env::temp_dir()).unwrap();
        assert!(!log.is_enabled());
        assert_eq!(log.status()["workers"], 0);
        assert!(log.shards.get().is_none(), "idle logger must not allocate producer shards");
        assert!(!path.exists());
        assert!(!log.should_record("blocked", "NXDOMAIN"));
        assert!(!log.should_record_authoritative());
        assert!(!log.should_record_cache("blocked"));
        cfg.enabled = true;
        log.configure(cfg.clone()).unwrap();
        assert_eq!(log.status()["enabled"], true);
        assert_eq!(log.status()["active"], false);
        assert_eq!(log.status()["workers"], 0);
        assert!(log.shards.get().is_none(), "idle logger must not allocate producer shards");
        assert!(!path.exists());
        cfg.include.blocked = true;
        cfg.queue_capacity = 128;
        cfg.batch_size = 1;
        log.configure(cfg.clone()).unwrap();
        assert!(log.is_enabled());
        assert!(!log.should_record_authoritative());
        assert!(log.should_record_cache("blocked"));
        assert!(!log.should_record_cache("cache"));
        assert!(log.should_record("blocked", "NXDOMAIN"));
        log.record_selected("192.0.2.1".parse().unwrap(), "ads.example.", "A", "NXDOMAIN", "blocked", "udp", 8, None);
        log.reopen().unwrap();
        assert_eq!(log.tail(10, None, &TailFilter::default()).unwrap()["items"].as_array().unwrap().len(), 1);
        cfg.include.blocked = false;
        log.configure(cfg).unwrap();
        assert!(!log.is_enabled());
        assert!(!log.should_record_cache("blocked"));
        assert_eq!(log.status()["active"], false);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn authoritative_fastpath_only_logs_when_allowed_is_selected() {
        let path = std::env::temp_dir().join(format!("easydns-fastmask-{}-{}", std::process::id(), now_ms()));
        let cfg = QueryLoggingConfig {
            enabled: true, path: path.clone(),
            include: dns_config::QueryLogInclude { blocked: true, errors: true, ..Default::default() },
            ..Default::default()
        };
        let log = QueryLog::new(cfg.clone(), std::env::temp_dir()).unwrap();
        assert!(!log.should_record_authoritative());
        assert!(log.should_record("authoritative", "SERVFAIL"));
        let mut allowed = cfg;
        allowed.include.allowed = true;
        log.configure(allowed).unwrap();
        assert!(log.should_record_authoritative());
        log.configure(QueryLoggingConfig::default()).unwrap();
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn owned_and_static_fastpath_labels_preserve_log_schema() {
        let path = std::env::temp_dir().join(format!("easydns-fast-log-{}-{}", std::process::id(), now_ms()));
        let cfg = QueryLoggingConfig {
            enabled: true,
            path: path.clone(),
            queue_capacity: 1024,
            batch_size: 1,
            include: dns_config::QueryLogInclude {
                allowed: true, blocked: true, cached: true, errors: true,
            },
            ..Default::default()
        };
        let log = QueryLog::new(cfg, std::env::temp_dir()).unwrap();
        let client = "192.0.2.17".parse().unwrap();
        assert!(log.should_record("authoritative", "NOERROR"));
        log.record_selected_fast(client, String::from("fast.example."), "A", "NOERROR",
            "authoritative", "udp", 12, None, false);
        assert!(log.should_record("blocked", "NXDOMAIN"));
        log.record_selected_fast(client, String::from("ads.example."), "AAAA", "NXDOMAIN",
            "blocked", "udp", 13, None, true);
        assert!(log.should_record("forwarder", "NOERROR"));
        log.record_selected_owned(client, String::from("slow.example."), String::from("HTTPS"),
            "NOERROR", "forwarder", "tcp", 14, None);
        log.reopen().unwrap();
        let page = log.tail(20, None, &TailFilter::default()).unwrap();
        let items = page["items"].as_array().unwrap();
        assert_eq!(items.len(), 3);
        assert_eq!(items[0]["qname"], "slow.example.");
        assert_eq!(items[0]["qtype"], "HTTPS");
        assert_eq!(items[0]["transport"], "tcp");
        assert_eq!(items[1]["qname"], "ads.example.");
        assert_eq!(items[1]["decision"], "blocked");
        assert_eq!(items[1]["cached"], true);
        assert_eq!(items[2]["qname"], "fast.example.");
        assert_eq!(items[2]["source"], "authoritative");
        assert_eq!(items[2]["cached"], false);
        assert_eq!(log.status()["queue"]["pending"], 0);
        assert_eq!(log.status()["queue"]["dropped_total"], 0);
        log.configure(QueryLoggingConfig::default()).unwrap();
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn raw_wire_names_are_encoded_in_background_without_changing_json() {
        let short = b"\x03www\x07example\x00";
        assert!(matches!(RawName::from_wire(short), RawName::WireInline { .. }));
        let mut long = Vec::new();
        for _ in 0..2 {
            long.push(40);
            long.extend(std::iter::repeat_n(b'a', 40));
        }
        long.push(0);
        assert!(matches!(RawName::from_wire(&long), RawName::WireLong(_)));

        let path = std::env::temp_dir().join(format!("easydns-wire-{}-{}", std::process::id(), now_ms()));
        let cfg = QueryLoggingConfig {
            enabled: true, path: path.clone(), queue_capacity: 1024, batch_size: 1,
            include: dns_config::QueryLogInclude {
                allowed: true, blocked: true, cached: true, errors: true,
            },
            ..Default::default()
        };
        let log = QueryLog::new(cfg, std::env::temp_dir()).unwrap();
        let client = "192.0.2.1".parse().unwrap();
        log.record_selected_wire(client, short, "A", "NOERROR", "authoritative", "udp", 30, false);
        log.record_selected_wire(client, &long, "AAAA", "NXDOMAIN", "blocked", "udp", 31, true);
        log.reopen().unwrap();
        let page = log.tail(20, None, &TailFilter::default()).unwrap();
        let items = page["items"].as_array().unwrap();
        assert_eq!(items.len(), 2);
        let expected = format!("{}.{}.", "a".repeat(40), "a".repeat(40));
        assert_eq!(items[0]["qname"].as_str(), Some(expected.as_str()));
        assert_eq!(items[0]["decision"], "blocked");
        assert_eq!(items[0]["cached"], true);
        assert_eq!(items[1]["qname"], "www.example.");
        assert_eq!(items[1]["qtype"], "A");
        assert_eq!(log.status()["queue"]["pending"], 0);
        assert_eq!(log.status()["queue"]["dropped_total"], 0);
        log.configure(QueryLoggingConfig::default()).unwrap();
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn writes_and_tails_without_reading_entire_file() {
        let path = std::env::temp_dir().join(format!("easydns-querylog-{}-{}", std::process::id(), now_ms()));
        // Each formatter has its own bounded queue. Allow room for all ten test
        // events even on a 16-core host, so the test checks tailing, not overload.
        let cfg = QueryLoggingConfig { enabled: true, path: path.clone(), queue_capacity: 1024, batch_size: 1,
            include: dns_config::QueryLogInclude { allowed: true, ..Default::default() }, ..Default::default() };
        let log = QueryLog::new(cfg, std::env::temp_dir()).unwrap();
        for i in 0..10 { log.record("192.0.2.1".parse().unwrap(), &format!("test{i}.example.org."), "A", "NOERROR", "forwarder", "udp", 10, None); }
        log.reopen().unwrap();
        let first = log.tail(4, None, &TailFilter::default()).unwrap();
        assert_eq!(first["items"].as_array().unwrap().len(), 4);
        let c = first["next_cursor"].as_str().unwrap();
        let second = log.tail(4, Some(c), &TailFilter::default()).unwrap();
        assert_eq!(second["items"].as_array().unwrap().len(), 4);
        log.configure(QueryLoggingConfig::default()).unwrap();
        let _ = std::fs::remove_file(path);
    }
}
