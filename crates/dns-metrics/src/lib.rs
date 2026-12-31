//! Low-cardinality metrics with a Prometheus text renderer, plus logging setup.
//!
//! Labels are bounded enums (transport, rcode, qtype bucket, source) - never
//! domain names or client IPs (unbounded cardinality).
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use std::fmt::Write;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering::Relaxed};
use std::time::Duration;

pub const TRANSPORTS: [&str; 6] = ["udp", "tcp", "dot", "doh", "doq", "doh3"];
pub const QTYPES: [&str; 13] = ["A", "AAAA", "CNAME", "MX", "NS", "PTR", "SOA", "SRV", "TXT", "HTTPS", "SVCB", "ANY", "OTHER"];
pub const RCODES: [&str; 7] = ["NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED", "OTHER"];
pub const SOURCES: [&str; 7] = ["authoritative", "cache", "recursive", "forward", "blocked", "local", "refused"];

/// Fixed-bucket histogram (seconds).
pub struct Histogram {
    bounds: &'static [f64],
    /// Observations per bucket (not cumulative, so that one costs one write) and those above all.
    buckets: Vec<AtomicU64>,
    sum_us: AtomicU64,
}

const LAT_BOUNDS: &[f64] = &[0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0];

impl Histogram {
    pub fn new(bounds: &'static [f64]) -> Self {
        Self { bounds, buckets: (0..=bounds.len()).map(|_| AtomicU64::new(0)).collect(), sum_us: AtomicU64::new(0) }
    }
    pub fn observe(&self, d: Duration) {
        let s = d.as_secs_f64();
        let i = self.bounds.iter().position(|b| s <= *b).unwrap_or(self.bounds.len());
        self.buckets[i].fetch_add(1, Relaxed);
        self.sum_us.fetch_add(d.as_micros() as u64, Relaxed);
    }
    fn render(&self, out: &mut String, name: &str, help: &str) {
        let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} histogram");
        let mut c = 0;
        for (n, b) in self.buckets.iter().zip(self.bounds) {
            c += n.load(Relaxed);
            let _ = writeln!(out, "{name}_bucket{{le=\"{b}\"}} {c}");
        }
        c += self.buckets[self.bounds.len()].load(Relaxed);
        let _ = writeln!(out, "{name}_bucket{{le=\"+Inf\"}} {c}");
        let _ = writeln!(out, "{name}_sum {}", self.sum_us.load(Relaxed) as f64 / 1e6);
        let _ = writeln!(out, "{name}_count {c}");
    }
    pub fn count(&self) -> u64 {
        self.buckets.iter().map(|b| b.load(Relaxed)).sum()
    }
    /// Approximate quantile from buckets (upper bound of the bucket).
    pub fn quantile(&self, q: f64) -> Option<f64> {
        let c = self.count();
        if c == 0 {
            return None;
        }
        let target = (c as f64 * q).ceil() as u64;
        let mut sum = 0;
        for (n, b) in self.buckets.iter().zip(self.bounds) {
            sum += n.load(Relaxed);
            if sum >= target {
                return Some(*b);
            }
        }
        None
    }
}

fn arr<const N: usize>() -> [AtomicU64; N] {
    std::array::from_fn(|_| AtomicU64::new(0))
}

/// Global metrics registry.
pub struct Metrics {
    pub queries: [AtomicU64; 6],
    pub qtypes: [AtomicU64; 13],
    pub rcodes: [AtomicU64; 7],
    pub sources: [AtomicU64; 7],
    pub latency: Histogram,
    pub upstream_latency: Histogram,
    pub upstream_errors: AtomicU64,
    pub blocked: AtomicU64,
    pub rate_limited: AtomicU64,
    pub malformed: AtomicU64,
    pub tcp_connections: AtomicI64,
    pub inflight: AtomicI64,
    pub xfr_out_ok: AtomicU64,
    pub xfr_out_refused: AtomicU64,
    pub notify_received: AtomicU64,
    pub notify_refused: AtomicU64,
    pub updates_ok: AtomicU64,
    pub updates_refused: AtomicU64,
    pub tsig_failures: AtomicU64,
    /// Queries with a DNS Cookie: a valid server cookie, none or an unknown one, malformed.
    pub cookies_valid: AtomicU64,
    pub cookies_unverified: AtomicU64,
    pub cookies_malformed: AtomicU64,
    pub dnssec_secure: AtomicU64,
    pub dnssec_insecure: AtomicU64,
    pub dnssec_bogus: AtomicU64,
    pub recursion_queries_sent: AtomicU64,
    pub start_unix: u64,
}

impl Default for Metrics {
    fn default() -> Self {
        Self {
            queries: arr(),
            qtypes: arr(),
            rcodes: arr(),
            sources: arr(),
            latency: Histogram::new(LAT_BOUNDS),
            upstream_latency: Histogram::new(LAT_BOUNDS),
            upstream_errors: AtomicU64::new(0),
            blocked: AtomicU64::new(0),
            rate_limited: AtomicU64::new(0),
            malformed: AtomicU64::new(0),
            tcp_connections: AtomicI64::new(0),
            inflight: AtomicI64::new(0),
            xfr_out_ok: AtomicU64::new(0),
            xfr_out_refused: AtomicU64::new(0),
            notify_received: AtomicU64::new(0),
            notify_refused: AtomicU64::new(0),
            updates_ok: AtomicU64::new(0),
            updates_refused: AtomicU64::new(0),
            tsig_failures: AtomicU64::new(0),
            cookies_valid: AtomicU64::new(0),
            cookies_unverified: AtomicU64::new(0),
            cookies_malformed: AtomicU64::new(0),
            dnssec_secure: AtomicU64::new(0),
            dnssec_insecure: AtomicU64::new(0),
            dnssec_bogus: AtomicU64::new(0),
            recursion_queries_sent: AtomicU64::new(0),
            start_unix: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
        }
    }
}

fn idx(list: &[&str], v: &str) -> usize {
    list.iter().position(|x| *x == v).unwrap_or(list.len() - 1)
}

impl Metrics {
    pub fn query(&self, transport: &str, qtype: &str) {
        self.queries[idx(&TRANSPORTS, transport)].fetch_add(1, Relaxed);
        self.qtypes[idx(&QTYPES, qtype)].fetch_add(1, Relaxed);
    }
    pub fn response(&self, rcode: &str, source: &str, elapsed: Duration) {
        self.rcodes[idx(&RCODES, rcode)].fetch_add(1, Relaxed);
        self.sources[idx(&SOURCES, source)].fetch_add(1, Relaxed);
        self.latency.observe(elapsed);
    }
    pub fn total_queries(&self) -> u64 {
        self.queries.iter().map(|a| a.load(Relaxed)).sum()
    }
    pub fn rcode(&self, r: &str) -> u64 {
        self.rcodes[idx(&RCODES, r)].load(Relaxed)
    }
    /// Counts by label, for the API.
    pub fn by_transport(&self) -> Vec<(&'static str, u64)> {
        TRANSPORTS.iter().zip(&self.queries).map(|(l, v)| (*l, v.load(Relaxed))).collect()
    }
    pub fn by_type(&self) -> Vec<(&'static str, u64)> {
        QTYPES.iter().zip(&self.qtypes).map(|(l, v)| (*l, v.load(Relaxed))).collect()
    }
    pub fn by_rcode(&self) -> Vec<(&'static str, u64)> {
        RCODES.iter().zip(&self.rcodes).map(|(l, v)| (*l, v.load(Relaxed))).collect()
    }
    pub fn source(&self, s: &str) -> u64 {
        self.sources[idx(&SOURCES, s)].load(Relaxed)
    }

    /// Render all metrics. `extra` lets other components append pre-rendered families.
    pub fn render(&self, extra: &str) -> String {
        let mut o = String::with_capacity(8192);
        let fam = |o: &mut String, name: &str, help: &str, kind: &str| {
            let _ = writeln!(o, "# HELP {name} {help}\n# TYPE {name} {kind}");
        };
        fam(&mut o, "dns_queries_total", "DNS queries received", "counter");
        for (i, t) in TRANSPORTS.iter().enumerate() {
            let _ = writeln!(o, "dns_queries_total{{transport=\"{t}\"}} {}", self.queries[i].load(Relaxed));
        }
        fam(&mut o, "dns_queries_by_type_total", "DNS queries by QTYPE bucket", "counter");
        for (i, t) in QTYPES.iter().enumerate() {
            let _ = writeln!(o, "dns_queries_by_type_total{{qtype=\"{t}\"}} {}", self.qtypes[i].load(Relaxed));
        }
        fam(&mut o, "dns_responses_total", "DNS responses by RCODE", "counter");
        for (i, t) in RCODES.iter().enumerate() {
            let _ = writeln!(o, "dns_responses_total{{rcode=\"{t}\"}} {}", self.rcodes[i].load(Relaxed));
        }
        fam(&mut o, "dns_answers_by_source_total", "Responses by answer source", "counter");
        for (i, t) in SOURCES.iter().enumerate() {
            let _ = writeln!(o, "dns_answers_by_source_total{{source=\"{t}\"}} {}", self.sources[i].load(Relaxed));
        }
        self.latency.render(&mut o, "dns_query_duration_seconds", "Query processing latency");
        self.upstream_latency.render(&mut o, "dns_upstream_latency_seconds", "Upstream/authority query latency");
        let counters: [(&str, &str, &AtomicU64); 18] = [
            ("dns_upstream_errors_total", "Upstream query failures", &self.upstream_errors),
            ("dns_blocked_total", "Queries blocked by policy", &self.blocked),
            ("dns_rate_limited_total", "Queries dropped or slipped by rate limiting", &self.rate_limited),
            ("dns_malformed_total", "Malformed packets received", &self.malformed),
            ("dns_xfr_out_total", "Outgoing zone transfers served", &self.xfr_out_ok),
            ("dns_xfr_out_refused_total", "Refused zone transfer requests", &self.xfr_out_refused),
            ("dns_notify_received_total", "Accepted NOTIFY messages", &self.notify_received),
            ("dns_notify_refused_total", "Refused NOTIFY messages", &self.notify_refused),
            ("dns_updates_total", "Accepted dynamic updates", &self.updates_ok),
            ("dns_updates_refused_total", "Refused dynamic updates", &self.updates_refused),
            ("dns_tsig_failures_total", "TSIG verification failures", &self.tsig_failures),
            ("dns_cookies_valid_total", "Queries with a valid server cookie", &self.cookies_valid),
            ("dns_cookies_unverified_total", "Queries with a client cookie only, or an unknown server cookie", &self.cookies_unverified),
            ("dns_cookies_malformed_total", "Queries with a malformed COOKIE option", &self.cookies_malformed),
            ("dns_dnssec_secure_total", "Answers validated as secure", &self.dnssec_secure),
            ("dns_dnssec_insecure_total", "Answers proven insecure", &self.dnssec_insecure),
            ("dns_dnssec_bogus_total", "Answers failing DNSSEC validation", &self.dnssec_bogus),
            ("dns_recursion_queries_sent_total", "Queries sent to authoritative servers by the resolver", &self.recursion_queries_sent),
        ];
        for (n, h, v) in counters.iter() {
            fam(&mut o, n, h, "counter");
            let _ = writeln!(o, "{n} {}", v.load(Relaxed));
        }
        fam(&mut o, "dns_tcp_connections", "Open TCP/DoT connections", "gauge");
        let _ = writeln!(o, "dns_tcp_connections {}", self.tcp_connections.load(Relaxed));
        fam(&mut o, "dns_inflight_queries", "Queries being processed", "gauge");
        let _ = writeln!(o, "dns_inflight_queries {}", self.inflight.load(Relaxed));
        fam(&mut o, "process_start_time_seconds", "Start time of the process", "gauge");
        let _ = writeln!(o, "process_start_time_seconds {}", self.start_unix);
        if let Some(rss) = rss_bytes() {
            fam(&mut o, "process_resident_memory_bytes", "Resident memory size", "gauge");
            let _ = writeln!(o, "process_resident_memory_bytes {rss}");
        }
        o.push_str(extra);
        o
    }
}

/// Resident set size from /proc (Linux only).
pub fn rss_bytes() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/self/statm").ok()?;
    let pages: u64 = s.split_whitespace().nth(1)?.parse().ok()?;
    Some(pages * 4096)
}

/// Initialise `tracing` with the given level filter and format (`text`/`json`).
pub fn init_logging(level: &str, json: bool) {
    use tracing_subscriber::EnvFilter;
    let filter = EnvFilter::try_from_env("EASYDNS_LOG").unwrap_or_else(|_| EnvFilter::new(level));
    let b = tracing_subscriber::fmt().with_env_filter(filter).with_target(false).with_writer(std::io::stderr);
    let _ = if json { b.json().try_init() } else { b.try_init() };
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn render_and_quantiles() {
        let m = Metrics::default();
        m.query("udp", "A");
        m.query("udp", "TYPE65280");
        m.response("NOERROR", "authoritative", Duration::from_millis(2));
        let s = m.render("");
        assert!(s.contains("dns_queries_total{transport=\"udp\"} 2"));
        assert!(s.contains("dns_queries_by_type_total{qtype=\"OTHER\"} 1"));
        assert!(s.contains("dns_query_duration_seconds_count 1"));
        assert_eq!(m.latency.quantile(0.5), Some(0.0025));
    }
}
