//! `ebench` / `easybench` – DNS load testing (dnsperf-like).
//!
//! Only use against servers you operate or are authorised to test. Safe defaults:
//! 100 QPS for 10 s, 10 concurrent workers; `--qps` above 5000 requires `--i-own-this-server`.
use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use clap::Parser;
use dns_core::client::{QueryOptions, query};
use dns_core::proto::rr::{Name, RecordType};
use serde_json::json;

use crate::common::*;

#[derive(Parser, Debug)]
#[command(name = "ebench", version = VERSION, about = "EasyBench – DNS load testing for servers you are authorised to test")]
pub struct Args {
    /// Target server (@IP or IP[:port])
    pub server: String,
    /// Query names file (`name type` per line); default: example.com A
    #[arg(short = 'd', long)]
    pub datafile: Option<std::path::PathBuf>,
    #[arg(short, long)]
    pub name: Option<String>,
    #[arg(short, long, default_value = "A")]
    pub rtype: String,
    /// Target queries per second (0 = as fast as possible within concurrency)
    #[arg(long, default_value_t = 100)]
    pub qps: u32,
    #[arg(long, default_value = "10s")]
    pub duration: String,
    #[arg(short, long, default_value_t = 10)]
    pub concurrency: usize,
    #[arg(long, default_value = "2s")]
    pub timeout: String,
    #[arg(long)]
    pub tcp: bool,
    /// Required for --qps above 5000 or --qps 0
    #[arg(long)]
    pub i_own_this_server: bool,
    #[arg(long)]
    pub json: bool,
}

pub struct Report {
    pub sent: u64,
    pub ok: u64,
    pub errors: u64,
    pub timeouts: u64,
    pub elapsed: Duration,
    pub lat_ms: Vec<f64>,
}

impl Report {
    pub fn print(&self, json_out: bool) {
        let mut l = self.lat_ms.clone();
        l.sort_by(f64::total_cmp);
        let qps = self.ok as f64 / self.elapsed.as_secs_f64().max(0.001);
        let lost = if self.sent > 0 { 100.0 * (self.timeouts as f64) / self.sent as f64 } else { 0.0 };
        if json_out {
            print_structured(
                &json!({ "sent": self.sent, "completed": self.ok, "errors": self.errors, "timeouts": self.timeouts, "lost_percent": lost,
                    "duration_s": self.elapsed.as_secs_f64(), "qps": qps,
                    "latency_ms": { "p50": percentile(&l, 0.5), "p95": percentile(&l, 0.95), "p99": percentile(&l, 0.99), "max": l.last().copied().unwrap_or(0.0) } }),
                false,
            );
        } else {
            println!("Statistics:\n");
            println!("  Queries sent:         {}", self.sent);
            println!("  Queries completed:    {} ({:.2}%)", self.ok, 100.0 * self.ok as f64 / self.sent.max(1) as f64);
            println!("  Queries lost:         {} ({lost:.2}%)", self.timeouts);
            println!("  Errors (non-timeout): {}", self.errors);
            println!("  Run time (s):         {:.3}", self.elapsed.as_secs_f64());
            println!("  Queries per second:   {qps:.1}");
            println!(
                "  Latency p50/p95/p99:  {:.2} / {:.2} / {:.2} ms (max {:.2})",
                percentile(&l, 0.5),
                percentile(&l, 0.95),
                percentile(&l, 0.99),
                l.last().copied().unwrap_or(0.0)
            );
        }
    }
}

/// Run a load test. `qps = 0` means unthrottled.
pub async fn load(
    server: SocketAddr,
    queries: Arc<Vec<(Name, RecordType)>>,
    qps: u32,
    duration: Duration,
    total: Option<u64>,
    concurrency: usize,
    opts: QueryOptions,
) -> Report {
    let sent = Arc::new(AtomicU64::new(0));
    let ok = Arc::new(AtomicU64::new(0));
    let errors = Arc::new(AtomicU64::new(0));
    let timeouts = Arc::new(AtomicU64::new(0));
    let lat = Arc::new(std::sync::Mutex::new(Vec::new()));
    let start = Instant::now();
    let deadline = start + duration;
    let per_worker_interval = if qps > 0 { Some(Duration::from_secs_f64(concurrency as f64 / f64::from(qps))) } else { None };
    let mut handles = Vec::new();
    for w in 0..concurrency.max(1) {
        let (sent, ok, errors, timeouts, lat, queries, opts) =
            (sent.clone(), ok.clone(), errors.clone(), timeouts.clone(), lat.clone(), queries.clone(), opts.clone());
        handles.push(tokio::spawn(async move {
            let mut i = w;
            let mut next = Instant::now();
            loop {
                if Instant::now() >= deadline {
                    break;
                }
                if let Some(t) = total {
                    if sent.fetch_add(1, Ordering::Relaxed) >= t {
                        sent.fetch_sub(1, Ordering::Relaxed);
                        break;
                    }
                } else {
                    sent.fetch_add(1, Ordering::Relaxed);
                }
                let (n, t) = &queries[i % queries.len()];
                i += concurrency;
                let s = Instant::now();
                match query(server, n, *t, &opts).await {
                    Ok(_) => {
                        ok.fetch_add(1, Ordering::Relaxed);
                        if let Ok(mut l) = lat.lock() {
                            l.push(s.elapsed().as_secs_f64() * 1000.0);
                        }
                    }
                    Err(dns_core::CoreError::Timeout(_)) => {
                        timeouts.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(_) => {
                        errors.fetch_add(1, Ordering::Relaxed);
                    }
                }
                if let Some(iv) = per_worker_interval {
                    next += iv;
                    let now = Instant::now();
                    if next > now {
                        tokio::time::sleep(next - now).await;
                    } else {
                        next = now;
                    }
                }
            }
        }));
    }
    for h in handles {
        let _ = h.await;
    }
    let lat_ms = lat.lock().map(|l| l.clone()).unwrap_or_default();
    Report {
        sent: sent.load(Ordering::Relaxed),
        ok: ok.load(Ordering::Relaxed),
        errors: errors.load(Ordering::Relaxed),
        timeouts: timeouts.load(Ordering::Relaxed),
        elapsed: start.elapsed(),
        lat_ms,
    }
}

/// Used by `ed --benchmark N`.
pub async fn run_simple(server: SocketAddr, name: &Name, t: RecordType, n: usize, concurrency: usize, timeout: Duration) -> ExitCode {
    let q = Arc::new(vec![(name.clone(), t)]);
    let opts = QueryOptions { timeout, retries: 0, ..Default::default() };
    let r = load(server, q, 0, Duration::from_secs(3600), Some(n as u64), concurrency, opts).await;
    r.print(false);
    ExitCode::SUCCESS
}

pub fn main() -> ExitCode {
    block_on(run(Args::parse()))
}

pub async fn run(a: Args) -> ExitCode {
    if (a.qps == 0 || a.qps > 5000 || a.concurrency > 500) && !a.i_own_this_server {
        return fail(
            "ebench",
            EXIT_USAGE,
            "high load requested: pass --i-own-this-server to confirm you are authorised to test this server",
        );
    }
    let server = match server_addr(&a.server, 53).await {
        Ok(s) => s,
        Err(e) => return fail("ebench", EXIT_USAGE, e),
    };
    let (duration, timeout) = match (parse_duration(&a.duration), parse_duration(&a.timeout)) {
        (Ok(d), Ok(t)) => (d, t),
        (Err(e), _) | (_, Err(e)) => return fail("ebench", EXIT_USAGE, e),
    };
    let mut qs = Vec::new();
    if let Some(f) = &a.datafile {
        let text = match std::fs::read_to_string(f) {
            Ok(t) => t,
            Err(e) => return fail("ebench", EXIT_USAGE, format!("{}: {e}", f.display())),
        };
        for l in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
            let mut p = l.split_whitespace();
            let (Some(n), t) = (p.next(), p.next().unwrap_or("A")) else { continue };
            if let (Ok(n), Some(t)) = (name_arg(n), parse_type(t)) {
                qs.push((n, t));
            }
        }
    } else {
        let n = a.name.clone().unwrap_or_else(|| "example.com".into());
        match (name_arg(&n), parse_type(&a.rtype)) {
            (Ok(n), Some(t)) => qs.push((n, t)),
            _ => return fail("ebench", EXIT_USAGE, "invalid name or type"),
        }
    }
    if qs.is_empty() {
        return fail("ebench", EXIT_USAGE, "no queries");
    }
    if !a.json {
        println!("[Status] Sending queries to {server} for {:?} at {} QPS (concurrency {})", duration, a.qps, a.concurrency);
    }
    let opts = QueryOptions { timeout, retries: 0, tcp_only: a.tcp, ..Default::default() };
    let r = load(server, Arc::new(qs), a.qps, duration, None, a.concurrency, opts).await;
    r.print(a.json);
    ExitCode::SUCCESS
}
