//! Append-only audit log of administrative actions (JSON lines).
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;

use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct AuditEvent<'a> {
    pub time_unix: u64,
    pub actor: &'a str,
    pub action: &'a str,
    pub target: &'a str,
    pub result: &'a str,
    pub detail: &'a str,
}

pub struct AuditLog {
    path: Option<PathBuf>,
    lock: Mutex<()>,
}

impl AuditLog {
    pub fn new(path: Option<PathBuf>) -> Self {
        Self { path, lock: Mutex::new(()) }
    }

    pub fn record(&self, actor: &str, action: &str, target: &str, result: &str, detail: &str) {
        let ev = AuditEvent { time_unix: dns_core::tsig::now(), actor, action, target, result, detail };
        tracing::info!(target: "audit", actor, action, target, result, detail, "audit");
        let Some(p) = &self.path else { return };
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(d) = p.parent() {
            if let Err(e) = std::fs::create_dir_all(d) {
                tracing::error!(path = %d.display(), error = %e, "cannot create audit log directory");
                return;
            }
        }
        let line = match serde_json::to_string(&ev) {
            Ok(line) => line,
            Err(e) => {
                tracing::error!(path = %p.display(), error = %e, "cannot serialize audit event");
                return;
            }
        };
        match std::fs::OpenOptions::new().create(true).append(true).open(p) {
            Ok(mut f) => {
                if let Err(e) = writeln!(f, "{line}") {
                    tracing::error!(path = %p.display(), error = %e, "cannot write audit event");
                }
            }
            Err(e) => tracing::error!(path = %p.display(), error = %e, "cannot open audit log"),
        }
    }

    /// Last `n` audit entries (raw JSON lines).
    pub fn tail(&self, n: usize) -> Vec<serde_json::Value> {
        let Some(p) = &self.path else { return Vec::new() };
        let text = match read_end(p, n) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
            Err(e) => {
                tracing::error!(path = %p.display(), error = %e, "cannot read audit log");
                return Vec::new();
            }
        };
        let lines: Vec<&str> = text.lines().collect();
        let mut malformed = 0usize;
        let entries: Vec<serde_json::Value> = lines[lines.len().saturating_sub(n)..]
            .iter()
            .filter_map(|line| match serde_json::from_str(line) {
                Ok(event) => Some(event),
                Err(_) => {
                    malformed += 1;
                    None
                }
            })
            .collect();
        if malformed > 0 {
            tracing::warn!(path = %p.display(), skipped = malformed, "malformed audit log entries skipped");
        }
        entries
    }
}

/// Most of the log read for one request.
const MAX_TAIL: u64 = 16 << 20;

/// The end of the file with at least `lines` whole lines (fewer if it has fewer, or if
/// they take more than [`MAX_TAIL`]). The log grows without bound; memory must not.
fn read_end(p: &std::path::Path, lines: usize) -> std::io::Result<String> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(p)?;
    let len = f.metadata()?.len();
    let mut want = 64 << 10;
    loop {
        let start = len.saturating_sub(want);
        f.seek(SeekFrom::Start(start))?;
        let mut buf = Vec::new();
        (&mut f).take(want).read_to_end(&mut buf)?;
        if start == 0 || want >= MAX_TAIL || buf.iter().filter(|b| **b == b'\n').count() > lines {
            // drop the line cut in half at the start
            let from = if start == 0 { 0 } else { buf.iter().position(|b| *b == b'\n').map_or(buf.len(), |i| i + 1) };
            return Ok(String::from_utf8_lossy(&buf[from..]).into_owned());
        }
        want *= 4;
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn tail_of_a_long_log_reads_only_its_end() {
        let p = std::env::temp_dir().join(format!("easydns-audit-{}.log", std::process::id()));
        let log = AuditLog::new(Some(p.clone()));
        assert!(log.tail(5).is_empty());
        log.record("a", "first", "t", "ok", "");
        assert_eq!(log.tail(5).len(), 1);
        let mut f = std::fs::OpenOptions::new().append(true).open(&p).unwrap();
        for i in 0..5000 {
            writeln!(f, "{{\"action\":\"n{i}\",\"detail\":\"{}\"}}", "x".repeat(200)).unwrap();
        }
        assert!(read_end(&p, 3).unwrap().len() <= 64 << 10);
        let t = log.tail(1000);
        assert_eq!((t.len(), t[0]["action"].as_str().unwrap(), t[999]["action"].as_str().unwrap()), (1000, "n4000", "n4999"));
        assert_eq!(log.tail(10_000).len(), 5001);
        let _ = std::fs::remove_file(p);
    }
}
