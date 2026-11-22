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
            let _ = std::fs::create_dir_all(d);
        }
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(p)
            && let Ok(line) = serde_json::to_string(&ev)
        {
            let _ = writeln!(f, "{line}");
        }
    }

    /// Last `n` audit entries (raw JSON lines).
    pub fn tail(&self, n: usize) -> Vec<serde_json::Value> {
        let Some(p) = &self.path else { return Vec::new() };
        let text = std::fs::read_to_string(p).unwrap_or_default();
        let lines: Vec<&str> = text.lines().collect();
        lines[lines.len().saturating_sub(n)..].iter().filter_map(|l| serde_json::from_str(l).ok()).collect()
    }
}
