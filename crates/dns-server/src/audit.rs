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
        let text = match std::fs::read_to_string(p) {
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
