//! Token authentication, roles, client ACL and request rate limiting.
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use axum::extract::{ConnectInfo, Request, State};
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use dns_config::{ApiRole, Config};
use dns_policy::Acl;

use crate::ApiState;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Role {
    Admin,
    ReadOnly,
}

/// Who made a request (inserted into request extensions).
#[derive(Debug, Clone)]
pub struct Caller {
    pub name: String,
    pub role: Role,
    pub ip: IpAddr,
}

struct Token {
    name: String,
    role: Role,
    hash: [u8; 32],
}

pub struct Auth {
    required: bool,
    tokens: Vec<Token>,
    acl: Acl,
    rpm: u32,
    buckets: Mutex<HashMap<IpAddr, (f64, Instant)>>,
}

/// SHA-256 of a token (hex), for `sha256:` token references.
pub fn hash_token(t: &str) -> String {
    data_encoding::HEXLOWER.encode(ring::digest::digest(&ring::digest::SHA256, t.as_bytes()).as_ref())
}

fn sha(t: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(ring::digest::digest(&ring::digest::SHA256, t.as_bytes()).as_ref());
    out
}

impl Auth {
    pub fn from_config(cfg: &Config) -> Result<Self, String> {
        let mut tokens = Vec::new();
        for t in &cfg.api.tokens {
            let hash = if let Some(h) = t.token.strip_prefix("sha256:") {
                let b = data_encoding::HEXLOWER_PERMISSIVE.decode(h.as_bytes()).map_err(|_| format!("token {}: bad sha256 hex", t.name))?;
                <[u8; 32]>::try_from(b.as_slice()).map_err(|_| format!("token {}: sha256 must be 32 bytes", t.name))?
            } else {
                sha(&cfg.resolve_secret(&t.token).map_err(|e| format!("token {}: {e}", t.name))?)
            };
            let role = match t.role {
                ApiRole::Admin => Role::Admin,
                ApiRole::ReadOnly => Role::ReadOnly,
            };
            tokens.push(Token { name: t.name.clone(), role, hash });
        }
        if cfg.api.local_token && cfg.api.tcp {
            let tok = ensure_control_token(&cfg.control_token_path())?;
            tokens.push(Token { name: "local-control".into(), role: Role::Admin, hash: sha(&tok) });
        }
        Ok(Self {
            required: cfg.api.auth_required,
            tokens,
            acl: Acl(cfg.expand_acl(&cfg.api.allowed_clients)?),
            rpm: cfg.api.requests_per_minute.max(1),
            buckets: Mutex::new(HashMap::new()),
        })
    }

    fn check_rate(&self, ip: IpAddr) -> bool {
        let mut m = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        let cap = f64::from(self.rpm);
        let now = Instant::now();
        if m.len() > 10_000 {
            // forget only clients whose allowance is full again
            m.retain(|_, (left, t)| *left + now.duration_since(*t).as_secs_f64() * cap / 60.0 < cap);
        }
        let e = m.entry(ip).or_insert((cap, now));
        e.0 = (e.0 + now.duration_since(e.1).as_secs_f64() * cap / 60.0).min(cap);
        e.1 = now;
        if e.0 >= 1.0 {
            e.0 -= 1.0;
            true
        } else {
            false
        }
    }

    fn identify(&self, header: Option<&str>) -> Option<(String, Role)> {
        let tok = header?.strip_prefix("Bearer ")?.trim();
        let h = sha(tok);
        let mut found = None;
        for t in &self.tokens {
            // constant-time comparison over all tokens
            if ct_eq(&h, &t.hash) {
                found = Some((t.name.clone(), t.role));
            }
        }
        found
    }
}

/// Read the local control token, creating it (random 256-bit, hex, mode 0640) if missing.
pub fn ensure_control_token(path: &std::path::Path) -> Result<String, String> {
    if let Ok(t) = std::fs::read_to_string(path) {
        let t = t.trim().to_string();
        if t.len() >= 32 {
            return Ok(t);
        }
    }
    let mut raw = [0u8; 32];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut raw).map_err(|_| "random generator failed".to_string())?;
    let tok = data_encoding::HEXLOWER.encode(&raw);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let tmp = path.with_extension("token.tmp");
    {
        use std::io::Write;
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o640);
        let mut f = o.open(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
        f.write_all(format!("{tok}\n").as_bytes()).map_err(|e| e.to_string())?;
    }
    std::fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))?;
    tracing::info!(path = %path.display(), "created local control token for the easydns CLI");
    Ok(tok)
}

/// Constant-time equality for fixed-size digests.
fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b.iter()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub fn error(status: StatusCode, msg: &str) -> Response {
    (status, axum::Json(serde_json::json!({ "error": { "status": status.as_u16(), "message": msg } }))).into_response()
}

/// Middleware: ACL -> rate limit -> authentication -> role check.
/// Control socket: whoever can open the socket file is an administrator.
#[cfg(unix)]
pub async fn guard_unix(ConnectInfo(peer): ConnectInfo<crate::UnixPeer>, mut req: Request, next: Next) -> Response {
    let name = match (peer.uid, peer.pid) {
        (Some(uid), Some(pid)) => format!("unix:uid={uid},pid={pid}"),
        (Some(uid), None) => format!("unix:uid={uid}"),
        _ => "unix".to_string(),
    };
    req.extensions_mut().insert(Caller { name, role: Role::Admin, ip: IpAddr::from([127, 0, 0, 1]) });
    next.run(req).await
}

pub async fn guard(State(st): State<Arc<ApiState>>, ConnectInfo(peer): ConnectInfo<SocketAddr>, mut req: Request, next: Next) -> Response {
    let ip = dns_policy::canonical_ip(peer.ip());
    let a = &st.auth;
    if !a.acl.contains(ip) {
        return error(StatusCode::FORBIDDEN, "client address not allowed");
    }
    if !a.check_rate(ip) {
        return error(StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded");
    }
    let path = req.uri().path().to_string();
    let public = matches!(path.as_str(), "/healthz" | "/readyz" | "/api/v1/health");
    let caller = match a.identify(req.headers().get("authorization").and_then(|v| v.to_str().ok())) {
        Some((name, role)) => Caller { name, role, ip },
        None if public || !a.required => {
            Caller { name: "anonymous".into(), role: if a.required { Role::ReadOnly } else { Role::Admin }, ip }
        }
        None => return error(StatusCode::UNAUTHORIZED, "missing or invalid bearer token"),
    };
    let mutating = !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);
    if mutating && caller.role != Role::Admin {
        return error(StatusCode::FORBIDDEN, "admin role required");
    }
    req.extensions_mut().insert(caller);
    next.run(req).await
}
