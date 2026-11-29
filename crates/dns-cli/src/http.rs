//! Tiny blocking HTTP/1.1 client for the local admin API (plain HTTP on loopback).
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use serde_json::Value;

pub fn request(method: &str, url: &str, token: Option<&str>, body: Option<&Value>) -> Result<(u16, Value), String> {
    let rest = url.strip_prefix("http://").ok_or("API URL must start with http:// (use a TLS proxy for remote access)")?;
    let (hostport, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let path = if path.is_empty() { "/" } else { path };
    let addr = hostport.to_socket_addrs().map_err(|e| e.to_string())?.next().ok_or("cannot resolve API host")?;
    let s = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).map_err(|e| e.to_string())?;
    s.set_read_timeout(Some(Duration::from_secs(120))).map_err(|e| e.to_string())?;
    exchange(s, method, hostport, path, token, body)
}

/// The same over the local control socket (no token: the socket's permissions decide).
#[cfg(unix)]
pub fn request_unix(method: &str, socket: &std::path::Path, path: &str, body: Option<&Value>) -> Result<(u16, Value), String> {
    let s = std::os::unix::net::UnixStream::connect(socket).map_err(|e| e.to_string())?;
    s.set_read_timeout(Some(Duration::from_secs(120))).map_err(|e| e.to_string())?;
    exchange(s, method, "localhost", path, None, body)
}

#[cfg(not(unix))]
pub fn request_unix(_: &str, _: &std::path::Path, _: &str, _: Option<&Value>) -> Result<(u16, Value), String> {
    Err("control sockets need a UNIX system".into())
}

fn exchange<S: Read + Write>(
    mut s: S,
    method: &str,
    hostport: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&Value>,
) -> Result<(u16, Value), String> {
    let body = body.map(|b| b.to_string()).unwrap_or_default();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {hostport}\r\nConnection: close\r\nAccept: application/json\r\n");
    if let Some(t) = token {
        req.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    if !body.is_empty() {
        req.push_str(&format!("Content-Type: application/json\r\nContent-Length: {}\r\n", body.len()));
    } else if method != "GET" {
        req.push_str("Content-Length: 0\r\n");
    }
    req.push_str("\r\n");
    req.push_str(&body);
    s.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).map_err(|e| e.to_string())?;
    let (status, body) = dns_core::tls::parse_http_response_limited(&buf, 64 * 1024 * 1024)
        .map_err(|e| e.to_string())?
        .or_else(|| {
            let p = buf.windows(4).position(|w| w == b"\r\n\r\n")?;
            let st = std::str::from_utf8(&buf[..p]).ok()?.split_whitespace().nth(1)?.parse().ok()?;
            Some((st, buf[p + 4..].to_vec()))
        })
        .ok_or("invalid HTTP response")?;
    let v = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&body).unwrap_or(Value::String(String::from_utf8_lossy(&body).into()))
    };
    Ok((status, v))
}
