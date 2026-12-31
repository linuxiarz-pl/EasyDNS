//! Looking at and working on everything at once: what is asked now, finding records in
//! all zones, replacing an address everywhere, checking a zone, pausing block lists.
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::extract::{Extension, Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use dns_authoritative::{Zone, ZoneEntry, ZoneKind};
use dns_core::client::QueryOptions;
use dns_core::proto::op::ResponseCode;
use dns_core::proto::rr::{LowerName, Name, RData, Record, RecordType};
use dns_server::Runtime;
use serde::Deserialize;
use serde_json::json;

use crate::auth::{Caller, error};
use crate::handlers::{St, audit, ok, record_json, zone_entry};

#[derive(Deserialize)]
pub struct TopQuery {
    minutes: Option<u64>,
    limit: Option<usize>,
}

/// Most asked names, most active clients, blocked and failing names of the last minutes.
pub async fn stats_top(State(st): St, Extension(c): Extension<Caller>, Query(q): Query<TopQuery>) -> Response {
    if c.role != crate::Role::Admin {
        return error(StatusCode::FORBIDDEN, "names and clients require administrator role, like the query log");
    }
    let s = &st.server.shared;
    let cfg = s.rt().cfg.clone();
    let minutes = q.minutes.unwrap_or(60).clamp(1, dns_server::top::MINUTES);
    let r = s.top.report(minutes, q.limit.unwrap_or(20).clamp(1, 100));
    let names = |v: Vec<(String, u64)>| v.into_iter().map(|(n, c)| json!({ "name": n, "count": c })).collect::<Vec<_>>();
    let anonymized = cfg.logging.resolver_query.anonymize_clients;
    let client = |ip: IpAddr| match (anonymized, ip) {
        (false, _) => ip.to_string(),
        (true, IpAddr::V4(_)) => format!("{ip}/24"),
        (true, IpAddr::V6(_)) => format!("{ip}/48"),
    };
    ok(json!({
        "enabled": cfg.logging.top_queries, "minutes": minutes, "seconds": r.seconds,
        "queries": r.total, "sampled_every": r.sampled_every, "clients_anonymized": anonymized,
        "names": names(r.names), "blocked": names(r.blocked), "nxdomain": names(r.nxdomain), "failed": names(r.failed),
        "clients": r.clients.into_iter().map(|(ip, c)| json!({ "client": client(ip), "count": c })).collect::<Vec<_>>(),
    }))
}

#[derive(Deserialize)]
pub struct Pause {
    minutes: u64,
}

/// Do not apply block lists for some minutes. Nothing is written to the configuration.
pub async fn policy_pause(State(st): St, Extension(c): Extension<Caller>, Json(b): Json<Pause>) -> Response {
    if !(1..=1440).contains(&b.minutes) {
        return error(StatusCode::BAD_REQUEST, "minutes must be 1..1440");
    }
    if !st.server.shared.rt().cfg.policy.enabled {
        return error(StatusCode::CONFLICT, "blocking is switched off, so it cannot be paused");
    }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
    let until = now + b.minutes * 60;
    st.server.shared.pause_blocking(until);
    audit(&st, &c, "protection-pause", "policy", "ok", &format!("{} min", b.minutes));
    ok(json!({ "paused_until": until }))
}

pub async fn policy_resume(State(st): St, Extension(c): Extension<Caller>) -> Response {
    if st.server.shared.blocking_paused_until().is_some() {
        st.server.shared.pause_blocking(0);
        audit(&st, &c, "protection-resume", "policy", "ok", "");
    }
    ok(json!({ "paused_until": null }))
}

fn kind(e: &ZoneEntry) -> String {
    format!("{:?}", e.kind).to_ascii_lowercase()
}

#[derive(Deserialize)]
pub struct Search {
    q: String,
    #[serde(rename = "type")]
    rtype: Option<String>,
    limit: Option<usize>,
}

/// Records of all zones whose name or data contains the text (case does not matter).
pub async fn records_search(State(st): St, Query(q): Query<Search>) -> Response {
    let want = q.q.trim().to_ascii_lowercase();
    if want.is_empty() || want.len() > 255 {
        return error(StatusCode::BAD_REQUEST, "q must have 1..255 characters");
    }
    let rtype = match q.rtype.as_deref().filter(|t| !t.is_empty()).map(dns_core::names::parse_rtype) {
        Some(None) => return error(StatusCode::BAD_REQUEST, "unknown record type"),
        Some(t) => t,
        None => None,
    };
    let limit = q.limit.unwrap_or(200).clamp(1, 1000);
    let rt = st.server.shared.rt();
    // large zones take a while and must not hold up a worker that answers queries
    let search = move || {
        let (mut items, mut total) = (Vec::new(), 0usize);
        for e in rt.zones.all() {
            let Some(zone) = e.editing_view() else { continue };
            let editable = e.kind == ZoneKind::Primary;
            zone.for_each_record(|r| {
                let t = r.record_type();
                if rtype.map_or(dns_core::dnssec::is_dnssec_type(t), |w| w != t) {
                    return;
                }
                if !r.name.to_string().to_ascii_lowercase().contains(&want)
                    && !dns_core::zonefile::rdata_text(&r).to_ascii_lowercase().contains(&want)
                {
                    return;
                }
                total += 1;
                if items.len() < limit {
                    let mut v = record_json(&r);
                    v["zone"] = json!(e.name.to_string());
                    v["zone_kind"] = json!(kind(e));
                    v["editable"] = json!(editable && t != RecordType::SOA);
                    items.push(v);
                }
            });
        }
        json!({ "items": items, "total": total })
    };
    match tokio::task::spawn_blocking(search).await {
        Ok(v) => ok(v),
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

#[derive(Deserialize)]
pub struct Replace {
    from: String,
    to: String,
    /// Only these zones; all primary zones when left out.
    zones: Option<Vec<ZoneAt>>,
    #[serde(default)]
    dry_run: bool,
}

#[derive(Deserialize)]
pub struct ZoneAt {
    name: String,
    /// Change the zone only if it still has this serial.
    serial: Option<u32>,
}

enum Swap {
    Address(IpAddr, IpAddr),
    Host(LowerName, Name),
}

impl Swap {
    fn parse(from: &str, to: &str) -> Result<Self, String> {
        let (from, to) = (from.trim(), to.trim());
        match (from.parse::<IpAddr>(), to.parse::<IpAddr>()) {
            (Ok(a), Ok(b)) if a.is_ipv4() != b.is_ipv4() => Err("both addresses must be IPv4, or both IPv6".into()),
            (Ok(a), Ok(b)) if a == b => Err("from and to are the same".into()),
            (Ok(a), Ok(b)) => Ok(Self::Address(a, b)),
            (Err(_), Err(_)) => {
                let name = |s: &str| dns_core::names::parse_name(s).map_err(|e| e.to_string());
                let (a, b) = (name(from)?, name(to)?);
                if a.is_root() || b.is_root() {
                    return Err("from and to must be host names or addresses".into());
                }
                if LowerName::new(&a) == LowerName::new(&b) {
                    return Err("from and to are the same".into());
                }
                Ok(Self::Host(LowerName::new(&a), b))
            }
            _ => Err("from and to must both be addresses or both host names".into()),
        }
    }

    fn apply(&self, r: &Record) -> Option<Record> {
        let mut new = r.clone();
        match (self, &mut new.data) {
            (Self::Address(IpAddr::V4(a), IpAddr::V4(b)), RData::A(x)) if x.0 == *a => x.0 = *b,
            (Self::Address(IpAddr::V6(a), IpAddr::V6(b)), RData::AAAA(x)) if x.0 == *a => x.0 = *b,
            (Self::Host(a, b), RData::CNAME(x)) if LowerName::new(&x.0) == *a => x.0 = b.clone(),
            (Self::Host(a, b), RData::NS(x)) if LowerName::new(&x.0) == *a => x.0 = b.clone(),
            (Self::Host(a, b), RData::PTR(x)) if LowerName::new(&x.0) == *a => x.0 = b.clone(),
            (Self::Host(a, b), RData::MX(x)) if LowerName::new(&x.exchange) == *a => x.exchange = b.clone(),
            (Self::Host(a, b), RData::SRV(x)) if LowerName::new(&x.target) == *a => x.target = b.clone(),
            _ => return None,
        }
        Some(new)
    }
}

/// Is `what` in `text` as a whole address or name, not as a part of a longer one?
fn mentions(text: &str, what: &str) -> bool {
    let inside = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_');
    let text = text.to_ascii_lowercase();
    text.match_indices(what).any(|(i, _)| {
        let before = text[..i].chars().next_back();
        let mut after = text[i + what.len()..].chars();
        let next = after.next();
        let longer = next == Some('.') && after.next().is_some_and(inside);
        !before.is_some_and(|c| inside(c) || c == '.') && !next.is_some_and(inside) && !longer
    })
}

/// Put a new address (A, AAAA) or host name (CNAME, NS, PTR, MX, SRV) in place of an old
/// one in all primary zones. Each zone changes as a whole or not at all. Other records
/// that contain the old value, such as SPF, are only listed.
pub async fn records_replace(State(st): St, Extension(c): Extension<Caller>, Json(b): Json<Replace>) -> Response {
    let swap = match Swap::parse(&b.from, &b.to) {
        Ok(s) => s,
        Err(m) => return error(StatusCode::BAD_REQUEST, &m),
    };
    let mut only = BTreeMap::new();
    for z in b.zones.iter().flatten() {
        match dns_core::names::parse_lower(&z.name) {
            Ok(n) => only.insert(n, z.serial),
            Err(e) => return error(StatusCode::BAD_REQUEST, &e.to_string()),
        };
    }
    let limited = b.zones.is_some();
    let what = match &swap {
        Swap::Address(a, _) => a.to_string(),
        Swap::Host(a, _) => a.to_string().trim_end_matches('.').to_ascii_lowercase(),
    };
    let rt = st.server.shared.rt();
    if let Some(n) = only.keys().find(|n| !rt.zones.all().iter().any(|e| e.lname == **n)) {
        return error(StatusCode::NOT_FOUND, &format!("zone {n} not found"));
    }
    let state = Arc::clone(&st);
    let work = move || {
        let (mut zones, mut other, mut changed, mut failed) = (Vec::new(), Vec::new(), 0usize, 0usize);
        for e in rt.zones.all() {
            if limited && !only.contains_key(&e.lname) {
                continue;
            }
            let Some(cur) = e.editing_view() else { continue };
            let (mut removed, mut added, mut untouched) = (Vec::new(), Vec::new(), Vec::new());
            cur.for_each_record(|r| {
                if r.record_type() == RecordType::SOA || dns_core::dnssec::is_dnssec_type(r.record_type()) {
                    return;
                }
                match swap.apply(&r) {
                    Some(new) => {
                        removed.push(r);
                        added.push(new);
                    }
                    None if mentions(&dns_core::zonefile::rdata_text(&r), &what) => untouched.push(r),
                    None => {}
                }
            });
            let note = |r: &Record, reason: &str| {
                let mut v = record_json(r);
                v["zone"] = json!(e.name.to_string());
                v["reason"] = json!(reason);
                v
            };
            other.extend(untouched.iter().map(|r| note(r, "type")));
            if removed.is_empty() {
                continue;
            }
            if e.kind != ZoneKind::Primary {
                other.extend(removed.iter().map(|r| note(r, "not-primary")));
                continue;
            }
            let serial = cur.serial();
            let mut z = json!({
                "zone": e.name.to_string(), "serial": serial, "views": e.views,
                "records": removed.iter().zip(&added).map(|(a, b)| json!({ "before": record_json(a), "after": record_json(b) })).collect::<Vec<_>>(),
            });
            let expected = only.get(&e.lname).copied().flatten();
            let result = if expected.is_some_and(|s| s != serial) {
                Err("the zone has changed in the meantime".to_string())
            } else if b.dry_run {
                Ok(None)
            } else {
                e.modify_if_serial(serial, &removed, &added)
                    .and_then(|s| s.map(Some).ok_or_else(|| "the zone has changed in the meantime".into()))
            };
            match result {
                Ok(new) => {
                    changed += removed.len();
                    if let Some(s) = new {
                        z["new_serial"] = json!(s);
                        e.send_notifies();
                        audit(&state, &c, "records-replace", &e.name.to_string(), "ok", &format!("{} -> {}: {} records, serial {s}", b.from.trim(), b.to.trim(), removed.len()));
                    }
                }
                Err(m) => {
                    failed += 1;
                    if !b.dry_run {
                        audit(&state, &c, "records-replace", &e.name.to_string(), "rejected", &m);
                    }
                    z["error"] = json!(m);
                }
            }
            zones.push(z);
        }
        json!({ "dry_run": b.dry_run, "records": changed, "failed": failed, "zones": zones, "other": other })
    };
    // sending NOTIFY needs the runtime, which a blocking thread still has
    match tokio::task::spawn_blocking(work).await {
        Ok(v) => ok(v),
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

/// Lookups for one check: at most this many names outside the zone.
const MAX_LOOKUPS: usize = 40;
const MAX_SERVERS: usize = 13;

struct Finding {
    level: &'static str,
    code: &'static str,
    name: String,
    detail: String,
}

fn quick() -> QueryOptions {
    QueryOptions { timeout: Duration::from_secs(2), retries: 1, recursion_desired: false, ..Default::default() }
}

/// Resolve a name outside the zone: with this server's own resolution, or else with the
/// system's resolver. `None` when there is neither or it does not answer.
async fn outside(rt: &Runtime, name: &Name, t: RecordType) -> Option<(ResponseCode, Vec<Record>)> {
    let good = |r: &ResponseCode| matches!(r, ResponseCode::NoError | ResponseCode::NXDomain);
    let limit = Duration::from_secs(6);
    if rt.router.can_resolve() {
        let a = rt.router.resolve(name, t, IpAddr::from([127, 0, 0, 1]), None, false, false);
        if let Ok(a) = tokio::time::timeout(limit, a).await
            && good(&a.rcode)
        {
            return Some((a.rcode, a.answers));
        }
    }
    let conf = tokio::fs::read_to_string("/etc/resolv.conf").await.ok()?;
    let servers = conf.lines().filter_map(|l| l.trim().strip_prefix("nameserver")?.trim().parse::<IpAddr>().ok());
    for ip in servers.take(2) {
        let o = QueryOptions { recursion_desired: true, ..quick() };
        if let Ok(Ok(x)) = tokio::time::timeout(limit, dns_core::client::query(SocketAddr::new(ip, 53), name, t, &o)).await
            && good(&x.message.metadata.response_code)
        {
            return Some((x.message.metadata.response_code, x.message.answers));
        }
    }
    None
}

fn addresses(records: &[Record]) -> Vec<IpAddr> {
    records
        .iter()
        .filter_map(|r| match &r.data {
            RData::A(a) => Some(IpAddr::V4(a.0)),
            RData::AAAA(a) => Some(IpAddr::V6(a.0)),
            _ => None,
        })
        .collect()
}

async fn host_addresses(rt: &Runtime, zone: Option<&Zone>, host: &Name) -> Option<Vec<IpAddr>> {
    let l = LowerName::new(host);
    let mut out = Vec::new();
    if let Some(z) = zone.filter(|z| z.origin_lower().zone_of(&l)) {
        for t in [RecordType::A, RecordType::AAAA] {
            if let Some(s) = z.rrset(&l, t) {
                out.extend(addresses(&s.records));
            }
        }
        return Some(out);
    }
    let (a, b) = tokio::join!(outside(rt, host, RecordType::A), outside(rt, host, RecordType::AAAA));
    if a.is_none() && b.is_none() {
        return None;
    }
    for (_, r) in [a, b].into_iter().flatten() {
        out.extend(addresses(&r));
    }
    Some(out)
}

fn ns_names(records: &[Record], owner: &LowerName) -> BTreeSet<LowerName> {
    records
        .iter()
        .filter(|r| LowerName::new(&r.name) == *owner)
        .filter_map(|r| match &r.data {
            RData::NS(n) => Some(LowerName::new(&n.0)),
            _ => None,
        })
        .collect()
}

/// Can this machine send to the address at all? Without IPv6 it cannot, which says nothing
/// about the other server. Connecting a UDP socket only looks up the route.
fn has_route(ip: IpAddr) -> bool {
    let any: IpAddr = if ip.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
    std::net::UdpSocket::bind((any, 0)).and_then(|s| s.connect((ip, 53))).is_ok()
}

pub(crate) struct Delegation {
    parent: Name,
    ns: BTreeSet<LowerName>,
    /// `None` when the parent did not tell.
    pub(crate) ds: Option<Vec<Record>>,
}

/// DS records as a server of the parent zone gives them. This server's own resolution would
/// not do: it answers for the zone itself, and there is no DS in there.
async fn parent_ds(ip: IpAddr, zone: &Name) -> Option<Vec<Record>> {
    let x = dns_core::client::query(SocketAddr::new(ip, 53), zone, RecordType::DS, &quick()).await.ok()?;
    let m = &x.message;
    // a server with both zones may answer from the child
    let child = m.authorities.iter().any(|r| r.record_type() == RecordType::SOA && LowerName::new(&r.name) == LowerName::new(zone));
    if !m.metadata.authoritative || child || m.metadata.response_code != ResponseCode::NoError {
        return None;
    }
    Some(m.answers.iter().filter(|r| r.record_type() == RecordType::DS).cloned().collect())
}

/// The delegation as the servers of the parent zone give it.
pub(crate) async fn delegation(rt: &Runtime, zone: &Name) -> Option<Delegation> {
    let own = LowerName::new(zone);
    let mut parent = zone.base_name();
    for _ in 0..4 {
        if parent.is_root() && zone.num_labels() > 1 {
            return None; // the root is not the parent of such a name
        }
        let (_, answers) = outside(rt, &parent, RecordType::NS).await?;
        let servers = ns_names(&answers, &LowerName::new(&parent));
        for s in servers.iter().take(3) {
            let host = Name::from(s);
            for ip in host_addresses(rt, None, &host).await.unwrap_or_default().into_iter().filter(IpAddr::is_ipv4).take(1) {
                if let Ok(x) = dns_core::client::query(SocketAddr::new(ip, 53), zone, RecordType::NS, &quick()).await {
                    let m = &x.message;
                    let set = ns_names(m.authorities.iter().chain(&m.answers).cloned().collect::<Vec<_>>().as_slice(), &own);
                    if !set.is_empty() || m.metadata.authoritative {
                        return Some(Delegation { parent, ns: set, ds: parent_ds(ip, zone).await });
                    }
                }
            }
        }
        if !servers.is_empty() || parent.is_root() {
            return None;
        }
        parent = parent.base_name();
    }
    None
}

/// Look for mistakes in a zone and compare it with what the other name servers and the
/// parent zone say.
pub async fn zone_check(State(st): St, Path(zone): Path<String>) -> Response {
    let e = match zone_entry(&st, &zone) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let Some(cur) = e.current() else { return error(StatusCode::SERVICE_UNAVAILABLE, "zone not loaded or expired") };
    let rt = st.server.shared.rt();
    let origin = e.name.clone();
    let own = LowerName::new(&origin);
    let mut found: Vec<Finding> = Vec::new();
    let mut add = |level, code, name: &Name, detail: String| found.push(Finding { level, code, name: name.to_string(), detail });

    // 1. The zone by itself.
    let (mut targets, mut txt, mut has_mx, mut has_caa) = (BTreeMap::<LowerName, (Name, &str)>::new(), Vec::new(), false, false);
    let mut truncated = false;
    for a in e.alias_status() {
        if a.error.is_some() || a.checked_unix.is_some() && a.addresses.is_empty() {
            add("warning", "alias-unresolved", &Name::from_ascii(&a.name).unwrap_or_default(), a.target);
        }
    }
    {
        let mut ttls: BTreeMap<(LowerName, RecordType), u32> = BTreeMap::new();
        let mut uneven = BTreeSet::new();
        cur.for_each_record(|r| {
            let t = r.record_type();
            if t == RecordType::SOA || dns_core::dnssec::is_dnssec_type(t) {
                return;
            }
            let owner = LowerName::new(&r.name);
            if *ttls.entry((owner.clone(), t)).or_insert(r.ttl) != r.ttl {
                uneven.insert((owner.clone(), t));
            }
            if r.ttl == 0 {
                add("warning", "ttl-zero", &r.name, t.to_string());
            }
            let (target, what) = match &r.data {
                RData::NS(x) => (&x.0, "NS"),
                RData::MX(x) => (&x.exchange, "MX"),
                RData::SRV(x) => (&x.target, "SRV"),
                RData::CNAME(x) => (&x.0, "CNAME"),
                RData::TXT(_) => {
                    let l = owner.to_string().to_ascii_lowercase();
                    if owner == own || l.starts_with("_dmarc.") {
                        txt.push((owner, dns_core::zonefile::rdata_text(&r).replace("\" \"", "").replace('"', "")));
                    }
                    return;
                }
                RData::CAA(_) => {
                    has_caa |= owner == own;
                    return;
                }
                _ => return,
            };
            has_mx |= what == "MX" && owner == own && !target.is_root();
            if target.is_root() {
                return; // "no service here"
            }
            let l = LowerName::new(target);
            if !own.zone_of(&l) {
                if targets.len() < MAX_LOOKUPS {
                    targets.entry(l).or_insert_with(|| (r.name.clone(), what));
                } else {
                    truncated = true;
                }
                return;
            }
            let any = |t| matches!(cur.lookup(target, t, false), dns_authoritative::zone::Lookup::Answer { ref answers, .. } if !answers.is_empty());
            let address = any(RecordType::A) || any(RecordType::AAAA);
            if what != "CNAME" && cur.rrset(&l, RecordType::CNAME).is_some() {
                add("warning", "target-is-cname", &r.name, format!("{what} {target}"));
            } else if matches!(cur.lookup(target, RecordType::A, false), dns_authoritative::zone::Lookup::Referral { .. }) {
                // answered by the servers of the subzone
            } else if what == "CNAME" && matches!(cur.lookup(target, RecordType::A, false), dns_authoritative::zone::Lookup::NxDomain { .. }) {
                add("error", "target-missing", &r.name, format!("{what} {target}"));
            } else if what != "CNAME" && !address {
                add("error", "target-no-address", &r.name, format!("{what} {target}"));
            }
        });
        for (n, t) in uneven {
            add("warning", "ttl-differs", &Name::from(&n), t.to_string());
        }
    }
    let (refresh, retry, expire, negative) = cur.soa_timers();
    if retry >= refresh {
        add("warning", "soa-retry", &origin, format!("retry {retry}, refresh {refresh}"));
    }
    if expire < refresh.saturating_add(retry) {
        add("error", "soa-expire", &origin, format!("expire {expire}, refresh {refresh}, retry {retry}"));
    }
    if negative > 86_400 {
        add("warning", "soa-negative", &origin, negative.to_string());
    }
    let reverse = ["in-addr.arpa.", "ip6.arpa."].iter().any(|s| own.to_string().ends_with(s));
    if !reverse {
        let spf = txt.iter().filter(|(n, t)| *n == own && (t.to_ascii_lowercase() + " ").starts_with("v=spf1 ")).count();
        let dmarc = Name::from_ascii("_dmarc").ok().and_then(|n| n.append_domain(&origin).ok()).map(|n| LowerName::new(&n));
        let has_dmarc = txt.iter().any(|(n, t)| Some(n) == dmarc.as_ref() && t.to_ascii_lowercase().starts_with("v=dmarc1"));
        if spf > 1 {
            add("error", "spf-twice", &origin, spf.to_string());
        } else if spf == 0 && has_mx {
            add("warning", "spf-missing", &origin, String::new());
        }
        if !has_dmarc && has_mx {
            add("warning", "dmarc-missing", &origin, String::new());
        }
        if !has_caa {
            add("info", "caa-missing", &origin, String::new());
        }
    }
    let hosts: Vec<Name> = cur
        .rrset(&own, RecordType::NS)
        .map(|s| s.records)
        .unwrap_or_default()
        .iter()
        .filter_map(|r| if let RData::NS(n) = &r.data { Some(n.0.clone()) } else { None })
        .collect();
    if hosts.len() < 2 {
        add("warning", "one-ns", &origin, hosts.len().to_string());
    }

    // 2. Everything outside, all at the same time.
    let servers = async {
        let mut set = tokio::task::JoinSet::new();
        for (i, host) in hosts.iter().take(MAX_SERVERS).cloned().enumerate() {
            let (rt, cur, origin) = (Arc::clone(&rt), cur.clone(), origin.clone());
            set.spawn(async move {
                let ips = host_addresses(&rt, Some(&cur), &host).await;
                let mut out = Vec::new();
                for ip in ips.iter().flatten().take(4).copied() {
                    if !has_route(ip) {
                        out.push(json!({ "address": ip, "state": "unreachable" }));
                        continue;
                    }
                    let r = dns_core::client::query(SocketAddr::new(ip, 53), &origin, RecordType::SOA, &quick()).await;
                    let v = match r {
                        Err(_) => json!({ "address": ip, "state": "no-answer" }),
                        Ok(x) => {
                            let serial = x.message.answers.iter().find_map(|r| if let RData::SOA(s) = &r.data { Some(s.serial) } else { None });
                            let state = if serial.is_some() && x.message.metadata.authoritative { "ok" } else { "not-authoritative" };
                            json!({ "address": ip, "state": state, "serial": serial, "ms": (x.elapsed.as_secs_f64() * 10_000.0).round() / 10.0 })
                        }
                    };
                    out.push(v);
                }
                (i, host, ips.map(|v| v.len()), out)
            });
        }
        let mut all: Vec<_> = Vec::new();
        while let Some(r) = set.join_next().await {
            all.extend(r.ok());
        }
        all.sort_by_key(|x| x.0);
        all
    };
    let lookups = async {
        let mut set = tokio::task::JoinSet::new();
        for (l, (owner, what)) in &targets {
            let (rt, name, owner, what) = (Arc::clone(&rt), Name::from(l), owner.clone(), what.to_string());
            set.spawn(async move { (outside(&rt, &name, RecordType::A).await, name, owner, what) });
        }
        let mut all: Vec<_> = Vec::new();
        while let Some(r) = set.join_next().await {
            all.extend(r.ok());
        }
        all
    };
    let (servers, lookups, parent) = tokio::join!(servers, lookups, delegation(&rt, &origin));

    let mut unknown = 0;
    for (r, name, owner, what) in lookups {
        match r {
            Some((ResponseCode::NXDomain, _)) => add("error", "target-missing", &owner, format!("{what} {name}")),
            Some(_) => {}
            None => unknown += 1,
        }
    }
    let serial = cur.serial();
    let mut nameservers = Vec::new();
    for (_, host, resolved, answers) in servers {
        if resolved == Some(0) && !own.zone_of(&LowerName::new(&host)) {
            add("error", "ns-no-address", &origin, host.to_string());
        }
        for a in &answers {
            let detail = format!("{host} {}", a["address"].as_str().unwrap_or_default());
            match a["state"].as_str() {
                Some("no-answer") => add("error", "ns-no-answer", &origin, detail),
                Some("not-authoritative") => add("error", "ns-not-authoritative", &origin, detail),
                _ => {
                    if let Some(s) = a["serial"].as_u64().filter(|s| *s != u64::from(serial)) {
                        add("warning", "ns-other-serial", &origin, format!("{detail} {s}"));
                    }
                }
            }
        }
        nameservers.push(json!({ "name": host.to_string(), "resolved": resolved.is_some(), "addresses": answers }));
    }
    let here: BTreeSet<LowerName> = hosts.iter().map(LowerName::new).collect();
    let list = |s: &BTreeSet<LowerName>| s.iter().map(|n| n.to_string()).collect::<Vec<_>>();
    let mut ds = None;
    let parent = parent.map(|Delegation { parent, ns: there, ds: found }| {
        ds = found;
        if there.is_empty() {
            add("error", "not-delegated", &origin, parent.to_string());
        } else if there != here {
            let only = |a: &BTreeSet<LowerName>, b: &BTreeSet<LowerName>| a.difference(b).map(|n| n.to_string()).collect::<Vec<_>>().join(", ");
            let (missing, extra) = (only(&here, &there), only(&there, &here));
            if !missing.is_empty() {
                add("warning", "ns-not-in-parent", &origin, missing);
            }
            if !extra.is_empty() {
                add("warning", "ns-only-in-parent", &origin, extra);
            }
        }
        json!({ "zone": parent.to_string(), "ns": list(&there) })
    });
    let signed = cur.is_signed();
    let delegated = parent.as_ref().is_some_and(|p| p["ns"].as_array().is_some_and(|n| !n.is_empty()));
    if let Some(ds) = &ds {
        let keys = cur.rrset(&own, RecordType::DNSKEY).map(|s| s.records).unwrap_or_default();
        let matches = ds.iter().filter_map(dns_core::dnssec::ds_of).any(|d| {
            keys.iter().filter_map(dns_core::dnssec::dnskey_of).any(|k| dns_core::dnssec::ds_matches(d, &origin, k))
        });
        if !ds.is_empty() && !signed {
            add("error", "ds-but-unsigned", &origin, String::new());
        } else if !ds.is_empty() && !matches {
            add("error", "ds-mismatch", &origin, String::new());
        } else if ds.is_empty() && signed && delegated {
            add("warning", "ds-missing", &origin, String::new());
        }
    }
    drop(add);
    let rank = |l: &str| ["error", "warning", "info"].iter().position(|x| *x == l);
    found.sort_by(|a, b| (rank(a.level), a.code, &a.name, &a.detail).cmp(&(rank(b.level), b.code, &b.name, &b.detail)));
    let mut seen = HashSet::new();
    found.retain(|f| seen.insert((f.code, f.name.clone(), f.detail.clone())));
    let of = |l: &str| found.iter().filter(|f| f.level == l).count();
    ok(json!({
        "zone": origin.to_string(), "serial": serial, "signed": signed,
        "errors": of("error"), "warnings": of("warning"),
        "findings": found.iter().take(500).map(|f| json!({ "level": f.level, "code": f.code, "name": f.name, "detail": f.detail })).collect::<Vec<_>>(),
        "nameservers": nameservers, "parent": parent,
        "ds": ds.map(|v| v.iter().map(dns_core::zonefile::rdata_text).collect::<Vec<_>>()),
        // what could not be looked at, so that silence is not taken for success
        "unchecked": { "names": unknown, "more_names": truncated },
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whole_values_only() {
        assert!(mentions("\"v=spf1 ip4:192.0.2.1 -all\"", "192.0.2.1"));
        assert!(mentions("ip4:192.0.2.1/32", "192.0.2.1"));
        for t in ["192.0.2.10", "1192.0.2.1", "192.0.2.1.5", "8.192.0.2.1"] {
            assert!(!mentions(t, "192.0.2.1"), "{t}");
        }
        assert!(mentions("include:MX.example.test.", "mx.example.test"));
        assert!(!mentions("a.mx.example.test", "mx.example.test"));
        assert!(!mentions("mx.example.test.pl", "mx.example.test"));
    }
}
