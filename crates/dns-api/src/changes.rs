//! Changing several records at once, and looking back at (or returning to) earlier versions.
use std::collections::HashMap;

use axum::Json;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use dns_core::proto::rr::{RData, Record, RecordType};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::{Caller, error};
use crate::handlers::{RecordBody, St, build_record, change, etag, ok, record_id, record_json, zone_entry};

/// Changes accepted in one request.
const MAX_CHANGES: usize = 1000;
/// Records listed per side of one history entry.
const MAX_LISTED: usize = 200;

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "lowercase")]
pub enum Change {
    Add {
        #[serde(flatten)]
        record: RecordBody,
    },
    Update {
        id: String,
        #[serde(flatten)]
        record: RecordBody,
    },
    Delete {
        id: String,
    },
}

#[derive(Deserialize)]
pub struct Batch {
    changes: Vec<Change>,
}

/// Same record in the sense of a zone: owner (any case), type and data.
type RecordKey = (String, RecordType, RData);

fn key(r: &Record) -> RecordKey {
    (r.name.to_lowercase().to_ascii(), r.record_type(), r.data.clone())
}

fn unloaded() -> Response {
    error(StatusCode::SERVICE_UNAVAILABLE, "zone not loaded or expired")
}

/// All changes become one new version of the zone (one serial, one NOTIFY), or none does.
pub async fn records_batch(
    State(st): St,
    Extension(c): Extension<Caller>,
    Path(zone): Path<String>,
    h: HeaderMap,
    Json(b): Json<Batch>,
) -> Response {
    let e = match zone_entry(&st, &zone) {
        Ok(e) => e,
        Err(r) => return r,
    };
    if b.changes.is_empty() || b.changes.len() > MAX_CHANGES {
        return error(StatusCode::BAD_REQUEST, &format!("changes must contain 1..{MAX_CHANGES} entries"));
    }
    let Some(cur) = e.editing_view() else { return unloaded() };
    if let Err(r) = crate::handlers::check_if_match(&h, cur.serial()) {
        return r; // before looking up ids, which an older version would not match
    }
    let mut existing: HashMap<String, Record> =
        cur.all_records().into_iter().filter(|r| r.record_type() != RecordType::SOA).map(|r| (record_id(&r), r)).collect();
    let (mut removed, mut added) = (Vec::new(), Vec::new());
    for (i, change) in b.changes.into_iter().enumerate() {
        let (id, record) = match change {
            Change::Add { record } => (None, Some(record)),
            Change::Update { id, record } => (Some(id), Some(record)),
            Change::Delete { id } => (Some(id), None),
        };
        if let Some(id) = id {
            // taken out of the map, so a second change of the same record is an error too
            let Some(old) = existing.remove(&id) else {
                return error(StatusCode::NOT_FOUND, &format!("change {}: record {id} not found, or changed twice", i + 1));
            };
            removed.push(old);
        }
        if let Some(body) = record {
            match build_record(&e.name, &body) {
                Ok(r) => added.push(r),
                Err(m) => return error(StatusCode::BAD_REQUEST, &format!("change {}: {m}", i + 1)),
            }
        }
    }
    change(&st, &c, &e, &cur, &h, removed, added, "records-batch").await
}

#[derive(Deserialize)]
pub struct HistoryQuery {
    limit: Option<usize>,
}

/// Versions the journal still holds, newest first. Signatures and denial records are only
/// counted: they change with every version of a signed zone and say nothing new.
pub async fn zone_history(State(st): St, Path(zone): Path<String>, Query(q): Query<HistoryQuery>) -> Response {
    let e = match zone_entry(&st, &zone) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let j = e.journal.lock().unwrap_or_else(|p| p.into_inner());
    let items: Vec<Value> = j
        .newest_first()
        .take(limit)
        .map(|d| {
            let plain = |v: &[Record]| -> (Vec<Value>, usize) {
                let own: Vec<&Record> = v.iter().filter(|r| !dns_core::dnssec::is_dnssec_type(r.record_type())).collect();
                (own.iter().take(MAX_LISTED).map(|r| record_json(r)).collect(), own.len())
            };
            // edits show the ANAME record; a refresh has only the addresses to show
            let alias = d.is_alias_refresh();
            let (rm, add) = if alias { (&d.removed[..], &d.added[..]) } else { d.edits() };
            let ((removed, removed_total), (added, added_total)) = (plain(rm), plain(add));
            let dnssec = d.removed.iter().chain(&d.added).filter(|r| dns_core::dnssec::is_dnssec_type(r.record_type())).count();
            json!({
                "from_serial": d.from_serial(),
                "serial": d.to_serial(),
                "time_unix": d.time_unix,
                "removed": removed, "removed_total": removed_total,
                "added": added, "added_total": added_total,
                "dnssec_records": dnssec,
                "alias_refresh": alias,
            })
        })
        .collect();
    let total = j.len();
    drop(j);
    ok(json!({ "items": items, "total": total, "kept": e.config.journal_size, "serial": e.current().map(|z| z.serial()) }))
}

#[derive(Deserialize)]
pub struct Restore {
    serial: u32,
}

/// Undo everything after `serial`. The result is a new version with a higher serial, so
/// secondaries follow. SOA timers stay as they are.
pub async fn zone_restore(
    State(st): St,
    Extension(c): Extension<Caller>,
    Path(zone): Path<String>,
    h: HeaderMap,
    Json(b): Json<Restore>,
) -> Response {
    let e = match zone_entry(&st, &zone) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let Some(cur) = e.editing_view() else { return unloaded() };
    let chain = e.journal.lock().unwrap_or_else(|p| p.into_inner()).since(b.serial);
    let Some(chain) = chain.filter(|c| c.last().is_some_and(|d| d.to_serial() == cur.serial())) else {
        return error(StatusCode::NOT_FOUND, "this version is not in the zone journal");
    };
    let own = |r: &&Record| r.record_type() != RecordType::SOA && !dns_core::dnssec::is_dnssec_type(r.record_type());
    let now: HashMap<RecordKey, Record> = cur.all_records().iter().filter(own).map(|r| (key(r), r.clone())).collect();
    let mut then = now.clone();
    for d in chain.iter().rev() {
        for r in d.edits().1.iter().filter(own) {
            then.remove(&key(r));
        }
        for r in d.edits().0.iter().filter(own) {
            then.insert(key(r), r.clone());
        }
    }
    // a record whose TTL alone changed is replaced
    let same = |a: &Record, m: &HashMap<RecordKey, Record>| m.get(&key(a)).is_some_and(|b| b.ttl == a.ttl);
    let removed: Vec<Record> = now.values().filter(|r| !same(r, &then)).cloned().collect();
    let added: Vec<Record> = then.values().filter(|r| !same(r, &now)).cloned().collect();
    if removed.is_empty() && added.is_empty() {
        return ([(header::ETAG, etag(cur.serial()))], Json(json!({ "serial": cur.serial(), "records": [], "unchanged": true })))
            .into_response();
    }
    change(&st, &c, &e, &cur, &h, removed, added, "zone-restore").await
}
