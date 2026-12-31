//! TSIG keys, DNSSEC of zones, update rules and negative trust anchors.
//!
//! All of it is kept in the API overlay. What stands in a file is shown, but only the file
//! can change it. Secrets are in files of their own and leave the server once, in the
//! answer to the request that made them.
use std::path::{Path as FsPath, PathBuf};
use std::sync::Arc;

use axum::Json;
use axum::extract::{Extension, Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use dns_authoritative::{ZoneEntry, ZoneKind};
use dns_config::update_policy::UpdateRule;
use dns_config::{ApiOverlay, Config, DenialMethod, DnssecZoneConfig, KeyConfig, NegativeTrustAnchor, same_name};
use dns_core::dnssec::{KeyAlgorithm, dnskey_of, ds_of};
use dns_core::proto::dnssec::PublicKey;
use dns_core::proto::rr::{LowerName, Name, Record, RecordType};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::{Caller, error};
use crate::handlers::{St, audit, commit_overlay, ok, overlay_guard, zone_entry};

/// The name of a zone in `zone_additions`.
pub(crate) fn addition_key(zone: &Name) -> String {
    zone.to_ascii().to_ascii_lowercase()
}

/// Change the overlay under its lock and reload; `f` may refuse.
fn change_overlay<T>(st: &crate::ApiState, f: impl FnOnce(&Config, &mut ApiOverlay) -> Result<T, Response>) -> Result<T, Response> {
    let _guard = overlay_guard();
    let rt = st.server.shared.rt();
    let mut o = rt.cfg.load_overlay().map_err(|e| {
        tracing::error!(path = %rt.cfg.overlay_path().display(), error = %e, "API overlay unreadable");
        error(StatusCode::INTERNAL_SERVER_ERROR, "cannot load API overlay; check server logs")
    })?;
    let old = o.clone();
    let out = f(&rt.cfg, &mut o)?;
    commit_overlay(st, &rt.cfg, &old, &o)?;
    Ok(out)
}

fn bad(msg: impl AsRef<str>) -> Response {
    error(StatusCode::BAD_REQUEST, msg.as_ref())
}

fn conflict(msg: impl AsRef<str>) -> Response {
    error(StatusCode::CONFLICT, msg.as_ref())
}

// ---- TSIG keys

fn canonical_key(name: &str) -> Result<String, Response> {
    let n = dns_core::names::parse_name(name.trim()).map_err(|e| bad(format!("invalid key name: {e}")))?;
    if n.is_root() || name.trim().contains(char::is_whitespace) {
        return Err(bad("a key needs a name, such as host.example.com"));
    }
    Ok(n.to_ascii().to_ascii_lowercase().trim_end_matches('.').to_string())
}

/// Where a key is used: `{zone, use}`.
fn key_uses(cfg: &Config, key: &str) -> Vec<Value> {
    let mut out = Vec::new();
    for z in &cfg.zones {
        let is = |k: &Option<String>| k.as_deref().is_some_and(|k| same_name(k, key));
        for (used, what) in [
            (is(&z.transfer_tsig_key), "transfer-out"),
            (is(&z.transfer.tsig_key), "transfer-in"),
            (is(&z.notify_tsig_key), "notify"),
            (z.update_keys.iter().any(|k| same_name(k, key)), "update-all"),
            (z.update_policy.iter().any(|r| same_name(&r.identity, key)), "update-rules"),
        ] {
            if used {
                out.push(json!({ "zone": z.name, "use": what }));
            }
        }
    }
    out
}

fn key_json(cfg: &Config, k: &KeyConfig) -> Value {
    json!({ "name": k.name, "algorithm": k.algorithm.to_ascii_lowercase(), "allow_md5": k.allow_md5,
        "source": if k.from_api { "api" } else { "file" }, "editable": k.from_api, "used_by": key_uses(cfg, &k.name) })
}

pub async fn keys_list(State(st): St) -> Response {
    let cfg = st.server.shared.rt().cfg.clone();
    ok(json!({ "items": cfg.keys.iter().map(|k| key_json(&cfg, k)).collect::<Vec<_>>() }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewKey {
    name: String,
    algorithm: Option<String>,
    #[serde(default)]
    allow_md5: bool,
    /// Base64; made up here when missing.
    secret: Option<String>,
}

/// Write a secret where only the server's user can read it. The file name is new every
/// time: the running configuration goes on using the old file until the new one is taken.
fn store_secret(cfg: &Config, name: &str, secret: &str) -> Result<PathBuf, String> {
    let dir = cfg.data_dir().join("tsig-keys");
    let safe: String = name.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') { c } else { '_' }).take(100).collect();
    let unique = dns_core::tsig::generate_secret().map_err(|e| e.to_string())?;
    let file = dir.join(format!("{safe}.{}.secret", &crate::hash_token(&unique)[..12]));
    let io = |e: std::io::Error| format!("{}: {e}", file.display());
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    }
    b.create(&dir).map_err(io)?;
    let mut f = o.open(&file).map_err(io)?;
    std::io::Write::write_all(&mut f, format!("{secret}\n").as_bytes()).and_then(|()| f.sync_all()).map_err(io)?;
    Ok(file)
}

fn drop_secret(file: &FsPath) {
    if let Err(e) = std::fs::remove_file(file)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        tracing::error!(path = %file.display(), error = %e, "cannot delete the secret of a TSIG key that is not used any more");
    }
}

/// Only files this module made are ever deleted.
fn own_secret_file(cfg: &Config, k: &KeyConfig) -> Option<PathBuf> {
    let p = PathBuf::from(k.secret.strip_prefix("file:")?);
    (p.parent() == Some(cfg.data_dir().join("tsig-keys").as_path())).then_some(p)
}

fn new_secret(k: &KeyConfig, given: Option<String>) -> Result<String, Response> {
    let secret = match given {
        Some(s) => s.trim().to_string(),
        None => dns_core::tsig::generate_secret().map_err(|e| error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?,
    };
    k.build(&secret).map_err(|e| bad(e.to_string()))?;
    Ok(secret)
}

pub async fn key_create(State(st): St, Extension(c): Extension<Caller>, Json(b): Json<NewKey>) -> Response {
    let name = match canonical_key(&b.name) {
        Ok(n) => n,
        Err(r) => return r,
    };
    let algorithm = b.algorithm.unwrap_or_else(|| "hmac-sha256".into()).to_ascii_lowercase();
    if dns_core::tsig::is_md5(&algorithm) != b.allow_md5 {
        return bad("HMAC-MD5 is only for clients that know nothing better: it needs allow_md5, and allow_md5 is for nothing else");
    }
    let mut key = KeyConfig { name: name.clone(), algorithm, secret: String::new(), allow_md5: b.allow_md5, imported_from: None, from_api: true };
    let secret = match new_secret(&key, b.secret) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let mut file = None;
    let done = change_overlay(&st, |cfg, o| {
        if cfg.keys.iter().any(|k| same_name(&k.name, &name)) {
            return Err(conflict("a key with this name exists"));
        }
        let f = store_secret(cfg, &name, &secret).map_err(|e| error(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
        key.secret = format!("file:{}", f.display());
        file = Some(f);
        o.keys.push(key.clone());
        Ok(())
    });
    if let Err(r) = done {
        file.iter().for_each(|f| drop_secret(f));
        return r;
    }
    audit(&st, &c, "key-create", &name, "ok", &key.algorithm);
    let mut v = key_json(&st.server.shared.rt().cfg, &key);
    v["secret"] = json!(secret);
    (StatusCode::CREATED, Json(v)).into_response()
}

pub async fn key_rotate(State(st): St, Extension(c): Extension<Caller>, Path(name): Path<String>) -> Response {
    let (mut new, mut old) = (None, None);
    let done = change_overlay(&st, |cfg, o| {
        let k = o.keys.iter_mut().find(|k| same_name(&k.name, &name));
        let Some(k) = k.filter(|k| cfg.keys.iter().any(|c| c.from_api && same_name(&c.name, &k.name))) else { return Err(not_ours(cfg, &name)) };
        let secret = new_secret(k, None)?;
        let f = store_secret(cfg, &k.name, &secret).map_err(|e| error(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
        old = own_secret_file(cfg, k);
        k.secret = format!("file:{}", f.display());
        new = Some(f);
        Ok((k.clone(), secret))
    });
    match done {
        Ok((k, secret)) => {
            old.iter().for_each(|f| drop_secret(f));
            audit(&st, &c, "key-rotate", &k.name, "ok", "");
            let mut v = key_json(&st.server.shared.rt().cfg, &KeyConfig { from_api: true, ..k });
            v["secret"] = json!(secret);
            ok(v)
        }
        Err(r) => {
            new.iter().for_each(|f| drop_secret(f));
            r
        }
    }
}

fn not_ours(cfg: &Config, name: &str) -> Response {
    match cfg.keys.iter().any(|k| same_name(&k.name, name)) {
        true => conflict("the key is defined in a file; change it there"),
        false => error(StatusCode::NOT_FOUND, "no such key"),
    }
}

pub async fn key_delete(State(st): St, Extension(c): Extension<Caller>, Path(name): Path<String>) -> Response {
    let done = change_overlay(&st, |cfg, o| {
        let Some(i) = o.keys.iter().position(|k| same_name(&k.name, &name)) else { return Err(not_ours(cfg, &name)) };
        // a key of the same name in a file hides ours; then the uses are not of ours
        let hidden = cfg.keys.iter().any(|k| !k.from_api && same_name(&k.name, &name));
        let uses = key_uses(cfg, &name);
        if !uses.is_empty() && !hidden {
            let zones: Vec<&str> = uses.iter().filter_map(|u| u["zone"].as_str()).collect();
            return Err(conflict(format!("the key is used by {}", zones.join(", "))));
        }
        let k = o.keys.remove(i);
        Ok(own_secret_file(cfg, &k))
    });
    match done {
        Ok(file) => {
            file.iter().for_each(|f| drop_secret(f));
            audit(&st, &c, "key-delete", &name, "ok", "");
            StatusCode::NO_CONTENT.into_response()
        }
        Err(r) => r,
    }
}

// ---- update rules

fn rule_json(r: &UpdateRule, source: &str) -> Value {
    json!({ "text": rule_text(r), "grant": r.grant, "key": r.identity, "match": r.matches, "name": r.name, "types": r.types, "source": source })
}

/// The rule in BIND syntax, as `UpdateRule::parse` reads it.
fn rule_text(r: &UpdateRule) -> String {
    let matches = serde_json::to_value(r.matches).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default();
    let mut words = vec![if r.grant { "grant" } else { "deny" }.to_string(), r.identity.clone(), matches];
    words.extend(r.name.clone());
    words.extend(r.types.iter().cloned());
    words.join(" ")
}

fn rules_of(e: &ZoneEntry) -> Value {
    let z = &e.config;
    let own = z.update_policy.len() - z.api_update_rules;
    let items: Vec<Value> = z.update_policy.iter().enumerate().map(|(i, r)| rule_json(r, if i < own { "file" } else { "api" })).collect();
    let mut plain = z.clone();
    plain.update_policy.truncate(own);
    json!({ "items": items, "update_keys": z.update_keys, "update_acl": z.update_acl, "refused": plain.update_rules_conflict() })
}

pub async fn update_rules_get(State(st): St, Path(zone): Path<String>) -> Response {
    match zone_entry(&st, &zone) {
        Ok(e) => ok(rules_of(&e)),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateRules {
    /// In BIND syntax; replaces the rules made here before.
    rules: Vec<String>,
}

pub async fn update_rules_put(State(st): St, Extension(c): Extension<Caller>, Path(zone): Path<String>, Json(b): Json<UpdateRules>) -> Response {
    let e = match zone_entry(&st, &zone) {
        Ok(e) => e,
        Err(r) => return r,
    };
    if let (Some(why), false) = (rules_of(&e)["refused"].as_str(), b.rules.is_empty()) {
        return conflict(why);
    }
    if b.rules.len() > 200 {
        return bad("at most 200 rules");
    }
    let mut texts = Vec::new();
    for t in &b.rules {
        let r = match UpdateRule::parse(t) {
            Ok(r) => r,
            Err(e) => return bad(e),
        };
        if r.grant && r.identity == "*" {
            return bad(format!("{t}: name the key; a rule for every key can only be written in a file"));
        }
        if let Some(n) = &r.name {
            let inside = dns_core::names::parse_name(n.trim_start_matches("*.")).is_ok_and(|n| e.name.zone_of(&n));
            if !inside {
                return bad(format!("{t}: {n} is not in {}", e.name));
            }
        }
        texts.push(rule_text(&r));
    }
    let detail = texts.join("; ");
    let done = change_overlay(&st, |cfg, o| {
        for t in &texts {
            let key = t.split(' ').nth(1).unwrap_or_default();
            if key != "*" && !cfg.keys.iter().any(|k| same_name(&k.name, key)) {
                return Err(bad(format!("{t}: unknown key {key}")));
            }
        }
        let k = addition_key(&e.name);
        o.zone_additions.entry(k.clone()).or_default().update_policy = texts;
        o.zone_additions.retain(|_, a| a.dnssec.is_some() || !a.update_policy.is_empty());
        Ok(())
    });
    if let Err(r) = done {
        return r;
    }
    audit(&st, &c, "zone-update-rules", &e.name.to_string(), "ok", &detail);
    update_rules_get(State(st), Path(zone)).await
}

// ---- DNSSEC of a zone

/// What a registrar's form asks for.
fn for_parent(e: &ZoneEntry, ds: &Record) -> Value {
    let Some(d) = ds_of(ds) else { return Value::Null };
    let keys = e.current().and_then(|z| z.rrset(&LowerName::new(&e.name), RecordType::DNSKEY).map(|s| s.records)).unwrap_or_default();
    let key = keys.iter().filter_map(dnskey_of).find(|k| k.calculate_key_tag().is_ok_and(|t| t == d.key_tag()));
    json!({
        "tag": d.key_tag(), "algorithm": u8::from(d.algorithm()), "digest_type": u8::from(d.digest_type()),
        "digest": data_encoding::HEXUPPER.encode(d.digest()),
        "record": format!("{} IN DS {}", e.name, dns_core::zonefile::rdata_text(ds)),
        "public_key": key.map(|k| data_encoding::BASE64.encode(k.public_key().public_bytes())),
    })
}

fn dnssec_json(e: &ZoneEntry) -> Value {
    let z = &e.config;
    let source = z.dnssec.as_ref().map(|_| if z.api_dnssec { "api" } else { "file" });
    json!({
        "enabled": z.dnssec.is_some(), "source": source,
        "available": e.kind == ZoneKind::Primary && (e.is_signed() || !e.current().is_some_and(|c| c.is_signed())),
        "settings": z.dnssec.as_ref().map(|d| json!({
            "algorithm": d.algorithm, "algorithm_rollover": d.algorithm_rollover, "denial": d.denial, "split_keys": d.split_keys,
            "zsk_lifetime_days": d.zsk_lifetime.as_secs() / 86_400, "ksk_lifetime_days": d.ksk_lifetime.as_secs() / 86_400,
            "parental_agents": d.parental_agents,
        })),
        "status": e.dnssec_status(),
        // the DS the parent should have now
        "parent": e.ds_records().iter().map(|r| for_parent(e, r)).collect::<Vec<_>>(),
        // new keys whose DS the parent has not been seen to have
        "waiting_for_ds": e.pending_ds().iter().map(|(_, r)| for_parent(e, r)).collect::<Vec<_>>(),
    })
}

pub async fn dnssec_get(State(st): St, Path(zone): Path<String>) -> Response {
    match zone_entry(&st, &zone) {
        Ok(e) => ok(dnssec_json(&e)),
        Err(r) => r,
    }
}

/// Everything is optional; what is missing stays, or takes its default when switched on.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnssecPut {
    algorithm: Option<KeyAlgorithm>,
    denial: Option<DenialMethod>,
    split_keys: Option<bool>,
    zsk_lifetime_days: Option<u64>,
    ksk_lifetime_days: Option<u64>,
    parental_agents: Option<Vec<std::net::SocketAddr>>,
}

pub async fn dnssec_put(State(st): St, Extension(c): Extension<Caller>, Path(zone): Path<String>, Json(b): Json<DnssecPut>) -> Response {
    let e = match zone_entry(&st, &zone) {
        Ok(e) => e,
        Err(r) => return r,
    };
    if e.kind != ZoneKind::Primary {
        return conflict("a secondary gets the signatures from its primary; switch DNSSEC on there");
    }
    if e.config.dnssec.is_some() && !e.config.api_dnssec {
        return conflict("DNSSEC of this zone is set in a file; change it there");
    }
    if e.config.dnssec.is_none() && e.current().is_some_and(|z| z.is_signed()) {
        return conflict("the zone file already has signatures made elsewhere; remove them first");
    }
    let days = |d: u64| -> Result<std::time::Duration, Response> {
        if d != 0 && !(7..=3650).contains(&d) {
            return Err(bad("the lifetime of a key is 7 to 3650 days, or 0 for no automatic replacement"));
        }
        Ok(std::time::Duration::from_secs(d * 86_400))
    };
    let was_on = e.config.dnssec.is_some();
    let done = change_overlay(&st, |cfg, o| {
        let a = o.zone_additions.entry(addition_key(&e.name)).or_default();
        let mut d = a.dnssec.take().unwrap_or_else(|| DnssecZoneConfig {
            keys_dir: cfg.data_dir().join("dnssec-keys").join(addition_key(&e.name).trim_end_matches('.').replace('/', "_")),
            algorithm: KeyAlgorithm::Ecdsap256, // every registrar and resolver knows it
            algorithm_rollover: true,
            ..Default::default()
        });
        if let Some(v) = b.algorithm {
            d.algorithm = v;
        }
        if let Some(v) = b.denial {
            d.denial = v;
        }
        if let Some(v) = b.split_keys {
            if was_on && v != d.split_keys {
                return Err(conflict("one key or two is decided when DNSSEC is switched on"));
            }
            d.split_keys = v;
        }
        if let Some(v) = b.zsk_lifetime_days {
            d.zsk_lifetime = days(v)?;
        }
        if let Some(v) = b.ksk_lifetime_days {
            d.ksk_lifetime = days(v)?;
        }
        if let Some(v) = b.parental_agents {
            d.parental_agents = v;
        }
        a.dnssec = Some(d);
        Ok(())
    });
    if let Err(r) = done {
        return r;
    }
    audit(&st, &c, if was_on { "zone-dnssec-change" } else { "zone-dnssec-on" }, &e.name.to_string(), "ok", "");
    // begin a change of the algorithm now, not at the next look at the zone
    if let Ok(e) = zone_entry(&st, &zone) {
        let signed = tokio::task::spawn_blocking(move || e.resign_if_needed()).await;
        if let Ok(Err(err)) = signed {
            tracing::error!(%zone, error = %err, "DNSSEC settings saved, but signing failed");
        }
    }
    dnssec_get(State(st), Path(zone)).await
}

/// DS records in the parent zone; `None` if it could not be asked.
async fn ds_at_parent(st: &Arc<crate::ApiState>, zone: &Name) -> Option<Vec<Record>> {
    let rt = st.server.shared.rt();
    crate::tools::delegation(&rt, zone).await?.ds
}

#[derive(Deserialize)]
pub struct DnssecOff {
    #[serde(default)]
    ds_removed: bool,
}

/// Switching signing off while the parent has a DS makes the zone invalid for everybody
/// who validates, so the parent is asked and the caller has to confirm.
pub async fn dnssec_delete(State(st): St, Extension(c): Extension<Caller>, Path(zone): Path<String>, Query(q): Query<DnssecOff>) -> Response {
    let e = match zone_entry(&st, &zone) {
        Ok(e) => e,
        Err(r) => return r,
    };
    if !e.config.api_dnssec {
        return conflict(if e.config.dnssec.is_some() { "DNSSEC of this zone is set in a file; change it there" } else { "DNSSEC is not on" });
    }
    if ds_at_parent(&st, &e.name).await.is_some_and(|ds| !ds.is_empty()) {
        return conflict("the parent zone still has a DS: have it removed at the registrar and wait until it has expired (a day, as a rule)");
    }
    if !q.ds_removed {
        return conflict("confirm with ds_removed=true that the parent zone has had no DS for at least a day; until then the zone would be invalid for validating resolvers");
    }
    let done = change_overlay(&st, |_, o| {
        if let Some(a) = o.zone_additions.get_mut(&addition_key(&e.name)) {
            a.dnssec = None;
        }
        o.zone_additions.retain(|_, a| a.dnssec.is_some() || !a.update_policy.is_empty());
        Ok(())
    });
    if let Err(r) = done {
        return r;
    }
    audit(&st, &c, "zone-dnssec-off", &e.name.to_string(), "ok", "");
    dnssec_get(State(st), Path(zone)).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DsSeen {
    tag: u16,
}

pub async fn dnssec_ds_seen(State(st): St, Extension(c): Extension<Caller>, Path(zone): Path<String>, Json(b): Json<DsSeen>) -> Response {
    let e = match zone_entry(&st, &zone) {
        Ok(e) => e,
        Err(r) => return r,
    };
    if !e.pending_ds().iter().any(|(t, _)| *t == b.tag) {
        return conflict("no key with this tag is waiting for its DS");
    }
    let checked = ds_at_parent(&st, &e.name).await;
    if checked.as_ref().is_some_and(|v| !v.iter().filter_map(ds_of).any(|d| d.key_tag() == b.tag)) {
        return conflict("the parent zone does not have this DS yet");
    }
    if let Err(err) = e.mark_ds_seen(b.tag) {
        return error(StatusCode::INTERNAL_SERVER_ERROR, &err);
    }
    audit(&st, &c, "zone-dnssec-ds-seen", &e.name.to_string(), "ok", &b.tag.to_string());
    let mut v = dnssec_json(&e);
    v["checked_at_parent"] = json!(checked.is_some());
    ok(v)
}

// ---- negative trust anchors

fn now() -> u64 {
    dns_core::tsig::now()
}

pub async fn nta_list(State(st): St) -> Response {
    let cfg = st.server.shared.rt().cfg.clone();
    let r = &cfg.recursion;
    let mut items: Vec<Value> = r.negative_trust_anchors.iter().map(|d| json!({ "domain": d, "until": null, "reason": null, "source": "file" })).collect();
    items.extend(r.api_negative_trust_anchors.iter().filter(|n| n.until.is_none_or(|u| u > now())).map(|n| {
        json!({ "domain": n.domain, "until": n.until, "reason": n.reason, "created": n.created, "source": "api" })
    }));
    ok(json!({ "validation": r.enabled && r.dnssec_validation, "items": items }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NtaPut {
    /// 0 or missing = until it is removed.
    #[serde(default)]
    minutes: u64,
    reason: Option<String>,
}

fn nta_domain(domain: &str) -> Result<String, Response> {
    let n = dns_core::names::parse_name(domain.trim()).map_err(|e| bad(format!("invalid domain: {e}")))?;
    if n.is_root() {
        return Err(bad("that would switch validation off altogether"));
    }
    Ok(n.to_ascii().to_ascii_lowercase())
}

pub async fn nta_put(State(st): St, Extension(c): Extension<Caller>, Path(domain): Path<String>, Json(b): Json<NtaPut>) -> Response {
    let domain = match nta_domain(&domain) {
        Ok(d) => d,
        Err(r) => return r,
    };
    if b.minutes > 366 * 1440 {
        return bad("minutes: at most a year");
    }
    let reason = b.reason.map(|r| r.trim().to_string()).filter(|r| !r.is_empty());
    if reason.as_ref().is_some_and(|r| r.chars().count() > 200 || r.contains(char::is_control)) {
        return bad("reason: at most 200 characters on one line");
    }
    let until = (b.minutes > 0).then(|| now() + b.minutes * 60);
    let done = change_overlay(&st, |cfg, o| {
        if cfg.recursion.negative_trust_anchors.iter().any(|d| same_name(d, &domain)) {
            return Err(conflict("the domain is listed in a file; change it there"));
        }
        o.negative_trust_anchors.retain(|n| !same_name(&n.domain, &domain) && n.until.is_none_or(|u| u > now()));
        o.negative_trust_anchors.push(NegativeTrustAnchor { domain: domain.clone(), until, reason: reason.clone(), created: now() });
        Ok(())
    });
    if let Err(r) = done {
        return r;
    }
    let time = if until.is_some() { format!("{} min", b.minutes) } else { "until removed".into() };
    audit(&st, &c, "nta-add", &domain, "ok", &format!("{time}; {}", reason.unwrap_or_default()));
    nta_list(State(st)).await
}

pub async fn nta_delete(State(st): St, Extension(c): Extension<Caller>, Path(domain): Path<String>) -> Response {
    let domain = match nta_domain(&domain) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let done = change_overlay(&st, |cfg, o| {
        let before = o.negative_trust_anchors.len();
        o.negative_trust_anchors.retain(|n| !same_name(&n.domain, &domain));
        if o.negative_trust_anchors.len() == before {
            let listed = cfg.recursion.negative_trust_anchors.iter().any(|d| same_name(d, &domain));
            return Err(if listed { conflict("the domain is listed in a file; change it there") } else { error(StatusCode::NOT_FOUND, "no such entry") });
        }
        Ok(())
    });
    match done {
        Ok(()) => {
            audit(&st, &c, "nta-delete", &domain, "ok", "");
            StatusCode::NO_CONTENT.into_response()
        }
        Err(r) => r,
    }
}
