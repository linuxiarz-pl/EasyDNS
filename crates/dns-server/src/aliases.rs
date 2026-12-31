//! Looks up the targets of ANAME records and publishes their addresses (see
//! `dns_authoritative::alias`).
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use dns_authoritative::alias::Found;
use dns_authoritative::store::{ZoneEntry, ZoneKind};
use dns_authoritative::zone::Lookup;
use dns_core::client::{QueryOptions, query};
use dns_core::proto::op::ResponseCode;
use dns_core::proto::rr::{LowerName, Name, RData, Record, RecordType};
use tokio::sync::watch;

use crate::runtime::Shared;

/// Longest chain of CNAME records through local zones.
const MAX_CHAIN: usize = 8;
/// Lookups at the same time.
const PARALLEL: usize = 16;
/// Whole lookup of one target.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(10);
/// How long an edit waits for the addresses of a new target.
const PREPARE_TIMEOUT: Duration = Duration::from_secs(3);

/// Addresses of one family and the TTL they may be kept for (`None`: a local zone, where a
/// new look costs nothing).
type Addresses = (BTreeSet<IpAddr>, Option<u32>);

fn collect(records: &[Record], out: &mut BTreeSet<IpAddr>) {
    out.extend(records.iter().filter_map(|r| match &r.data {
        RData::A(a) => Some(IpAddr::V4(a.0)),
        RData::AAAA(a) => Some(IpAddr::V6(a.0)),
        _ => None,
    }));
}

async fn addresses(shared: &Shared, view: Option<&str>, target: &Name, qtype: RecordType) -> Result<Addresses, String> {
    let rt = shared.rt();
    let mut out = BTreeSet::new();
    let mut name = target.clone();
    // zones of this server first: their data is here, and may be visible only here
    for _ in 0..MAX_CHAIN {
        let Some(zone) = rt.zones.find(&LowerName::new(&name), view) else {
            return outside(&rt, &name, qtype).await;
        };
        let zone = zone.current().ok_or_else(|| format!("zone {} is not loaded", zone.name))?;
        match zone.lookup(&name, qtype, false) {
            Lookup::Answer { answers, .. } => {
                collect(&answers, &mut out);
                return Ok((out, None));
            }
            Lookup::CnameOut { target, .. } => name = target,
            Lookup::NoData { .. } | Lookup::NxDomain { .. } => return Ok((out, None)),
            _ => return outside(&rt, &name, qtype).await, // delegated to other servers
        }
    }
    Err("CNAME chain is too long".into())
}

/// Ask `alias.resolvers`, or resolve the way queries of clients are resolved.
async fn outside(rt: &crate::Runtime, name: &Name, qtype: RecordType) -> Result<Addresses, String> {
    let done = |rcode: ResponseCode, answers: &[Record], why: Option<dns_core::ede::Ede>| {
        let mut out = BTreeSet::new();
        collect(answers, &mut out);
        match rcode {
            ResponseCode::NoError | ResponseCode::NXDomain => Ok((out, Some(answers.iter().map(|r| r.ttl).min().unwrap_or(0)))),
            other => Err(match why {
                Some(e) if !e.text.is_empty() => e.text,
                Some(e) => dns_core::ede::name(e.code).into(),
                None => format!("{other}"),
            }),
        }
    };
    let servers = rt.cfg.alias.resolver_addrs()?;
    if servers.is_empty() {
        if !rt.router.can_resolve() {
            return Err("no resolver: set alias.resolvers, or enable recursion or upstreams".into());
        }
        let a = rt.router.resolve(name, qtype, IpAddr::V4(Ipv4Addr::LOCALHOST), None, false, false).await;
        return done(a.rcode, &a.answers, a.ede);
    }
    let opts = QueryOptions { timeout: Duration::from_secs(2), retries: 1, cookies: true, ..Default::default() };
    let mut last = String::new();
    for s in servers {
        match query(s, name, qtype, &opts).await {
            Ok(ex) => match done(ex.message.metadata.response_code, &ex.message.answers, dns_core::ede::of(&ex.message)) {
                Ok(v) => return Ok(v),
                Err(e) => last = format!("{s}: {e}"),
            },
            Err(e) => last = format!("{s}: {e}"),
        }
    }
    Err(last)
}

async fn look_up(shared: &Shared, view: Option<&str>, target: &Name) -> Found {
    let both = async { tokio::join!(addresses(shared, view, target, RecordType::A), addresses(shared, view, target, RecordType::AAAA)) };
    let (v4, v6) = match tokio::time::timeout(LOOKUP_TIMEOUT, both).await {
        Ok(r) => r,
        Err(_) => (Err("no answer in time".into()), Err("no answer in time".into())),
    };
    let cfg = shared.rt().cfg.alias.clone();
    let ttl = |r: &Result<Addresses, String>| match r {
        // an empty answer is asked again soon: the name may be about to get addresses
        Ok((a, Some(t))) if !a.is_empty() => Duration::from_secs(u64::from(*t)),
        Ok(_) | Err(_) => Duration::ZERO,
    };
    let wait = match (&v4, &v6) {
        // one family missing is normal and must not shorten the interval
        (Ok((a, _)), Ok((b, _))) if a.is_empty() != b.is_empty() => ttl(&v4).max(ttl(&v6)),
        _ => ttl(&v4).min(ttl(&v6)),
    };
    let error = v4.as_ref().err().map(|e| format!("A: {e}")).or_else(|| v6.as_ref().err().map(|e| format!("AAAA: {e}")));
    Found {
        v4: v4.ok().map(|x| x.0),
        v6: v6.ok().map(|x| x.0),
        error,
        next_unix: dns_core::tsig::now() + wait.clamp(cfg.min_interval, cfg.max_interval).as_secs(),
    }
}

/// Look up new targets before records that use them are added, so that the names never
/// appear without addresses. A target that does not answer in time is left to the task.
pub async fn prepare(shared: &Shared, e: &ZoneEntry, added: &[Record]) {
    let mut targets: Vec<Name> = added
        .iter()
        .filter_map(|r| match &r.data {
            RData::ANAME(t) if e.alias_unknown(&t.0) => Some(t.0.clone()),
            _ => None,
        })
        .collect();
    targets.sort();
    targets.dedup();
    if targets.is_empty() {
        return;
    }
    let view = e.views.first().map(String::as_str);
    let all = futures_join(targets.iter().map(|t| look_up(shared, view, t)));
    if let Ok(found) = tokio::time::timeout(PREPARE_TIMEOUT, all).await {
        e.learn_aliases(targets.into_iter().zip(found).filter(|(_, f)| f.v4.is_some() || f.v6.is_some()).collect());
    }
}

/// Run futures side by side, [`PARALLEL`] at a time; results in order.
async fn futures_join<F: Future>(it: impl Iterator<Item = F>) -> Vec<F::Output> {
    use std::pin::Pin;
    use std::task::Poll;
    let mut waiting: Vec<Pin<Box<F>>> = it.map(Box::pin).collect();
    let mut out = Vec::with_capacity(waiting.len());
    while !waiting.is_empty() {
        let rest = waiting.split_off(waiting.len().min(PARALLEL));
        let mut now = std::mem::replace(&mut waiting, rest);
        let mut results: Vec<Option<F::Output>> = now.iter().map(|_| None).collect();
        std::future::poll_fn(|cx| {
            let mut pending = false;
            for (f, r) in now.iter_mut().zip(&mut results) {
                if r.is_none() {
                    match f.as_mut().poll(cx) {
                        Poll::Ready(v) => *r = Some(v),
                        Poll::Pending => pending = true,
                    }
                }
            }
            if pending { Poll::Pending } else { Poll::Ready(()) }
        })
        .await;
        out.extend(results.into_iter().flatten());
    }
    out
}

async fn refresh(shared: &Shared, e: &Arc<ZoneEntry>, due: Vec<Name>) {
    let view = e.views.first().map(String::as_str);
    let found = futures_join(due.iter().map(|t| look_up(shared, view, t))).await;
    for (t, f) in due.iter().zip(&found) {
        if let Some(err) = &f.error {
            tracing::warn!(zone = %e.name, target = %t, error = %err, "ANAME target could not be looked up; keeping its last addresses");
        }
    }
    let z = Arc::clone(e);
    let found = due.into_iter().zip(found).collect();
    // signing and writing a large zone takes a while
    match tokio::task::spawn_blocking(move || z.apply_aliases(found)).await {
        Ok(Ok(true)) => e.send_notifies(),
        Ok(Ok(false)) => {}
        Ok(Err(err)) => {
            tracing::error!(zone = %e.name, error = %err, "publishing new ANAME addresses failed");
            e.update_status(|s| s.last_error = Some(err));
        }
        Err(err) => tracing::error!(zone = %e.name, error = %err, "publishing new ANAME addresses failed"),
    }
}

/// Keep the addresses of all ANAME records up to date.
pub async fn run(shared: Arc<Shared>, mut stop: watch::Receiver<bool>) {
    loop {
        let now = dns_core::tsig::now();
        for e in shared.rt().zones.all().iter().filter(|e| e.kind == ZoneKind::Primary) {
            let due = e.aliases_due(now);
            if !due.is_empty() {
                tokio::select! {
                    () = refresh(&shared, e, due) => {}
                    _ = stop.changed() => return,
                }
            }
        }
        tokio::select! {
            () = tokio::time::sleep(Duration::from_secs(1)) => {}
            _ = stop.changed() => return,
        }
    }
}
