//! What is asked most right now: names, clients, blocked and failing names of the last hour.
//!
//! Kept in memory only, in slots of five minutes. Each list of a slot holds at most
//! `2 * KEEP` entries; when it is full the rarest half is dropped, so the counts of names
//! that are asked often are right and rare ones may be missing. On a busy server only
//! every Nth query is looked at (N follows the load) and counted N times. A query never
//! waits: if the lists are in use at that moment it is left out.
use std::cell::Cell;
use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
use std::time::Instant;

use dns_core::proto::rr::Name;
use dns_core::proto::serialize::binary::BinDecodable;

const SLOT_SECS: u64 = 300;
const SLOTS: usize = 12;
const KEEP: usize = 300;
/// Queries looked at per second before sampling starts.
const PER_SECOND: u32 = 4000;

/// Minutes covered at most.
pub const MINUTES: u64 = SLOT_SECS * SLOTS as u64 / 60;

type Counts<K> = HashMap<K, u64, foldhash::fast::RandomState>;

fn count<K: Hash + Eq + Clone>(m: &mut Counts<K>, key: &K, n: u64) {
    if let Some(c) = m.get_mut(key) {
        *c += n;
        return;
    }
    if m.len() >= 2 * KEEP {
        let mut all: Vec<u64> = m.values().copied().collect();
        let (_, limit, _) = all.select_nth_unstable_by(KEEP, |a, b| b.cmp(a));
        let limit = *limit;
        m.retain(|_, c| *c > limit);
    }
    m.insert(key.clone(), n);
}

type WireName = Box<[u8]>;

#[derive(Default)]
struct Slot {
    number: u64,
    total: u64,
    names: Counts<WireName>,
    clients: Counts<IpAddr>,
    blocked: Counts<WireName>,
    nxdomain: Counts<WireName>,
    failed: Counts<WireName>,
}

#[derive(Default)]
struct Slots {
    slots: VecDeque<Slot>,
    second: u64,
    in_second: u32,
}

pub struct Top {
    started: Instant,
    every: AtomicU32,
    slots: Mutex<Slots>,
}

impl Default for Top {
    fn default() -> Self {
        Self { started: Instant::now(), every: AtomicU32::new(1), slots: Mutex::default() }
    }
}

/// The most frequent entries of the slots asked for.
#[derive(Debug, Default)]
pub struct Report {
    /// Seconds covered; less than asked for shortly after a start.
    pub seconds: u64,
    pub total: u64,
    pub sampled_every: u32,
    pub names: Vec<(String, u64)>,
    pub clients: Vec<(IpAddr, u64)>,
    pub blocked: Vec<(String, u64)>,
    pub nxdomain: Vec<(String, u64)>,
    pub failed: Vec<(String, u64)>,
}

/// The network a client is counted under when addresses are not to be kept: /24 or /48.
pub fn network(ip: IpAddr) -> IpAddr {
    match dns_policy::canonical_ip(ip) {
        IpAddr::V4(v) => {
            let o = v.octets();
            IpAddr::from([o[0], o[1], o[2], 0])
        }
        IpAddr::V6(v) => {
            let s = v.segments();
            IpAddr::from([s[0], s[1], s[2], 0, 0, 0, 0, 0])
        }
    }
}

thread_local! {
    static SEQUENCE: Cell<u32> = const { Cell::new(0) };
}

impl Top {
    /// Count one answered query. `qname` is in wire format; `anonymize` keeps only the
    /// client's network.
    pub fn record(&self, qname: &[u8], client: IpAddr, rcode: &str, source: &str, anonymize: bool) {
        let every = self.every.load(Relaxed);
        if every > 1 {
            let n = SEQUENCE.with(|s| s.replace(s.get().wrapping_add(1)));
            if !n.is_multiple_of(every) {
                return;
            }
        }
        let Ok(mut s) = self.slots.try_lock() else { return };
        let secs = self.started.elapsed().as_secs();
        if s.second != secs {
            let last = if s.second + 1 == secs { s.in_second } else { 0 };
            if last < PER_SECOND / 4 && every > 1 {
                self.every.store(every / 2, Relaxed);
            }
            (s.second, s.in_second) = (secs, 0);
        }
        s.in_second += 1;
        if s.in_second > PER_SECOND && every < 1 << 16 {
            // at once, so that a sudden load does not pay for a full count for seconds
            self.every.store(every * 2, Relaxed);
            s.in_second = PER_SECOND / 2;
        }
        let number = secs / SLOT_SECS;
        if s.slots.back().is_none_or(|b| b.number < number) {
            s.slots.push_back(Slot { number, ..Default::default() });
            while s.slots.front().is_some_and(|f| f.number + SLOTS as u64 <= number) {
                s.slots.pop_front();
            }
        }
        let Some(slot) = s.slots.back_mut() else { return };
        let weight = u64::from(every);
        let name: WireName = qname.to_ascii_lowercase().into();
        slot.total += weight;
        count(&mut slot.names, &name, weight);
        count(&mut slot.clients, &if anonymize { network(client) } else { dns_policy::canonical_ip(client) }, weight);
        match (source, rcode) {
            ("blocked", _) => count(&mut slot.blocked, &name, weight),
            (_, "NXDOMAIN") => count(&mut slot.nxdomain, &name, weight),
            (_, "SERVFAIL") => count(&mut slot.failed, &name, weight),
            _ => {}
        }
    }

    /// Forget everything, for example when clients are to be kept as networks from now on.
    pub fn clear(&self) {
        self.slots.lock().unwrap_or_else(|e| e.into_inner()).slots.clear();
    }

    pub fn report(&self, minutes: u64, limit: usize) -> Report {
        fn add<K: Hash + Eq + Clone>(to: &mut Counts<K>, from: &Counts<K>) {
            for (k, n) in from {
                *to.entry(k.clone()).or_default() += n;
            }
        }
        fn best<K>(m: Counts<K>, limit: usize) -> Vec<(K, u64)>
        where
            K: Ord,
        {
            let mut v: Vec<_> = m.into_iter().collect();
            v.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            v.truncate(limit);
            v
        }
        let slots = minutes.clamp(1, MINUTES).div_ceil(SLOT_SECS / 60);
        let up = self.started.elapsed().as_secs();
        let first = (up / SLOT_SECS + 1).saturating_sub(slots);
        let mut sum = Slot::default();
        {
            let s = self.slots.lock().unwrap_or_else(|e| e.into_inner());
            for slot in s.slots.iter().filter(|s| s.number >= first) {
                sum.total += slot.total;
                add(&mut sum.names, &slot.names);
                add(&mut sum.clients, &slot.clients);
                add(&mut sum.blocked, &slot.blocked);
                add(&mut sum.nxdomain, &slot.nxdomain);
                add(&mut sum.failed, &slot.failed);
            }
        }
        let names = |m| {
            let text = |w: WireName| Name::from_bytes(&w).map(|n| n.to_string()).unwrap_or_default();
            best(m, limit).into_iter().map(|(k, n)| (text(k), n)).collect()
        };
        Report {
            seconds: up - first * SLOT_SECS,
            total: sum.total,
            sampled_every: self.every.load(Relaxed),
            names: names(sum.names),
            clients: best(sum.clients, limit),
            blocked: names(sum.blocked),
            nxdomain: names(sum.nxdomain),
            failed: names(sum.failed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wire(name: &str) -> Vec<u8> {
        let mut v = Vec::new();
        for l in name.split('.') {
            v.push(l.len() as u8);
            v.extend_from_slice(l.as_bytes());
        }
        v.push(0);
        v
    }

    #[test]
    fn frequent_names_survive_a_flood_of_random_ones() {
        let t = Top::default();
        let ip: IpAddr = "192.0.2.77".parse().unwrap();
        for i in 0..20_000 {
            t.record(&wire(&format!("r{i}.example.test")), ip, "NXDOMAIN", "authoritative", true);
            if i % 4 == 0 {
                t.record(&wire(if i % 8 == 0 { "WWW.example.test" } else { "www.example.test" }), ip, "NOERROR", "authoritative", true);
            }
        }
        let r = t.report(60, 3);
        assert_eq!((r.names[0].0.as_str(), r.names.len()), ("www.example.test.", 3));
        // sampling may have started, which makes the counts estimates
        assert!((3500..6500).contains(&r.names[0].1), "{r:?}");
        assert_eq!(r.clients[0].0.to_string(), "192.0.2.0");
        assert!(!r.nxdomain.iter().any(|n| n.0.starts_with("www")) && r.blocked.is_empty());
        let s = t.slots.lock().unwrap();
        assert!(s.slots.iter().all(|s| s.names.len() <= 2 * KEEP && s.nxdomain.len() <= 2 * KEEP));
    }

    #[test]
    fn a_full_list_of_equal_counts_makes_room() {
        let mut m = Counts::default();
        for i in 0..10_000 {
            count(&mut m, &i, 1);
            assert!(m.len() <= 2 * KEEP);
        }
    }
}
