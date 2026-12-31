//! Persistent IXFR journal (one JSON object per line, records in wire format, base64).
use std::collections::VecDeque;
use std::io::Write;
use std::path::{Path, PathBuf};

use data_encoding::BASE64;
use dns_core::proto::rr::Record;
use dns_core::proto::serialize::binary::{BinDecodable, BinEncodable};
use serde::{Deserialize, Serialize};

/// One zone version change: `from` -> `to`.
#[derive(Debug, Clone)]
pub struct Diff {
    pub from_soa: Record,
    pub to_soa: Record,
    pub removed: Vec<Record>,
    pub added: Vec<Record>,
    /// When this server got the change; unknown for entries written before 0.1.11.
    pub time_unix: Option<u64>,
    /// Zones with ANAME: what changed in the zone as it is edited, (removed, added).
    /// `removed`/`added` above have the published addresses instead. Both empty: only the
    /// addresses of a target changed.
    pub edited: Option<(Vec<Record>, Vec<Record>)>,
}

impl Diff {
    pub fn new(from_soa: Record, to_soa: Record, removed: Vec<Record>, added: Vec<Record>) -> Self {
        Self { from_soa, to_soa, removed, added, time_unix: Some(dns_core::tsig::now()), edited: None }
    }

    /// Records removed and added in the zone as it is edited.
    pub fn edits(&self) -> (&[Record], &[Record]) {
        match &self.edited {
            Some((r, a)) => (r, a),
            None => (&self.removed, &self.added),
        }
    }

    /// Only the addresses of ANAME targets changed.
    pub fn is_alias_refresh(&self) -> bool {
        self.edited.as_ref().is_some_and(|(r, a)| r.is_empty() && a.is_empty())
            && self.removed.iter().chain(&self.added).any(|r| !dns_core::dnssec::is_dnssec_type(r.record_type()))
    }

    pub fn from_serial(&self) -> u32 {
        soa_serial(&self.from_soa)
    }
    pub fn to_serial(&self) -> u32 {
        soa_serial(&self.to_soa)
    }
}

pub(crate) fn soa_serial(r: &Record) -> u32 {
    match &r.data {
        dns_core::proto::rr::RData::SOA(s) => s.serial,
        _ => 0,
    }
}

#[derive(Serialize, Deserialize)]
struct Line {
    from: String,
    to: String,
    del: Vec<String>,
    add: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    time: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    edited: Option<(Vec<String>, Vec<String>)>,
}

fn enc(r: &Record) -> Option<String> {
    r.to_bytes().ok().map(|b| BASE64.encode(&b))
}

fn dec(s: &str) -> Option<Record> {
    let b = BASE64.decode(s.as_bytes()).ok()?;
    Record::from_bytes(&b).ok()
}

/// Bounded journal of diffs, oldest first.
#[derive(Debug)]
pub struct Journal {
    entries: VecDeque<Diff>,
    max: usize,
    path: Option<PathBuf>,
}

impl Journal {
    pub fn in_memory(max: usize) -> Self {
        Self { entries: VecDeque::new(), max: max.max(1), path: None }
    }

    /// Load a journal; a corrupt or unreadable file is ignored (IXFR then falls back to AXFR).
    pub fn load(path: &Path, max: usize) -> Self {
        let mut j = Self { entries: VecDeque::new(), max: max.max(1), path: Some(path.to_path_buf()) };
        match std::fs::read_to_string(path) {
            Ok(text) => {
                for (i, line) in text.lines().enumerate() {
                    match Self::parse_line(line) {
                        Some(d) => j.entries.push_back(d),
                        None => {
                            tracing::warn!(file = %path.display(), line = i + 1, "corrupt journal entry; truncating journal");
                            j.entries.clear();
                            break;
                        }
                    }
                }
                while j.entries.len() > j.max {
                    j.entries.pop_front();
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => tracing::warn!(path = %path.display(), error = %e, "cannot read IXFR journal; AXFR fallback will be used"),
        }
        j
    }

    fn parse_line(line: &str) -> Option<Diff> {
        let l: Line = serde_json::from_str(line).ok()?;
        Some(Diff {
            from_soa: dec(&l.from)?,
            to_soa: dec(&l.to)?,
            removed: l.del.iter().map(|s| dec(s)).collect::<Option<_>>()?,
            added: l.add.iter().map(|s| dec(s)).collect::<Option<_>>()?,
            time_unix: l.time,
            edited: match &l.edited {
                None => None,
                Some((r, a)) => {
                    Some((r.iter().map(|s| dec(s)).collect::<Option<_>>()?, a.iter().map(|s| dec(s)).collect::<Option<_>>()?))
                }
            },
        })
    }

    fn line(d: &Diff) -> Option<String> {
        let l = Line {
            from: enc(&d.from_soa)?,
            to: enc(&d.to_soa)?,
            del: d.removed.iter().map(enc).collect::<Option<_>>()?,
            add: d.added.iter().map(enc).collect::<Option<_>>()?,
            time: d.time_unix,
            edited: match &d.edited {
                None => None,
                Some((r, a)) => Some((r.iter().map(enc).collect::<Option<_>>()?, a.iter().map(enc).collect::<Option<_>>()?)),
            },
        };
        serde_json::to_string(&l).ok()
    }

    /// Append a diff. If it does not continue the chain, the journal is reset.
    pub fn push(&mut self, d: Diff) {
        if let Some(last) = self.entries.back()
            && last.to_serial() != d.from_serial()
        {
            self.entries.clear();
        }
        self.entries.push_back(d);
        let mut compact = false;
        while self.entries.len() > self.max {
            self.entries.pop_front();
            compact = true;
        }
        if let Err(e) = self.persist(compact) {
            tracing::error!(path = ?self.path, error = %e, "failed to persist IXFR journal");
        }
    }

    fn persist(&self, rewrite: bool) -> std::io::Result<()> {
        let Some(path) = &self.path else { return Ok(()) };
        if rewrite || self.entries.len() == 1 {
            let mut s = String::new();
            for d in &self.entries {
                let line = Self::line(d).ok_or_else(|| std::io::Error::other("cannot encode IXFR journal entry"))?;
                s.push_str(&line);
                s.push('\n');
            }
            dns_core::zonefile::atomic_write(path, s.as_bytes()).map_err(std::io::Error::other)
        } else if let Some(d) = self.entries.back() {
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir)?;
            }
            let mut f = std::fs::OpenOptions::new().create(true).append(true).open(path)?;
            let line = Self::line(d).ok_or_else(|| std::io::Error::other("cannot encode IXFR journal entry"))?;
            writeln!(f, "{line}")?;
            f.sync_data()
        } else {
            Ok(())
        }
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        if let Err(e) = self.persist(true) {
            tracing::error!(path = ?self.path, error = %e, "cannot clear persisted IXFR journal");
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }
    /// All remembered changes, newest first.
    pub fn newest_first(&self) -> impl Iterator<Item = &Diff> {
        self.entries.iter().rev()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The chain of diffs from `serial` up to the newest version, if available.
    pub fn since(&self, serial: u32) -> Option<Vec<Diff>> {
        let start = self.entries.iter().position(|d| d.from_serial() == serial)?;
        let chain: Vec<Diff> = self.entries.iter().skip(start).cloned().collect();
        for w in chain.windows(2) {
            if w[0].to_serial() != w[1].from_serial() {
                return None;
            }
        }
        Some(chain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dns_core::proto::rr::{
        Name, RData,
        rdata::{A, SOA},
    };

    fn soa(serial: u32) -> Record {
        let n = Name::from_ascii("example.com.").unwrap();
        Record::from_rdata(n.clone(), 3600, RData::SOA(SOA::new(n.clone(), n, serial, 1, 1, 1, 1)))
    }
    fn a(last: u8) -> Record {
        Record::from_rdata(Name::from_ascii("www.example.com.").unwrap(), 60, RData::A(A::new(192, 0, 2, last)))
    }

    #[test]
    fn chain_and_persistence() {
        let dir = std::env::temp_dir().join(format!("edns-jnl-{}", rand::random::<u32>()));
        let p = dir.join("example.com.jnl");
        let mut j = Journal::load(&p, 3);
        for s in 1..=4u32 {
            j.push(Diff::new(soa(s), soa(s + 1), vec![a(s as u8)], vec![a(s as u8 + 1)]));
        }
        assert_eq!(j.len(), 3);
        assert!(j.since(1).is_none());
        assert_eq!(j.since(2).unwrap().len(), 3);
        assert_eq!(j.since(4).unwrap().len(), 1);
        let j2 = Journal::load(&p, 3);
        assert_eq!(j2.len(), 3);
        assert_eq!(j2.since(3).unwrap()[0].added[0].data, a(4).data);
        // the edited form of zones with ANAME survives too
        let mut j4 = Journal::load(&p, 3);
        let mut d = Diff::new(soa(5), soa(6), vec![a(1)], vec![a(2)]);
        d.edited = Some((vec![], vec![]));
        assert!(d.is_alias_refresh());
        j4.push(d);
        assert!(Journal::load(&p, 3).since(5).unwrap()[0].is_alias_refresh());
        // a gap resets the journal
        let mut j3 = Journal::load(&p, 3);
        j3.push(Diff::new(soa(100), soa(101), vec![], vec![]));
        assert_eq!(j3.len(), 1);
        let _ = std::fs::remove_dir_all(dir);
    }
}
