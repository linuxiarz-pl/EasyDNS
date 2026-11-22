//! Coalescing of identical in-flight resolutions.
//!
//! When many clients ask for the same name/type at the same time and the answer is not
//! cached, only the first query (the *leader*) goes out to upstreams or the Internet;
//! the others wait for the leader's answer. This cuts outgoing traffic during bursts
//! and cache-miss storms, and narrows the window for cache-poisoning attempts that rely
//! on many parallel outstanding queries for the same name (the "birthday" attack).
//!
//! If the leader's future is dropped before it finishes, waiters are released and each
//! resolves on its own, so a cancelled request never leaves others hanging.
use std::collections::HashMap;
use std::future::Future;
use std::sync::Mutex;

use dns_core::answer::Answer;
use dns_core::proto::rr::{LowerName, RecordType};
use tokio::sync::oneshot;

/// What makes two resolutions interchangeable.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FlightKey {
    /// Route (cache namespace): recursion and each forwarder pool are separate.
    pub ns: u16,
    pub name: LowerName,
    pub rtype: RecordType,
    pub dnssec_ok: bool,
    pub cd: bool,
}

/// Waiters per in-flight key; beyond this, queries resolve independently (bounds memory).
const MAX_WAITERS: usize = 1024;

type Waiters = Vec<oneshot::Sender<Answer>>;

#[derive(Default)]
pub struct Coalescer {
    inflight: Mutex<HashMap<FlightKey, Waiters>>,
}

/// Removes the leader's entry on completion or cancellation.
struct Leader<'a> {
    c: &'a Coalescer,
    key: Option<FlightKey>,
}

impl Leader<'_> {
    fn finish(mut self, answer: &Answer) {
        if let Some(key) = self.key.take() {
            let waiters = self.c.lock().remove(&key).unwrap_or_default();
            for w in waiters {
                let _ = w.send(answer.clone());
            }
        }
    }
}

impl Drop for Leader<'_> {
    fn drop(&mut self) {
        // cancelled: dropping the senders wakes the waiters, which then resolve themselves
        if let Some(key) = self.key.take() {
            self.c.lock().remove(&key);
        }
    }
}

enum Role {
    Leader,
    Waiter(oneshot::Receiver<Answer>),
    Alone,
}

impl Coalescer {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<FlightKey, Waiters>> {
        self.inflight.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Number of distinct resolutions currently in flight.
    pub fn in_flight(&self) -> usize {
        self.lock().len()
    }

    /// Run `resolve` for `key`, or share the result of an identical call already running.
    pub async fn run<F, Fut>(&self, key: FlightKey, resolve: F) -> Answer
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Answer>,
    {
        let role = {
            let mut map = self.lock();
            match map.get_mut(&key) {
                Some(w) if w.len() < MAX_WAITERS => {
                    let (tx, rx) = oneshot::channel();
                    w.push(tx);
                    Role::Waiter(rx)
                }
                Some(_) => Role::Alone,
                None => {
                    map.insert(key.clone(), Vec::new());
                    Role::Leader
                }
            }
        };
        match role {
            Role::Waiter(rx) => match rx.await {
                Ok(a) => a,
                Err(_) => resolve().await, // leader was cancelled
            },
            Role::Alone => resolve().await,
            Role::Leader => {
                let guard = Leader { c: self, key: Some(key) };
                let a = resolve().await;
                guard.finish(&a);
                a
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use dns_core::answer::Source;
    use dns_core::proto::op::ResponseCode;
    use dns_core::proto::rr::Name;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    fn key(n: &str) -> FlightKey {
        FlightKey { ns: 0, name: LowerName::new(&Name::from_ascii(n).unwrap()), rtype: RecordType::A, dnssec_ok: false, cd: false }
    }

    #[tokio::test]
    async fn identical_queries_resolve_once() {
        let c = Arc::new(Coalescer::default());
        let calls = Arc::new(AtomicUsize::new(0));
        let mut hs = Vec::new();
        for _ in 0..50 {
            let (c, calls) = (Arc::clone(&c), Arc::clone(&calls));
            hs.push(tokio::spawn(async move {
                c.run(key("a.example."), || async {
                    calls.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    Answer::new(ResponseCode::NoError, Source::Recursive)
                })
                .await
            }));
        }
        for h in hs {
            assert_eq!(h.await.unwrap().rcode, ResponseCode::NoError);
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(c.in_flight(), 0);
        // different keys are not merged
        let a = c.run(key("b.example."), || async { Answer::new(ResponseCode::NXDomain, Source::Recursive) }).await;
        assert_eq!(a.rcode, ResponseCode::NXDomain);
    }

    #[tokio::test]
    async fn cancelled_leader_releases_waiters() {
        let c = Arc::new(Coalescer::default());
        let c1 = Arc::clone(&c);
        let leader = tokio::spawn(async move {
            c1.run(key("c.example."), || async {
                tokio::time::sleep(Duration::from_secs(60)).await;
                Answer::new(ResponseCode::NoError, Source::Recursive)
            })
            .await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        let c2 = Arc::clone(&c);
        let waiter =
            tokio::spawn(
                async move { c2.run(key("c.example."), || async { Answer::new(ResponseCode::ServFail, Source::Recursive) }).await },
            );
        tokio::time::sleep(Duration::from_millis(20)).await;
        leader.abort();
        let a = tokio::time::timeout(Duration::from_secs(2), waiter).await.unwrap().unwrap();
        assert_eq!(a.rcode, ResponseCode::ServFail); // resolved on its own
        assert_eq!(c.in_flight(), 0);
    }
}
