//! EasyDNS server: ties the roles together.
//!
//! Query processing order (see docs/hybrid.md):
//! 1. parse / FORMERR, drop responses, rate limit (UDP),
//! 2. TSIG verification, opcode dispatch (QUERY / NOTIFY / UPDATE),
//! 3. zone transfers (AXFR/IXFR) with ACL + TSIG,
//! 4. names from hosts files (`hosts.files`, for clients allowed to resolve) -> AA answer,
//!    then the most specific local authoritative zone visible in the client's view -> AA answer,
//! 5. clients without recursion permission -> REFUSED (no open resolver, no leaks),
//! 6. local-only names (RFC 6761/6303) -> NXDOMAIN without leaving the host,
//! 7. allow/block policy,
//! 8. conditional forwarding (longest suffix), then the default resolution
//!    (recursive / forward / forward-then-recursive), with a per-route cache namespace.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod aliases;
pub mod audit;
pub mod blocklists;
pub mod catalog;
pub mod check;
pub mod coalesce;
pub mod dns64;
pub mod cookies;
pub mod fastpath;
pub mod handler;
pub mod hosts;
pub mod listener;
pub mod packet_cache;
pub mod persist;
pub mod quic;
pub mod query_log;
pub mod router;
pub mod rpz;
pub mod runtime;
pub mod server;
pub mod tls;
pub mod top;
pub mod trust_anchors;

pub use runtime::{Runtime, Shared};
pub use server::{Server, ServerHandle};
