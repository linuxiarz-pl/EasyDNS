//! EasyDNS authoritative engine.
//!
//! * [`zone`] - validated immutable zone snapshots and the lookup algorithm.
//! * [`journal`] - persistent IXFR journal.
//! * [`xfr`] - AXFR/IXFR response generation (server side) and IXFR application.
//! * [`store`] - the set of served zones (Primary/Secondary) with atomic swaps.
//! * [`secondary`] - SOA-timer driven synchronisation.
//! * [`update`] - RFC 2136 dynamic updates.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod alias;
pub mod journal;
pub mod keymgr;
pub mod secondary;
pub mod signing;
pub mod store;
pub mod update;
pub mod xfr;
pub mod zone;

pub use store::{ZoneEntry, ZoneKind, ZoneStore, data_generation};
pub use zone::{Lookup, Zone, ZoneError, ZoneRef};
