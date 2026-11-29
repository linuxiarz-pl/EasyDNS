//! EasyDNS Tools - practical replacements for common BIND utilities, built on the
//! shared EasyDNS engine. Each tool lives in its own module and is exposed as two
//! binaries (short and long name, e.g. `ed` and `easydig`).
//!
//! Common exit codes: 0 success (a valid DNS answer, including NXDOMAIN, unless the
//! tool documents otherwise), 1 usage error, 9 no reply / timeout, 10 internal error.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod bench;
pub mod common;
pub mod conf;
pub mod diff;
pub mod dig;
pub mod dnssec;
pub mod doh;
pub mod dot;
pub mod host;
pub mod nslookup;
pub mod ptr;
pub mod trace;
pub mod whois;
pub mod zone;
