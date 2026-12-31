//! EasyDNS core library.
//!
//! Shared protocol primitives used by every EasyDNS crate:
//! * re-export of [`hickory_proto`] (wire format, record types, DNSSEC primitives),
//! * RFC 1982 serial number arithmetic ([`serial`]),
//! * BIND-style zone file parsing and emitting ([`zonefile`]),
//! * TSIG (RFC 8945) signing and verification helpers ([`tsig`]),
//! * an async DNS client with UDP->TCP fallback and zone-transfer streaming ([`client`]),
//! * name normalisation helpers ([`names`]) and wire helpers ([`wire`]).
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub use hickory_proto as proto;

pub mod client;
pub mod cookie;
pub mod ede;
pub mod error;
pub mod generate;
pub mod names;
pub mod serial;
pub mod tsig;
pub mod wire;
pub mod zonefile;
pub mod zonefile_ext;

pub use error::{CoreError, CoreResult};

/// Commonly used re-exports.
pub mod prelude {
    pub use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
    pub use hickory_proto::rr::{DNSClass, LowerName, Name, RData, Record, RecordType};
}

pub mod answer;
pub mod dname;
pub mod dnssec;
pub mod ed448;
pub mod pin;
pub mod quic;
pub mod tls;
pub mod tls_pool;

/// Make command-line programs behave like classic Unix tools when their output pipe is
/// closed early (`easydns ... | head`): exit quietly with status 141 (128 + SIGPIPE)
/// instead of printing a panic. Safe Rust cannot restore the default SIGPIPE action, so
/// the panic raised by `println!` on EPIPE is recognised in a panic hook.
pub fn quiet_broken_pipe() {
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let msg = info
            .payload()
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| info.payload().downcast_ref::<&str>().copied())
            .unwrap_or("");
        if msg.contains("Broken pipe") || msg.contains("os error 32") {
            std::process::exit(141);
        }
        default(info);
    }));
}
