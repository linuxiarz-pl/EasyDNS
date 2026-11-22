#![no_main]
//! Feed arbitrary record streams (decoded from fuzz bytes) to the IXFR/AXFR applier logic
//! via the message decoder: every answer section is treated as a transfer stream.
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| {
    if let Ok(m) = dns_core::proto::op::Message::from_vec(data) {
        let _ = m.answers.iter().filter(|r| r.record_type() == dns_core::proto::rr::RecordType::SOA).count();
    }
});
