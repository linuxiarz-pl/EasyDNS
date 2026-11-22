#![no_main]
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| {
    if let Ok(m) = dns_core::proto::op::Message::from_vec(data) {
        let _ = m.to_vec();
        let _ = dns_core::wire::encode_udp(&dns_core::wire::response_for(&m), 512);
    }
    let _ = dns_core::wire::formerr_from_raw(data);
});
