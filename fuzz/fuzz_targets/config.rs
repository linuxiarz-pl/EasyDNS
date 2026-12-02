#![no_main]
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        if let Ok(c) = dns_config::Config::from_str_any(s, "fuzz") {
            let _ = c.validate();
        }
    }
});
