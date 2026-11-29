//! Manual measurement: `cargo test --release -p dns-authoritative --test bigzone -- --ignored --nocapture`
//! (expects a zone at /tmp/big/big.zone, origin big.example).
use std::time::Instant;

fn rss_mb() -> f64 {
    let s = std::fs::read_to_string("/proc/self/statm").unwrap_or_default();
    let pages: f64 = s.split_whitespace().nth(1).and_then(|x| x.parse().ok()).unwrap_or(0.0);
    pages * 4096.0 / 1e6
}

#[test]
#[ignore]
#[allow(clippy::unwrap_used)]
fn big_zone_profile() {
    let path = std::path::Path::new("/tmp/big/big.zone");
    let origin = dns_core::proto::rr::Name::from_ascii("big.example.").unwrap();
    let r0 = rss_mb();
    let t = Instant::now();
    let text = std::fs::read_to_string(path).unwrap();
    println!("read        {:6.2} s  rss {:7.1} MB", t.elapsed().as_secs_f64(), rss_mb() - r0);
    let t = Instant::now();
    let recs = dns_core::zonefile::parse_str(&text, &origin, Some(path)).unwrap();
    println!("parse       {:6.2} s  rss {:7.1} MB  ({} records)", t.elapsed().as_secs_f64(), rss_mb() - r0, recs.len());
    drop(text);
    let t = Instant::now();
    let z = dns_authoritative::zone::Zone::from_records(&origin, recs).unwrap();
    println!("zone build  {:6.2} s  rss {:7.1} MB", t.elapsed().as_secs_f64(), rss_mb() - r0);
    let t = Instant::now();
    let n = dns_core::proto::rr::Name::from_ascii("h123456.big.example.").unwrap();
    for _ in 0..100_000 {
        std::hint::black_box(z.lookup(&n, dns_core::proto::rr::RecordType::A, false));
    }
    println!("lookup      {:6.2} us/op", t.elapsed().as_secs_f64() * 10.0);
    std::hint::black_box(&z);
    println!(
        "sizes: Record {} Name {} RData {} LowerName {}",
        std::mem::size_of::<dns_core::proto::rr::Record>(),
        std::mem::size_of::<dns_core::proto::rr::Name>(),
        std::mem::size_of::<dns_core::proto::rr::RData>(),
        std::mem::size_of::<dns_core::proto::rr::LowerName>()
    );
    drop(z);
    println!("after drop  rss {:7.1} MB", rss_mb() - r0);
}
