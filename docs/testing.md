# Tests and results

All results below were produced by actually running the commands (2026-11-21, Rust 1.97.0,
Linux x86_64 container with 2 vCPUs).

## Acceptance commands

| Command | Result |
|---|---|
| `cargo fmt --all -- --check` | pass |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | pass (0 warnings) |
| `cargo test --workspace --all-features` | pass - see counts below |
| `cargo build --workspace --release` | pass |
| `./dev.sh e2e` (real `dig`/`host`/`nslookup`, two processes) | not run yet |

## Test inventory

| Suite | What it covers |
|---|---|
| `dns-core` unit (51) | **UDP answer larger than offered** fetched over TCP, name suffixes for look-ups;  RFC 1982 serials + strategies, IDN names, zone file parse/emit incl. DNSKEY/RRSIG/NSEC/NSEC3/NSEC3PARAM/RFC 3597 round trip, TSIG request/response + multi-message chain with unsigned intermediates, UDP truncation, FORMERR, DNSSEC sign/verify/DS/tamper/expiry, NSEC logic, NSEC3 hash (RFC 5155 vector), HTTP parsing |
| `dns-config` unit (16) | sample config, unknown-field error with line, error paths, ENV/CLI precedence, open-resolver warning, upstream syntax, durations, includes, **BIND key files** (comments, multi-line secrets, errors with line numbers), **`update_policy`** rules (BIND strings and mappings, invalid rules), zone paths with `..` before the data directory exists, `hosts` section (missing file warning, invalid domain) |
| `dns-cli` unit (4) | **`zone create`**: zone with glue from `--ip`, external + in-zone name servers, mailbox escaping, missing glue error, files written + loaded by the config, no overwrite without `--force` |
| `dns-server` unit (13) | **hosts files** (names/aliases/comments, link-local zone index, NODATA for other types, PTR from the first name and line, `domain` for bare names, TTL, reload on change), query coalescing (50 identical -> 1 resolution, cancelled leader releases waiters), **TLS certificate reload** (new pair picked up, broken pair rejected), **encoded-answer cache** (ID/0x20 case/TTL patching, profile/DO/name separation, generation and age invalidation, TTL 0 not cached, only plain queries - no TSIG, opcodes or trailing data, bounded memory, a query is taken the second time once an eighth is full) |
| `dns-authoritative` unit (13) | moving secondary copies and signed zones from pre-0.1.2 locations, lookup: positive/additional/case, NODATA/NXDOMAIN/ENT, CNAME chains + loops, wildcards, delegation/glue/DS at cut, validation errors, diff/apply, lint, journal chain/persistence/gap, AXFR chunking/framing, IXFR incremental/up-to-date/fallback/wrong base, zone signing (every RRset verifies, no glue/delegation signatures, NSEC chain) |
| `dns-cache` (7), `dns-policy` (5), `dns-forwarder` (2), `dns-recursive` (1), `dns-metrics` (1), `dns-tools` (3) | TTL clamp, negative caching, LRU/eviction, rank, namespaces; rules (exact/suffix/wildcard/regex/hosts), allow > block, rate limit + slip + /56, local-only, views; strategies, circuit breaker, failover; root hints; Prometheus output; dig argument parsing |
| `dns-server/tests/authoritative.rs` (6) | AA answers, negative TTL, wildcard, referral, MX additional, REFUSED, TCP, FORMERR; AXFR requires TSIG+ACL, wrong key -> NOTAUTH, AXFR over UDP refused; **primary + secondary**: initial AXFR, change -> NOTIFY -> **IXFR**, unauthorised NOTIFY refused, restart of the secondary with the primary down serves the persisted copy; **EXPIRE -> SERVFAIL**; **DDNS** unsigned refused, signed applied, prerequisites (YXDOMAIN), RRset delete, audit; **`update_policy`** with keys from an included BIND key file (granted name/type, wrong type/name/key/unsigned refused, wildcard strictly below), **IP-only updates** (`allow_update`) |
| `dns-server/tests/resolver.rs` (7) | **waiting queries** (40 without an answer yet do not hold up a local one);  **DNS64** (resolved, local, CNAME, excluded, reverse names, DO+CD, other clients), **RPZ name server rules** (name, address, order);  **iterative resolution from a local root -> TLD -> authoritative fixture** (no Internet): A, cross-zone CNAME, glueless NS, QNAME minimisation over ENTs, NXDOMAIN/NODATA with SOA, non-existent TLD, cache hit without upstream queries, TCP, REFUSED for a client outside the ACL with **no upstream query**, local-only names never sent out; **hybrid** node: primary + secondary + forward zone + recursion + block list with **no leak** of private names to the root; **forwarder failover**, hot reload, invalid reload rolled back |
| `dns-server/tests/hosts.rs` (3) | **hosts files** in front of a forwarder: A/AAAA/PTR/NODATA, `domain`, hosts win over a local zone and the upstream, other names forwarded, edits and a file created later picked up without reload, no answers for clients outside `recursion.allowed_clients`, glob + config reload |
| `dns-server/tests/dnssec.rs` (4) | **negative trust anchors** (from the file, with an end, cache cleared both ways);  signed root/TLD/zone fixture: RRSIG with DO only, NSEC proofs; validating resolver: **secure** A (AD), secure CNAME chain, validated NXDOMAIN and NODATA, wildcard proof, **insecure** delegation (no AD), **bogus** -> SERVFAIL, CD=1 returns data; signed zone change re-signs, source stays unsigned, restart reuses signatures |
| `dns-server/tests/modern.rs` (7) | **DoH client behind a proxy** (untrusted, forged entries, ports, two proxies, `x-real-ip`);  **DNS Cookies** (first query, valid, forged, `require`, exempt from RRL), **Extended DNS Errors** for each cause, **transfers over TLS** between two servers (CA, pin, wrong name, refused over TCP, change by IXFR), **ANAME** plain and signed (change of the target, failed lookup, restart), **HMAC-MD5** only for a key that allows it |
| `dns-server/tests/transport.rs` (3 + 1 manual) | DoT query, 20 concurrent DoT connections, untrusted CA and wrong name rejected; DoH POST/GET, 404/405/400/415/413 (no hanging connection); **DoH over HTTP/2** - 50 concurrent GET/POST multiplexed, h2 negotiated; **pooled DoT** reuse; **secure forwarder** plain DNS -> DoT/DoH upstream with private CA; manual `measure_pooled_vs_one_shot` |
| `dns-server/tests/performance.rs` (3) | coalescing of 40 identical cache misses into 1 upstream query, SO_REUSEPORT group on one port answering, **answer cache**: hit with other letter case echoes the client's spelling, DDNS change visible immediately, UDP answer stays truncated while TCP is complete, reload invalidates |
| `dns-server/tests/robustness.rs` (1) | 30 000 random + mutated packets through the handler (UDP and TCP paths), random zone/config text - no panic, no hang, server still answers |
| `dns-api/tests/api.rs` (1) | 401/403 roles, record add with ETag, If-Match 412, update, validation 400, filtering/pagination, zone create/delete (409 for config zones), reload, cache flush, stats, audit, OpenAPI |
| `dns-api/tests/records_and_history.rs` (16) | history, batch and restore, search and replace, zone check; **TSIG keys** (secret shown once, file mode, rotation, in use), **update rules** on a zone from a file, **DNSSEC on, change of algorithm, off** with a serial that goes on and IXFR, **negative trust anchors** |
| `dns-tools/tests/cli.rs` (1) | `ed` normal/+short/--json/NXDOMAIN/AXFR, `eh`, `ens`, `eptr --json`, `ezone` ok + broken zone exit 1, `econf`, `ediff`, usage error exit 1, timeout exit 9 |

## Load (indicative)

`ebench 127.0.0.1:5353 -n www.example.com --qps 0 --duration 10s -c 50` against
`easydns` (release) on the same 2-vCPU container (generator and server share the CPUs):

| Scenario | QPS | Lost | p50 | p95 | p99 | RSS |
|---|---|---|---|---|---|---|
| authoritative A over UDP, unthrottled, 50 workers | 54 595 | 0 % | 0.87 ms | 1.43 ms | 1.89 ms | 13 MB |
| fixed 1 000 QPS, 20 workers | 1 000 | 0 % | 0.53 ms | 0.74 ms | 0.90 ms | |

After the SO_REUSEPORT/sharding changes (0.1.1), same setup: 59 400 - 60 100 QPS,
p99 1.74 - 1.76 ms, RSS 12.3 MB (two UDP sockets on 2 vCPUs); see docs/performance.md.
`tests/performance.rs` checks that a burst of 40 identical cache misses costs one
upstream query and that every socket of the UDP group answers.

10k/50k QPS targets are reached for authoritative traffic on this hardware; 100k+ and
long-running soak tests (leaks, task/FD growth) have not been run yet - see KNOWN_ISSUES.md.

## Interoperability script (0.1.14)

`BIN=target/release ./scripts/test-interop.sh` starts EasyDNS and BIND (and Knot DNS, when installed) on
loopback and exchanges zones in both directions: AXFR, IXFR, NOTIFY, transfers over TLS, a signed zone,
ANAME, cookies with a common secret, BADCOOKIE, updates signed with HMAC-MD5. Result with BIND 9.20.31:
29 checks passed. The Knot part has not been run yet.

## Interoperability with BIND and independent clients (0.1.3)

Run by hand on one machine (BIND 9.18.39, dig/nsupdate/dnssec-verify from bind9-utils,
kdig 3.3 from Knot) against the 0.1.3 release build; all on loopback.

| Area | Test | Result |
|---|---|---|
| Catalog zones | EasyDNS producer -> **BIND 9.18 `catalog-zones` consumer** | BIND added the member zone by itself and transferred it (AXFR, 467 records incl. NSEC3 + RRSIG) |
| NSEC3 signing (CSK, ECDSA P-256) | AXFR of the zone **from BIND's copy**, `dnssec-verify -z` | zone fully signed (`-z` because EasyDNS uses one CSK by default) |
| Split KSK/ZSK (Ed25519, NSEC) | `dnssec-verify` without options | zone fully signed, 1 KSK + 1 ZSK |
| `$GENERATE` (`$`, `${0,3,d}`, `${-9,2,x}`) and DNAME | queries to the BIND secondary | expected data (`host-42` -> 192.0.2.42, `dhcp-010`, `srv01` -> `s10`, `srv03` -> `s12`); DNAME + synthesised CNAME + target |
| UPDATE forwarding | `nsupdate` -> EasyDNS secondary -> **BIND primary** (IP ACL, then TSIG key unknown to the secondary) | applied at BIND, change back on the secondary by IXFR; unsigned update refused by BIND and the refusal relayed |
| DoT / DoQ / DoH | **kdig** `+tls`, `+quic`, `+https` | answers on all three |
| DoH3 | `edoh --http3`; HTTP/2 answer carries `Alt-Svc: h3=":8443"` | answer over HTTP/3 |
| Upstream pinning | forwarder with `quic://...;pin-sha256=` and `h3://...;pin-sha256=` | correct pin: answers over QUIC and HTTP/3; wrong pin: SERVFAIL |
| RPZ | QNAME, wildcard (`CNAME *.`), local data, `rpz-passthru`, response-IP (`32.9.2.0.192.rpz-ip`) | NXDOMAIN / NODATA / rewritten A / passed / NXDOMAIN after resolution |
| Per-type policy | `block_types: [HINFO]` | HINFO blocked, A unaffected |
| Response RRL | dnsperf, one name, 2 000 QPS, `responses_per_second: 5`, `slip: 2` | ~50 % of the excess dropped, ~50 % TC=1 (BIND behaviour); loopback is exempt by default |
| Persistent cache | stop (SIGTERM) and start | `cache snapshot loaded: 4 entries`, TTLs reduced by the downtime |
| Backup | `backup create / verify / restore` after corrupting a zone file | zone restored, previous state saved, server reloaded |
| Validating resolver | hierarchy **signed by BIND** (`dnssec-signzone`; root NSEC, TLD and zone NSEC3, one zone NSEC, one unsigned) | secure answers, NXDOMAIN, NODATA, wildcard, DS, insecure delegation as expected; **DNAME -> NXDOMAIN was SERVFAIL - fixed in 0.1.3**, regression test added |
| RFC 8198 | 200 random names per zone against the BIND-signed zones | NSEC zone: 0 upstream queries; NSEC3 zone (4 names): 18 upstream queries, 194 answers synthesised |

Found and fixed on the way: the DNAME validation bug above, and a race in tests where a
server listening on port 0 could not get the same TCP port as its UDP port while other tests
ran in parallel (`Address already in use`, seen in a CI builder).
