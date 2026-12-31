# Feature status and known gaps

### 0.1.9 source management and query logging

This version implements API/CLI source CRUD, per-source refresh jobs, DNS-only list parsers and bounded file-based query logging. It does **not** claim all EasyList/AdGuard browser filters, file-based `error.log` diagnostics (application output uses journald), historical analytics database, or RPZ integration into the global blocklist protection switch. Query-log tail is a capped backward file reader, not full-text search across retained rotations. The `docs/api.md` statement that historical query log REST was unavailable in 0.1.8 is superseded by `/api/v1/logging/resolver-query`. Build/functional validation requires Rust toolchain and a running server. See [blocklists.md](blocklists.md), [query-logging.md](query-logging.md).


What EasyDNS does not do yet, does only partly, or has not been verified outside the
automated tests. Everything not listed here is implemented and covered by tests
(see [testing.md](testing.md)). Planned work is in the README roadmap.

Status: **missing** - not implemented; **partial** - implemented with the limits described;
**untested** - implemented, but not verified by running it in a real environment;
**done** - listed here because it was a gap in an earlier version.

## Features

| Area | Feature | Status | Details |
|---|---|---|---|
| Listeners | several listeners with socket re-use | done | UDP socket group per address with SO_REUSEPORT (`server.udp_sockets`); one TCP listener per address |
| Zone data | DNAME | done | zone files, API, transfers, answers with synthesised CNAME, resolver chain following and validation |
| Zone data | `$GENERATE` in zone files | done | BIND syntax incl. modifiers; <= 65 536 records per directive |
| Zone data | compact storage for very large zones | done | wire-format RRsets (0.1.4): 1 M records load in 1.6 s and need 350 MB (BIND 9.18: 1.1-2.6 s, 311 MB) |
| Zone data | RFC 3597 unknown types | done | in zone files and on the wire |
| Zone data | ANAME / ALIAS | done | addresses of the target published as A/AAAA; primary zones only ([aname.md](aname.md)) |
| Zone transfer | XoT, transfers over TLS (RFC 9103) | done | both directions, CA or pinned key; NOTIFY stays plain; tested with BIND 9.20 |
| Protocol | DNS Cookies (RFC 7873, RFC 9018) | done | server and client, common secret with BIND |
| Protocol | Extended DNS Errors (RFC 8914) | done | 17 codes, see [extended-errors.md](extended-errors.md) |
| Primary | HMAC-MD5 for old clients | done | per key, `allow_md5: true` |
| Primary | DNSSEC signing | done | NSEC or NSEC3 (opt-out), Ed25519/Ed448/ECDSA, automated ZSK (pre-publication) and KSK (double-KSK) rollover, CDS/CDNSKEY |
| Primary | DNSSEC algorithm rollover | done | `algorithm_rollover`, conservative order of RFC 6781 ([dnssec.md](dnssec.md#changing-the-algorithm)); not yet done with a real registry |
| Primary | catalog zones (producer) | done | RFC 9432 schema 2; properties (`group`, `coo`) not generated |
| Secondary | forwarding UPDATE to the primary | done | `allow_update_forwarding`, over TCP, TSIG passed through |
| Secondary | catalog zones (consumer) | partial | members added/removed at run time; properties (`group`, `coo`) ignored |
| Resolver | automated trust anchor updates (RFC 5011) | done | DNSKEY anchors; DS anchors from a file stay static |
| Resolver | Ed448 | done | |
| Resolver | aggressive NSEC/NSEC3 (RFC 8198) | done | NXDOMAIN/NODATA from validated gaps; not for opt-out spans, DS, or wildcard-expanded answers |
| Resolver | coalescing of identical in-flight queries | partial | client questions are coalesced per route (forwarder pool / recursion); internal resolver lookups are not |
| Resolver | separate cache for DNSSEC results | partial | validated answers use a separate cache key; the validator's zone key cache has a fixed 300 s TTL |
| Cache | persistent cache across restarts | done | `cache.persist`; snapshot used only by the same version and routing configuration |
| Forwarder | conditional forwarding per record type | missing | per domain/suffix and per client only |
| Forwarder | DoT/DoH upstreams | done | persistent pooled DoT, multiplexed HTTP/2 DoH with HTTP/1.1 fallback |
| Policy | block list update schedule | done | `policy.update_interval`, conditional downloads, bad downloads keep the previous list |
| Policy | rules by record type | done | `policy.block_types`, per-list and per-client `types` |
| Policy | per-client/per-subnet policies | done | `policy.client_policies`, per-view recursion/forwarding |
| Local data | hosts files (`/etc/hosts`, dnsmasq style) | done | A/AAAA/PTR from hosts-format files before zones and resolution, auto-reload on change; no DHCP-lease names - see [hosts.md](hosts.md) |
| Policy | RPZ | done | QNAME, client-IP, response-IP, NSDNAME and NSIP triggers, all common actions, feeds over AXFR/IXFR |
| Resolver | negative trust anchors (RFC 7646) | done | in the file, or with an end through API and CLI |
| Resolver | DNS64 (RFC 6147) | done | several prefixes, reverse names; no `suffix` ([dns64.md](dns64.md)) |
| Transports | client address behind a DoH proxy | done | `X-Forwarded-For` or `X-Real-IP` from listed proxies; no PROXY protocol |
| API | TSIG keys, update rules, DNSSEC of zones | done | also for zones defined in files |
| All | Kerberos (GSS-TSIG), keys in an HSM (PKCS #11), dnstap, views by country | not planned | |
| Policy | response rate limiting (RRL) | done | per client prefix and response class with slip (`rate_limit.responses`) |
| Transports | DoH over HTTP/2 | done | server: HTTP/2 + HTTP/1.1 (ALPN), h2c behind a proxy |
| Transports | DoQ / DoH3 | done | server and upstreams; 0-RTT disabled |
| Transports | upstream certificate pinning | done | `pin-sha256` in addition to the CA check |
| Operations | memory control | partial | limits on cache entries, connections, in-flight queries and sizes; no hard RSS limit |
| Operations | hot reload of listeners / TLS settings / cache size | partial | need a restart, reported in `restart_required` (certificate files themselves are reloaded automatically) |
| Operations | hiding domain names in logs | partial | client IPs are anonymised; names in the query log are not masked (the query log is off by default) |
| Configuration | modular configuration (include) | done | `include: ["zones.d/*.yaml", "keys.d/*.conf"]` - zones, keys, ACLs, forward zones in separate files |
| API | token revocation/rotation | partial | via configuration change + reload; no endpoint; no JWT/mTLS |
| API | users with roles | partial | tokens with admin/read-only roles; no user accounts |
| API | path aliases | by design | only `/api/v1` |
| API | web panel | done | a project of its own, [EasyDNS-Web](https://git.linuxiarz.pl/gru/EasyDNS-Web), on top of the REST API |
| CLI | access over a UNIX socket | done | `<data_dir>/control.sock` (0.1.4): no port, no token, file permissions + audited UID |
| Tools | `ed`: `ixfr=SERIAL`, several queries per invocation, `+multiline` | missing | `+multiline` is accepted and ignored |
| Tools | full nslookup compatibility in `ens` | partial | the most common arguments and interactive commands |
| Packaging | DEB / RPM (RHEL) / RPM (SUSE) | done | amd64 packages on [repo.linuxiarz.pl](https://repo.linuxiarz.pl) |
| Operations | backup and restore | done | `easydns backup create/verify/restore/list` |

## Verification

| Area | What | Status |
|---|---|---|
| Tools | comparison with real `dig`/`host`/`nslookup` (`scripts/e2e.sh`) | done with BIND 9.20 tools (0.1.15, 33 checks); the `e*` tools have their own integration tests too |
| Interoperability | BIND as primary/secondary of EasyDNS | partial: zone data of a production BIND setup (10 zones, DDNS with `update-policy` and TSIG) compared record by record after migration; AXFR, IXFR, NOTIFY, transfers over TLS, signed zones and cookies tested with BIND 9.20 in both directions by `scripts/test-interop.sh`; the Knot DNS part of the script not run yet |
| Robustness | cargo-fuzz | untested: targets in `fuzz/` are not run in CI; the stable robustness test (30 000 packets) runs with every `cargo test` |
| Performance | 100k+ QPS, long-running test (leaks, tasks, descriptors) | partial: ~60k QPS measured for authoritative answers on 2 vCPU; no soak test; estimates vs BIND in [performance.md](performance.md) |
| Builds | CI, musl | untested: workflow in `ci/github-actions-ci.yml`; packages are built for x86_64 glibc only |
| Containers | Docker image, compose | untested |
| Tools | `ewhois` (RDAP/WHOIS) | untested (needs the Internet) |
| Resolver | DNSSEC validation on the real Internet | untested: verified against a local signed root -> TLD -> zone chain, not with the real IANA anchors |
| Resolver | NSEC3 validation | done: end-to-end with EasyDNS's own NSEC3-signed zones (closest encloser, opt-out); not yet against other signers |
| New in 0.1.3 | DoQ/DoH3, RPZ feeds, catalog zones, UPDATE forwarding, key rollover with a real registry | untested outside loopback tests: interoperability runs planned for 0.1.4 |
