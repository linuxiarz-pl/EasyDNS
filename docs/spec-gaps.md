# Feature status and known gaps (0.1.2)

What EasyDNS 0.1.2 does not do yet, does only partly, or has not been verified outside the
automated tests. Everything not listed here is implemented and covered by tests
(see [testing.md](testing.md)). Planned work is in the README roadmap.

Status: **missing** – not implemented; **partial** – implemented with the limits described;
**untested** – implemented, but not verified by running it in a real environment;
**done** – listed here because it was a gap in an earlier version.

## Features

| Area | Feature | Status | Details |
|---|---|---|---|
| Listeners | several listeners with socket re-use | done | UDP socket group per address with SO_REUSEPORT (`server.udp_sockets`); one TCP listener per address |
| Zone data | DNAME | missing | not supported by the zone parser or the resolver |
| Zone data | `$GENERATE` in zone files | missing | expand beforehand (`named-compilezone`) |
| Zone data | RFC 3597 unknown types | done | in zone files and on the wire |
| Primary | DNSSEC signing | partial | online signing with NSEC; no NSEC3 signing; manual key rollover (add/remove key file + reload); no automated KSK/ZSK schedule, no CDS/CDNSKEY |
| Secondary | forwarding UPDATE to the primary | missing | a secondary answers NOTIMP to UPDATE |
| Resolver | automated trust anchor updates (RFC 5011) | missing | built-in anchors (KSK-2017, KSK-2024) or a file; updates are manual |
| Resolver | Ed448 | missing | zones signed only with Ed448 validate as insecure |
| Resolver | coalescing of identical in-flight queries | done | client questions are coalesced per route (forwarder pool / recursion); internal resolver lookups are not |
| Resolver | separate cache for DNSSEC results | partial | validated answers use a separate cache key; the validator's zone key cache has a fixed 300 s TTL |
| Cache | persistent cache across restarts | missing | |
| Forwarder | conditional forwarding per record type | missing | per domain/suffix and per client only |
| Forwarder | DoT/DoH upstreams | done | persistent pooled DoT, multiplexed HTTP/2 DoH with HTTP/1.1 fallback |
| Policy | block list update schedule | partial | `easydns blocklists update` + systemd timer; no in-process scheduler |
| Policy | rules by record type | missing | blocking works by name and client, not by type |
| Policy | per-client/per-subnet policies | partial | exemptions (`exempt_clients`) and views for zones; no different block lists per subnet |
| Local data | hosts files (`/etc/hosts`, dnsmasq style) | done | A/AAAA/PTR from hosts-format files before zones and resolution, auto-reload on change; no DHCP-lease names – see [hosts.md](hosts.md) |
| Policy | RPZ | missing | conversion is described in [migration-from-bind.md](migration-from-bind.md) |
| Policy | response rate limiting (RRL) | partial | per client (/32, /56) + global with "slip"; no RRL per (qname, response) |
| Transports | DoH over HTTP/2 | done | server: HTTP/2 + HTTP/1.1 (ALPN), h2c behind a proxy |
| Transports | DoQ / DoH3 | missing | |
| Operations | memory control | partial | limits on cache entries, connections, in-flight queries and sizes; no hard RSS limit |
| Operations | hot reload of listeners / TLS settings / cache size | partial | need a restart, reported in `restart_required` (certificate files themselves are reloaded automatically) |
| Operations | hiding domain names in logs | partial | client IPs are anonymised; names in the query log are not masked (the query log is off by default) |
| Configuration | modular configuration (include) | done | `include: ["zones.d/*.yaml", "keys.d/*.conf"]` – zones, keys, ACLs, forward zones in separate files |
| API | token revocation/rotation | partial | via configuration change + reload; no endpoint; no JWT/mTLS |
| API | users with roles | partial | tokens with admin/read-only roles; no user accounts |
| API | path aliases | by design | only `/api/v1` |
| API | web panel | by design | out of scope for now |
| CLI | access over a UNIX socket | partial | HTTP API on loopback with a local control token; no UNIX socket |
| Tools | man pages and completions for the `e*` tools | partial | man page + completions only for `easydns`; the tools have `--help` |
| Tools | `ed`: `ixfr=SERIAL`, several queries per invocation, `+multiline` | missing | `+multiline` is accepted and ignored |
| Tools | full nslookup compatibility in `ens` | partial | the most common arguments and interactive commands |
| Tools | message translations (i18n) | missing | messages are English only |
| Packaging | DEB / RPM (RHEL) / RPM (SUSE) | done | amd64 packages on [repo.linuxiarz.pl](https://repo.linuxiarz.pl); no arm64 packages yet |

## Verification

| Area | What | Status |
|---|---|---|
| Tools | comparison with real `dig`/`host`/`nslookup` (`scripts/e2e.sh`) | untested; the `e*` tools are covered by their own integration tests |
| Interoperability | BIND as primary/secondary of EasyDNS | partial: zone data of a production BIND setup (10 zones, DDNS with `update-policy` and TSIG) compared record by record after migration; AXFR/IXFR/NOTIFY between BIND and EasyDNS not tested in both directions |
| Robustness | cargo-fuzz | untested: targets in `fuzz/` are not run in CI; the stable robustness test (30 000 packets) runs with every `cargo test` |
| Performance | 100k+ QPS, long-running test (leaks, tasks, descriptors) | partial: ~60k QPS measured for authoritative answers on 2 vCPU; no soak test; estimates vs BIND in [performance.md](performance.md) |
| Builds | CI, ARM64, musl | untested: workflow in `ci/github-actions-ci.yml`; packages are built for x86_64 glibc only |
| Containers | Docker image, compose | untested |
| Tools | `ewhois` (RDAP/WHOIS) | untested (needs the Internet) |
| Resolver | DNSSEC validation on the real Internet | untested: verified against a local signed root -> TLD -> zone chain, not with the real IANA anchors |
| Resolver | NSEC3 validation | partial: logic + RFC 5155 test vector unit-tested; no end-to-end test with an NSEC3 zone |
