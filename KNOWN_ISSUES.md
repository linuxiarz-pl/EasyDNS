# Known issues and limitations (0.1.16)

Items that are **not** implemented are listed explicitly; none of them is faked by a stub.

## Not implemented

- **Catalog zone properties** (`group`, `coo`) - producers do not write them, consumers
  ignore them; every member is provisioned with the consumer's template.
- **Memory of large zones** - about 10-30 % above BIND 9.18 (1 M records: 350 MB vs 311 MB;
  100 000 signed names: 220 MB vs 172 MB). The first signing of a large zone needs about
  20 % more memory than serving it (100 000 names: ~260 MB while signing).
- `update_policy` rule types for Kerberos/GSS identities (`krb5-*`, `ms-*`), `tcp-self`,
  `6to4-self`, `external` - reported as configuration errors.
- BIND `view` statements in included `named.conf` files - an error; translate views to
  `resolution.views` (docs/migration-from-bind.md).
- Conditional forwarding per record type.
- Kerberos (GSS-TSIG), keys in an HSM (PKCS #11), dnstap, views by country: not planned.
- API token management endpoints, JWT/mTLS, user accounts.

## Limitations

- A forwarded question that is not in the cache costs about 30 % more CPU time than in BIND 9.20, and on a full
  core answers that need more than the encoded-answer cache wait up to 23 ms (p99); see
  [docs/performance.md](docs/performance.md#measured-easydns-0115-package-with-pgo-vs-bind-920).
- ANAME targets are looked up by the server, so a CDN that answers by location sees the server and
  not the visitor. Targets with addresses that change at every query make a new zone version each time.
- NOTIFY is not sent over TLS, also for zones that are transferred over TLS.
- `scripts/test-interop.sh` has been run with BIND 9.20 only; its Knot DNS part is not verified.
- Zone files changed through the API/DDNS are rewritten in canonical form; comments and
  `$INCLUDE` structure of the original file are not preserved (a backup is advisable).
- `$INCLUDE` is only read from zone files on disk; zone text sent through the API must not
  contain it.
- The change history of a zone is its IXFR journal: at most `journal_size` versions. Changes
  made before 0.1.11 have no time. The per-zone query counters start at zero after a restart.
- `$INCLUDE`d files are parsed by the base parser only: DNSKEY/RRSIG/NSEC*/RFC 3597 records
  must be in the main zone file.
- Changes of listen addresses, TLS settings, API/metrics listen and cache size need a
  restart; a reload reports them in `restart_required` (panel shows the warning).
- A reload can keep the previous primary zone snapshot if an edited zone file has an invalid
  or stale SOA serial; `zone_errors` lists every rejected file.
- Signed zone source and signed-cache files use separate atomic writes; a power failure
  between these writes may leave an older source, which the startup cache validation must
  reject or re-sign.
- Remote block lists are fetched by the server only when `policy.update_interval` (or a
  per-list `update_interval`) is set; otherwise by `easydns blocklists update` and its timer.
- The persistent cache snapshot is ignored after an upgrade or a change of the routing
  configuration (by design: answers could otherwise come from the wrong route).
- DoQ/DoH3 do not accept 0-RTT data (replay protection); clients fall back to 1-RTT.
- IP-only dynamic updates (`update_acl` without keys) trust the UDP source address, which
  can be spoofed on networks without ingress filtering - keep such lists to single hosts.
- DoH behind a TLS-terminating proxy sees the proxy's address unless `tls.doh_trusted_proxies` lists it.
  The PROXY protocol is not supported, so DoT behind a proxy always has the address of the proxy.
- The automatic change of the DNSSEC algorithm has been tested with a simulated clock and local
  servers, not yet with a real registry.
- RPZ rules about name servers look at the servers the resolver is told by the zones, at most 16, and are
  skipped when finding them takes more than 3 s. Behind a forwarder they depend on its answers for NS.
- DNS64 has no `suffix`, and does not translate packets; a NAT64 gateway is needed.
- Going back to 0.1.14 needs `api-overlay.yaml` without `keys`, `negative_trust_anchors` and `zone_additions`.
- Rate limiting is per client prefix (IPv4 /32, IPv6 /56) and optionally global; response RRL
  (`rate_limit.responses`) is off by default.
- Query coalescing covers whole client questions; the resolver's internal lookups (NS addresses, DNSKEY/DS) are not de-duplicated.
- Multi-core throughput gains of SO_REUSEPORT, the sharded caches and the encoded-answer cache are estimated, not measured (only a 2-vCPU container was available); `scripts/bench-vs-bind.sh` was not run (no dnsperf/BIND in the development environment).
- Batched `recvmmsg`/`sendmmsg` showed no measurable gain at the low batch sizes the test generator produces; its benefit under real heavy load is expected, not measured.
- Query logging is asynchronous and retains the encoded-answer cache and authoritative fast path, but produces additional per-query CPU and storage load. Under overload its bounded queue drops events rather than delaying DNS replies.
- Load figures in docs/testing.md come from a 2-vCPU container and are indicative only.
- Packages are published for amd64 (repo.linuxiarz.pl); the Docker image, the CI workflow
  and musl builds are untested. `scripts/e2e.sh` (comparison with BIND tools)
  has not been run.
- The default `listen: ["0.0.0.0:53", "[::1]:53"]` fails with "Address already in use" while
  systemd-resolved's stub listens on `127.0.0.53:53` (or any other DNS server holds port 53);
  see docs/deployment.md ("Port 53 and systemd-resolved").
- A zone file is rewritten in EasyDNS's own canonical format after a dynamic update or an API
  change (absolute names, one record per line, comments not kept). The data is identical;
  keep the original if you rely on its layout or comments.
- Non-ASCII bytes in TXT data that are not valid UTF-8 are written as `\DDD` escapes and may be
  read back incorrectly by the zone parser (values above 127); valid UTF-8 is written as is.
- Features new in 0.1.3 (DoQ/DoH3, RPZ feeds, catalog zones, UPDATE forwarding, automated
  KSK rollover with a real registry) are tested on loopback only.
- Full list of missing and partial features: docs/spec-gaps.md.
