# Known issues and limitations (0.1.0)

Items that are **not** implemented are listed explicitly; none of them is faked by a stub.

## Not implemented
- **Web panel** – out of scope for the first versions (spec §15); the REST API covers all operations.
- **DNS-over-QUIC / DNS-over-HTTP/3** – the listener architecture (one task per transport
  feeding `handler::handle`) is ready, the transports are not implemented.
- **NSEC3 signing** – the signer produces an NSEC chain. NSEC3 *validation* is implemented.
- **DNAME** – not supported by the zone parser or the resolver's chain following.
- **RFC 5011 automated trust-anchor rollover** – anchors are built in (IANA KSK-2017 and
  KSK-2024) or loaded from `recursion.trust_anchors`; updating is manual.
- **Ed448** DNSSEC algorithm – zones signed only with Ed448 validate as *insecure*.
- **Persistent cache across restarts** (optional in the spec) – not implemented.
- **`$GENERATE`** in zone files, **RPZ** – see docs/migration-from-bind.md.
- `update_policy` rule types for Kerberos/GSS identities (`krb5-*`, `ms-*`), `tcp-self`,
  `6to4-self`, `external` – reported as configuration errors.
- BIND `zone { … }` statements cannot be included directly (BIND **key** files can);
  zone definitions are translated to YAML (docs/primary.md has a worked example).
- Upstream certificate pinning (SPKI hashes) for DoT/DoH – only CA-based verification.
- **Internationalised messages** – messages and documentation are English only; there is no translation catalogue.

## Limitations
- Zone files changed through the API/DDNS are rewritten in canonical form; comments and
  `$INCLUDE` structure of the original file are not preserved (a backup is advisable).
- `$INCLUDE`d files are parsed by the base parser only: DNSKEY/RRSIG/NSEC*/RFC 3597 records
  must be in the main zone file.
- Views select which zones a client sees; recursion/forwarding policy is global (plus
  per-forward-rule client ACLs), not per view.
- Changes of listen addresses, TLS settings, API/metrics listen and cache size need a
  restart; a reload reports them in `restart_required` instead of silently ignoring them.
- Remote block lists are downloaded by `easydns blocklists update` (schedule it with the
  provided systemd timer); the server never fetches URLs itself.
- IP-only dynamic updates (`update_acl` without keys) trust the UDP source address, which
  can be spoofed on networks without ingress filtering – keep such lists to single hosts.
- DoH behind a TLS-terminating proxy sees the proxy's address (no `X-Forwarded-For`/PROXY
  protocol support), so ACLs and rate limits apply to the proxy.
- Rate limiting is per client prefix (IPv4 /32, IPv6 /56) and optionally global; response-based RRL
  (per qname/response) is not implemented.
- Query coalescing covers whole client questions; the resolver's internal lookups (NS addresses, DNSKEY/DS) are not de-duplicated.
- Multi-core throughput gains of SO_REUSEPORT, the sharded caches and the encoded-answer cache are estimated, not measured (only a 2-vCPU container was available); `scripts/bench-vs-bind.sh` was not run (no dnsperf/BIND in the development environment).
- Batched `recvmmsg`/`sendmmsg` showed no measurable gain at the low batch sizes the test generator produces; its benefit under real heavy load is expected, not measured.
- With `logging.query_log: true` the encoded-answer cache is bypassed (every query is logged), so query logging costs the full per-query path.
- Load figures in docs/testing.md come from a 2-vCPU container and are indicative only.
- Packages are published for amd64 only (repo.linuxiarz.pl); the Docker image, the CI workflow
  and ARM64/musl/macOS/Windows builds are untested. `scripts/e2e.sh` (comparison with BIND tools)
  has not been run.
- The default `listen: ["0.0.0.0:53", "[::1]:53"]` fails with "Address already in use" while
  systemd-resolved's stub listens on `127.0.0.53:53` (or any other DNS server holds port 53);
  see docs/deployment.md ("Port 53 and systemd-resolved").
- A zone file is rewritten in EasyDNS's own canonical format after a dynamic update or an API
  change (absolute names, one record per line, comments not kept). The data is identical;
  keep the original if you rely on its layout or comments.
- Non-ASCII bytes in TXT data that are not valid UTF-8 are written as `\DDD` escapes and may be
  read back incorrectly by the zone parser (values above 127); valid UTF-8 is written as is.
- Full list of missing and partial features: docs/spec-gaps.md.
