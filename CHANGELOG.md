# Changelog

## [0.1.17] - UDP on all cores and much less memory

### Changed

- Zones need less memory: a name with all its records is one block of memory now. A zone of 1 000 000 names takes about a
  fifth of what it took in 0.1.16, a large signed zone less than half. Loading leaves no unused memory behind,
  after a reload either, and large zones answer a little faster.
- The caches of the resolver need about a third less: answers and their keys are kept in wire form.
- The files on disk, also the cache snapshot (`cache.persist`), stay the same.

### Fixed

- On a server with several cores two UDP receive loops could share one core while another had nothing to do. This was
  decided anew at every start and halved the number of queries that a server with two cores could answer; it happened
  at about every third start in a test. Older versions have it too (seen with 0.1.15 and 0.1.16). Every UDP socket has
  a thread of its own now. Nothing changes for a server with one core or little load.

### Documentation

- Measurements on a server with an AMD EPYC processor and Debian 13, on one and several cores, in
  [docs/performance.md](docs/performance.md).

## [0.1.16] - Faster zones, resolver and block lists

The answers stay the same; the measurements are in [docs/performance.md](docs/performance.md).

### Changed

- Answers from own zones are copied straight from the zone, also signed answers, answers from wildcards and NXDOMAIN
  with NSEC3. They no longer pass through the encoded-answer cache, so they need no memory there, and queries for
  names that do not exist cost as little as others. CNAME, DNAME, delegations and NXDOMAIN with NSEC take the former way.
  Query logs therefore show `"cached":false` for most zone answers.
- The zone that answers a name is found by its name and not by comparing it with every zone.
- Large zones need less memory: names are kept in wire form, and the NSEC3 chain as a sorted list of hashes.
- The list of the most frequent queries begins to sample at once when a load starts and not second by second.
- The UDP listener runs a query itself until it has to wait. Answers from the record cache, zones and block
  lists leave together in one system call; before, each needed a task and a system call of its own. On a full core
  they no longer wait behind the answers from the encoded-answer cache.
- Forwarded queries need fewer system calls, and the memory for a query that waits falls from 26 KB to 7 KB.
- Block and allow lists are looked up once per label of the name and without memory allocations.
- `cache.answer_entries` is 100 000 by default (20 000 before). The memory is taken only as the cache fills.
- Once the encoded-answer cache is one eighth full it takes a new answer when its query comes for the second time.
  Names that are asked only once (random names, scans) need no memory and no longer push out the popular ones.
- Counting a query for the metrics and looking it up in the encoded-answer cache cost less.
- A UDP answer from an upstream or name server that is larger than the size EasyDNS offered (at least 4096 bytes)
  is asked for again over TCP.

### Fixed

- The signature of the SOA record in a negative answer had the TTL of the zone's SOA and not that of the SOA
  in the answer (RFC 4034 section 3).

### Upgrading

No change of the configuration is needed. If `logging.zone_query.include` treats `allowed` and `cached` differently, note
that repeated queries to a zone now count as `allowed`; see [docs/query-logging.md](docs/query-logging.md).

## [0.1.15] - DNSSEC and TSIG keys in the API, DNS64, DNSSEC exceptions

### Added

- **Automatic change of the DNSSEC algorithm** (RFC 6781 section 4.1.4) with `dnssec.algorithm_rollover: true`.
  See [docs/dnssec.md](docs/dnssec.md#changing-the-algorithm).
- **Negative trust anchors** (RFC 7646): domains whose DNSSEC is not checked, in the file
  (`recursion.negative_trust_anchors`) or with an end through `easydns dnssec nta` and the API.
  See [docs/dnssec.md](docs/dnssec.md#negative-trust-anchors-domains-that-are-not-checked).
- **DNS64** (RFC 6147, RFC 6052) for clients with only IPv6: `dns64`. See [docs/dns64.md](docs/dns64.md).
- **RPZ rules about name servers**, `rpz-nsdname` and `rpz-nsip`. See [docs/policy.md](docs/policy.md).
- **Real client address for DoH behind a reverse proxy**: `tls.doh_trusted_proxies`, `tls.doh_client_header`.
  See [docs/secure-dns.md](docs/secure-dns.md#clients-behind-a-reverse-proxy).
- API: **TSIG keys** (`/keys`), **update rules** (`/zones/{zone}/update-rules`) and **DNSSEC of a zone**
  (`/zones/{zone}/dnssec`), also for zones that are defined in a file; `/dnssec/negative-trust-anchors`.
  See [docs/api.md](docs/api.md).
- CLI: `easydns keys list|create|rotate|delete`, `easydns dnssec nta list|add|remove`.

### Fixed

- An automatic key rollover made the successor with the configured algorithm even if the old key had
  another one. The successor now keeps the algorithm of the key it replaces.
- A TSIG key whose secret was changed under the same name was used with the old secret by zones
  until a restart; a reload is enough now.
- Switching DNSSEC of a zone off, or on, could publish other data under an old serial. The serial goes on now,
  and secondaries get the difference by IXFR.

### Upgrading

No change of the configuration is needed; all new functions are off until they are set. RPZ zones that
already contain `rpz-nsdname` or `rpz-nsip` rules, which were ignored so far, begin to apply them. `check-config` warns when
DoH runs behind a proxy without `tls.doh_trusted_proxies`. Before going back to 0.1.14 remove the new
settings, and `keys`, `negative_trust_anchors` and `zone_additions` from `<data_dir>/api-overlay.yaml`.

## [0.1.14] - ANAME, DNS Cookies, Extended DNS Errors, transfers over TLS

### Added

- **ANAME/ALIAS records**: a name, usually the zone apex, with the addresses of another name. Published
  as A and AAAA, so clients and secondaries need no support; looked up again as the TTL of the target
  runs out; the last addresses stay when a lookup fails. `alias.resolvers`, `aliases` in
  `GET /zones/{zone}`, `alias_refresh` in the history, `alias-unresolved` in the zone check.
  See [docs/aname.md](docs/aname.md).
- **DNS Cookies** (RFC 7873, RFC 9018) as server and as client, on by default. A client with a valid
  cookie is exempt from response rate limiting. Servers behind one address can share a secret, also
  with BIND. `server.cookies`, three metrics, `cookies` in `GET /stats`.
  See [docs/dns-cookies.md](docs/dns-cookies.md).
- **Extended DNS Errors** (RFC 8914), on by default: the reason of SERVFAIL, REFUSED and blocked
  answers. `server.extended_errors`, `ede` in `GET /query`. See [docs/extended-errors.md](docs/extended-errors.md).
- **Zone transfers over TLS** (RFC 9103) in both directions: `transfer.tls` on a secondary (CA or
  pinned key), `transfer_require_tls` for zones that must not leave over plain TCP. Both can be set with
  `PUT /zones/{zone}/settings`. See [variant 11](docs/zone-transfer-variants.md).
- **HMAC-MD5** for single TSIG keys with `allow_md5: true`, for clients that know nothing else, such as
  RouterOS `/tool dns-update`. Off by default. See [docs/primary.md](docs/primary.md).
- `ed`: `+cookie`, `+tls`, `+tls-hostname=`, `+tls-ca=`; Extended DNS Errors are printed.
- `scripts/test-interop.sh` exchanges zones with BIND and Knot DNS.

### Upgrading

No change of the configuration is needed. Cookies and Extended DNS Errors are active after the
upgrade; `server: { cookies: { enabled: false }, extended_errors: false }` turns them off. Before going
back to 0.1.13 remove the new settings and ANAME records: 0.1.13 does not know the settings and
publishes ANAME records without addresses.

## [0.1.13] - Answers in capital letters, fewer false alarms in the zone check

### Fixed

- The resolver compared some names with regard to case. It took an answer such as `EU.ORG. NS` for an
  empty one, and the empty answer was cached. The same comparison is corrected in DNSSEC validation,
  zone transfers, catalog zones and RPZ.
- `GET /zones/{zone}/check` said that a signed zone has no DS record in the parent zone although it
  does. It asks the servers of the parent zone now instead of this server's own resolution, which
  answers for the zone itself.
- On a machine without IPv6 it called the IPv6 addresses of name servers dead. Such an address has
  the state `unreachable` now and is not a finding.

## [0.1.12] - Watching, checking and changing many zones

### Added

- `GET /stats/top`: most asked names, most active clients, blocked and failing names of the last hour.
  Kept in memory only; clients are truncated to their network unless the resolver query log is set to
  keep full addresses. `logging.top_queries: false` turns it off.
- `GET /zones/{zone}/check`: mistakes in a zone, the serial on each of its name servers, and whether
  NS and DS in the parent zone match.
- `GET /records/search` finds records in all zones; `POST /records/replace` puts a new address or host
  name in place of an old one in all primary zones, with a preview. Each zone gets one new version,
  so `restore` can undo it.
- `POST /policies/pause` does not apply block lists for some minutes; `DELETE` ends the pause early.

## [0.1.11] - Security audit, zone history and batch changes

### Security

- DNSSEC validation decided which zone signs an answer from the answer itself. A forged response
  naming an unsigned zone as signer (or as owner of the SOA) was accepted as "insecure" for names of
  a signed zone. The signing zone now comes from the chain of trust built from the anchor down.
- NSEC/NSEC3 records of a parent zone no longer deny names below a delegation or DNAME. With
  aggressive use of NSEC (RFC 8198) one query for a missing neighbour could make an existing
  delegated domain resolve to NXDOMAIN.
- At most 8 signature checks per RRset (KeyTrap, CVE-2023-50387); a "bogus" result is kept for 30 s
  only.
- `$INCLUDE` in zone text sent through the API is refused. It let an API administrator read files
  accessible to the service.
- A TCP or DoT client that never reads its answers is disconnected after `tcp_idle_timeout`; it could
  hold a connection slot for ever.
- Dynamic updates check their prerequisites against the version they change (RFC 2136 section 3.7);
  two concurrent clients could both claim a name.

### Fixed

- Names in MX, NS, SRV, PTR, NAPTR, SVCB and HTTPS data given to the API without a final dot belong
  to the zone. They were served as they were and changed their meaning at the next restart.
- TXT data in the API is written as in a zone file, in quotes. It was returned without them, and text
  without quotes was split at spaces, so reading and saving `v=spf1 mx -all` published
  `v=spf1mx-all`. Text without quotes is now one string. HTTPS and SVCB data lost a trailing comma.
- DS queries are answered from the parent zone when the server hosts parent and child.
- Empty non-terminals, wildcards without the requested type and wildcard CNAMEs leaving the zone
  validate, and carry the proofs other validators need.
- With a configuration given as a bare file name (`-c config.yaml`), changes to zones in the same
  directory could not be saved.
- An up-to-date IXFR client asking over UDP gets its answer.
- Reloads from the API, SIGHUP and catalog zones run one at a time; list refresh jobs too.
- `GET /audit` reads the end of the log instead of the whole file; `GET /query` refuses an unknown
  record type instead of asking for A; blocklist URLs with spaces or control characters are refused.

### Added

- `POST /zones/{zone}/records/batch`: many record changes as one version of the zone.
- `GET /zones/{zone}/history` and `POST /zones/{zone}/restore`: what changed and when, and the way
  back.
- `GET /stats`: record types, transports, all response codes, answer cache, DNSSEC results,
  upstream errors and latency, transfers, NOTIFY, updates, rate limiting, memory.
- Queries per zone in `GET /zones` and as the metric `dns_zone_queries_total`.
- The OpenAPI description lists the filtering and query log routes.

## [0.1.10] - FreeBSD build fix

### Fixed

- Fix building `dns-server` on FreeBSD and other non-Linux targets: `quinn`, `h3`, `h3-quinn`,
  `http` and `ring` were declared under the Linux-only dependency table in
  `crates/dns-server/Cargo.toml`, although DoQ, DoH3 and shared code use them on every platform.
  They are regular dependencies again; only `nix` (batched `recvmmsg`/`sendmmsg`) stays Linux-only.

## [0.1.9] - DNS protection and managed query logging

- Scope encoded-answer cache invalidation to each server's zones rather than the process-global zone counter. Concurrent servers and integration tests no longer flush each other's packet-cache entries; zone reload and expiration still invalidate their own entries.
- Add independent authoritative-zone query logging (`logging.zone_query`) with separate category selection, JSONL/text file, API/CLI controls, pagination, status and logrotate reopen. Always route zone and resolver events to separate streams; the former `logging.query` field is now `logging.resolver_query`. Include zone responses from UDP fastpath, slow path and packet cache; reject identical live log paths.
- QPS-focused no-op default (same version): `logging.resolver_query.enabled=false` and all `include` category defaults off. `enabled=true` with no categories now runs no writer/formatter threads, never opens a query log file and allocates no queue shards until explicitly selected. Fast-path authoritative/cache checks are specialized to bypass string classification and sampling for idle or excluded traffic. Live enable/disable and explicit per-stream categories are supported. `status.active` distinguishes a requested idle state from an actually running writer. The old `query` and `query_log` keys are not accepted in the 0.1.9 schema.

- Fix the blocklist scheduler integration regression: `format: auto` now accepts standalone domain lines alongside sinkhole hosts entries, without accepting non-sinkhole IP mappings. Cover parsing, scheduler activation and retention of the last good policy after a rejected download; include the stored download error in test failures.
- Fix API overlay reload returning HTTP 422 when an unset optional policy update interval was serialized as YAML `null`. Preserve compatibility with previously written overlays; add YAML/JSON and REST regression coverage.
- Add stable-ID blocklist source CRUD, per-source formats, category/tags and remote refresh jobs with validation and last-known-good retention.
- Support DNS domain-list, sink-address hosts, and a documented DNS-only AdGuard subset (exceptions, unsupported-rule counters, IDNA, duplicates).
- Add runtime global filtering on/off and per-client profiles with stable source references; extend REST API and CLI control surface.
- Add independent bounded query-log JSONL/text writer with privacy masking, filters and rotation-aware tail API, runtime enable/disable, queue counters and reopen. Preserve packet-cache/authoritative fast paths.
- Route audit, query and application diagnostics separately; package `/var/log/easydns`, ownership, hardened systemd writes and `/etc/logrotate.d/easydns`.
- Add new Rust parser/policy/logger unit tests and updated integration documentation.
- **Release verification:** Rust toolchain is required to compile and run the new Rust tests in CI; packaging and production deployment require the target builder.

## [0.1.8] - Operational diagnostics and safe state handling

### Fixed

- Carry forward the 0.1.7 DNSSEC key-generation ownership fix: root-run `dnssec keygen`
  repairs root-owned directories below a service-owned ancestor, makes key files private,
  and the zone signer reports the actual directory/listing/metadata error on load/reload.
- Log unexpected failures of REST API, metrics and control-socket serving tasks, plus
  control-socket cleanup; include listening address or socket path and OS error.
- Report audit-log directory creation, serialization, opening and writing errors; warn
  about corrupt JSON lines and distinguish a missing log from a read failure.
- Distinguish missing, unreadable and malformed blocklist state; report save failures,
  and reject use of an explicitly configured update CA file that cannot be read.
- Refuse to silently reset unreadable/corrupt RFC 5011 state and DNSSEC key rollover
  timelines. Initial runtime build rejects those states with a path-specific error;
  the RFC 5011 maintenance worker logs the error and retains active anchors.
- Distinguish missing from corrupt secondary freshness metadata and IXFR journal
  contents. Persisted journal clear and encoding failures are now reported.
- Report catalog membership/producer read and parse failures. Reject unreadable or
  corrupt catalog membership instead of treating it as an empty catalog.
- Report API overlay serialization/persistence errors and failed rollbacks; return
  HTTP 500 for a failed rollback or an unreadable overlay in zone/upstream views.
  Report inability to archive deleted zone files or clean up failed creations.
- Report cache snapshot task panics, snapshot permission errors, TLS listener accept
  failures and failed server task shutdown. Failed directory fsync in atomic writes
  is no longer treated as a successful durable write on Unix.
- CLI now reports failed blocklist reload, DNSSEC key directory reads, key timing
  parse errors, backup listing errors and failed restore reloads.

## [0.1.7] - Data durability and API consistency

### Fixed

- REST record create/update/delete now compares the expected zone serial while holding the same write lock as the durable commit, rejecting racing stale writes with HTTP 412.
- Signing or writing a DNSSEC signed-zone snapshot must succeed before the new primary source file is persisted or the live zone changes. Signed-cache I/O failures are no longer logged and ignored.
- Secondary AXFR/IXFR commits the snapshot and freshness metadata before publishing a transferred zone or reporting success; failed persistence is logged as a failed transfer and retried. Freshness metadata is ignored on restart when its serial differs from the snapshot.
- Configuration reload reports rejected primary file changes in `zone_errors` rather than silently presenting an unqualified success; the previous served snapshot remains active.
- File-owned ACL and split-horizon view names are always protected from shadowed API overlay writes, even when a stale overlay contains colliding names; API returns HTTP 409. Policy listing distinguishes shadowed from editable overlay names.

## [0.1.6] - API gap closure

### Added

- REST provisioning for Secondary zones, plus API-owned zone settings for transfer ACL, NOTIFY, primaries, allowed NOTIFY clients, view membership and named TSIG refs.
- Zone snapshot export and GET-by-record ID, with existing ETag protection on record writes.
- Edit/delete of API-owned upstreams and individual block rules using opaque IDs; lists report API ownership.
- API-overlay-backed named ACL and split-horizon view CRUD, full DNS rate-limit override/reset; file-defined resources stay protected.
- Serialized overlay mutations, validation/hot reload, rollback and audit entries; generated files are archived on API-owned Primary zone deletion. Extended API integration tests and documentation.
- Additional fixes in the same **0.1.6** version: Secondary transfer client settings including separate outbound TSIG, Primary IXFR journal size and authenticated RFC 2136 update ACL/key references.
- `GET /api/v1/config/check` for read-only configuration preflight; `settings_etag` and optional `If-Match` protection for concurrent zone settings changes.
- Propagate overlay I/O/encoding errors instead of treating them as empty configuration, avoiding accidental loss of API-owned resources. Added Rust regression tests (require Cargo to run).
- Fix `PUT /api/v1/zones/{zone}` full-zone replacement: persist changes to SOA fields (including TTL and refresh/retry/expire/minimum), persist canonical source atomically, distinguish unchanged content from a saved edit, and check the zone ETag under the write lock. Honor explicitly newer SOA serials; bump automatically when the submitted serial is unchanged. For signed primaries, `GET /file` now returns editable unsigned source and replacement re-signs automatically. Invalid data returns 422, stale ETags 412, storage failures 500; editor source limited to 8 MiB. Add regression tests for SOA-only edits, reload persistence, stale edits and DNSSEC-signed replacements (require Cargo to run).

### Scope

- No cluster/quorum support, raw config-file editing, secret material management, or DNSSEC key lifecycle in this release.
- Rust compilation and integration tests must be run in an environment with Rust 1.88+ (the artifact environment did not contain Cargo).

## [0.1.5] - DNSSEC correctness

### Fixed

- **Wildcard RRSIG Labels (RFC 4034 section 3.1.3):** avoid subtracting the
  wildcard label a second time; this affected CNAME, NSEC and any other wildcard
  RRset, including ECDSA P-256 (algorithm 13). `*.h.zone` now uses Labels =
  number of labels in `h.zone`.
- **Denial-of-existence delegation boundaries:** ignore data below a zone cut
  (including wildcard owners); resolve delegation referrals by walking real
  ancestor names (including literal wildcard QNAMEs); build parent-side
  NSEC/NSEC3 bitmaps only from NS and optional DS at delegation owner names. Preserve ordinary NSEC
  treatment of empty non-terminals (no synthetic NSEC RR at an ENT).
- **Old signed-zone cache:** cache-format marker forces re-signing old 0.1.4
  signatures on restart, with a higher SOA serial when an old signed file is
  available. Keys and the default DNSSEC algorithm remain unchanged.
- **Large RRsets:** prevent binary RDATA corruption during duplicate removal
  for >64 A/AAAA/TXT records; domain-name-containing types continue using
  case-insensitive semantic comparisons.
- **RFC 2136 updates:** TXT value comparisons are case-sensitive; value-dependent
  prerequisites use set semantics; ANY/ANY removes uncommon RR types (e.g.
  TLSA); case-only differences in domain-name RDATA do not block deletions.

## [0.1.4]

Beta. Local administration without a port or token, and the memory/load-time gap to BIND
measured in 0.1.3. Configuration files of 0.1.3 load unchanged.

### Upgrading from 0.1.3

- The CLI now talks to the server over `<data_dir>/control.sock` (created at start, mode
  0660). Nothing to configure; root and members of the `easydns` group can use it, as they
  could read `control.token` before. A 0.1.4 CLI against a 0.1.3 server falls back to the TCP
  API and the token as before.
- Owner names of records are stored in lowercase: AXFR output, zone files rewritten after an
  API/DDNS change and owner names in answers (other than the query name, which keeps the case
  of the question) are lowercase. DNS names are case-insensitive; DNSSEC signatures are not
  affected (they are computed over the canonical lowercase form anyway).

### Added

- **Control socket** (`api.socket`, default `control.sock` in `data_dir`): the REST API over a
  UNIX socket. No token - the socket's file permissions decide - and callers act as admin;
  the audit log records their UID and PID (`unix:uid=0,pid=4711`). The `easydns` CLI uses it
  automatically (no port needed); `curl --unix-socket` works too.
- `api.tcp` (default `true`): `false` serves the API only on the control socket - no TCP
  port at all, and no `control.token` file is created.
- `Zone::from_file` / `ZoneBuilder`: zones are built record by record from the parser.
- `scripts/bench-scenarios.sh`: also used for the 0.1.4 measurements.
- **Example configurations** in `config/examples/` with a guide in `docs/examples.md`: signed
  zone (NSEC3, automated rollover, CDS, CAA/TLSA/SSHFP), IPv4 reverse zones with
  `$GENERATE` and RFC 2317 classless delegation, IPv6 reverse zones (`ip6.arpa`, nibbles,
  /56 delegation), catalog zones with TSIG, split horizon, filtering resolver (RPZ, block
  lists, per-subnet rules, RRL), encrypted DNS (DoT/DoQ/DoH/DoH3, pinning), DDNS for ACME and
  DHCP, hidden primary with BIND secondaries, small office.
- `scripts/check-examples.sh`: checks every example with `easydns check-config` and
  `ezone check`.
- RFC 2317 zone and owner names with a slash (`64/26.113.0.203.in-addr.arpa`), as BIND
  accepts them.
- `update_policy`: record type `DHCID` (RFC 4701, written by ISC Kea/dhcpd DDNS) and the
  RFC 3597 form `TYPE<n>`.

### Changed

- SOA records are read by the fast zone file path too; the generic parser is only used for
  the record types the fast path does not handle.
- Documentation, configuration files and messages use plain ASCII punctuation (`-`, `->`,
  `...`, `x`, `us`) instead of typographic characters, so Gitea/GitHub no longer flag
  "ambiguous Unicode characters"; the web panel templates use HTML entities.
- **Compact zone storage**: RRsets are kept in wire format (TTL + RDATA, uncompressed names)
  per owner instead of `Record` objects; records are rebuilt only for the RRsets an answer
  needs. Measured on the same machine as 0.1.3 (one core):
  - two 10 000-record zones (one signed): 141-153 MB -> 65-77 MB (BIND 9.18: 52-53 MB);
  - 1 000 000-record zone: load 10 s -> 1.6 s, memory 1.35-1.6 GB -> 350 MB (BIND: 1.1-2.6 s,
    311 MB);
  - 100 000 names signed with NSEC3, restart with the persisted signed zone: 4.9 s -> 2.4 s,
    545 MB -> 220 MB (BIND with the zone pre-signed: 2.0 s, 172 MB);
  - query throughput unchanged or better (authoritative mix 324 k QPS, BIND 213 k).
- Zone file parsing: common types (A, AAAA, NS, CNAME, PTR, MX, SRV, plain TXT) are read
  directly instead of through the generic parser (same records - checked by a differential
  test), lines are tokenised lazily and records are passed on one at a time.
- `easydns run` parses each zone file once (it was parsed a second time for the start-up
  check); zone lint warnings are logged after start-up, in the background.
- Signing keeps one copy of the zone instead of three while it runs; comparing two versions
  of a zone (`diff`) skips identical RRsets without decoding them; changing only the SOA
  serial no longer rebuilds the zone; the hourly re-signing check scans the zone without
  copying it.

## [0.1.3]

Beta. Every item of the 0.1.2 roadmap except the API work and the multi-core benchmark.
Configuration files of 0.1.2 load unchanged; see *Upgrading from 0.1.2* for the defaults
that change behaviour.

### Upgrading

- `recursion.rfc5011: true` (new, default on): a validating resolver keeps its trust anchors in
  `<data_dir>/managed-keys.json` and refreshes them from the root zone. Set `false` to keep the
  anchors strictly static as before.
- `recursion.aggressive_nsec: true` (new, default on): validated NSEC/NSEC3 records answer
  questions inside proven gaps without upstream queries (RFC 8198). Only active together with
  `dnssec_validation: true`.
- `dnssec.publish_cds: true` (new, default on): signed zones publish CDS/CDNSKEY for the KSK.
  Registries that scan CDS (e.g. .ch, .cz, .se) may then update the DS automatically. Set
  `false` if the DS must only ever be changed by hand.
- Automated key rollover is **off** unless `zsk_lifetime` / `ksk_lifetime` are set; existing
  keys are adopted as they are.
- Persistent cache, the block list scheduler, RPZ, response RRL, DoQ/DoH3, catalog zones and
  UPDATE forwarding are all off until configured.
- `easydns blocklists update` + the systemd timer keep working; with `policy.update_interval`
  set the timer can be disabled.

### Added

- **DNS over QUIC** (RFC 9250) and **DNS over HTTP/3**, server and client: `tls.doq_listen`, `tls.doh3_listen` (same certificate as DoT/DoH, reloaded on change); upstreams `quic://ip#name` and `h3://ip/dns-query#name` keep one QUIC connection and open a stream per query. DoH over HTTP/1.1/2 advertises HTTP/3 with `Alt-Svc`. 0-RTT is off; DoQ queries with a non-zero message ID close the connection with `DOQ_PROTOCOL_ERROR`. Metrics: `dns_queries_total{transport="doq"|"doh3"}`.
- **Upstream certificate pinning**: `tls://ip#name;pin-sha256=BASE64` (repeatable; also for `https://`, `quic://`, `h3://`). The certificate must pass the CA check *and* a key in its chain must match a pin.
- `edot --quic`, `edoh --http3`, `--pin` for both.
- **Persistent cache** (`cache.persist`, `cache.persist_interval`): resolver/forwarder answers are written to `<data_dir>/cache.snapshot` periodically and at shutdown, and loaded at start with the downtime subtracted from the TTLs. Used only by the same version and routing configuration.
- **Built-in block list scheduler** (`policy.update_interval`, per list `update_interval`, `policy.update_ca_file`): conditional downloads (ETag / Last-Modified), implausible downloads (HTML, empty, binary) keep the previous copy, changed lists apply without a reload. `easydns blocklists status`, `blocklists update --force`; per-list state in `GET /api/v1/blocklists`.
- **NSEC3 signing** (RFC 5155, parameters per RFC 9276): `dnssec.denial: nsec3`, `nsec3_iterations`, `nsec3_salt`, `nsec3_opt_out`; the server answers with closest-encloser, next-closer and opt-out proofs (verified in tests by the resolver's own NSEC3 validator).
- **Automated DNSSEC key rollover**: `dnssec.zsk_lifetime` (pre-publication), `dnssec.ksk_lifetime` (double-KSK, also for CSKs), `propagation_delay`, `parent_ds_ttl`, `split_keys`; per-key timelines in `<zone>.<tag>.<role>.state`; old KSKs are removed only after the new DS is seen at `parental_agents` or confirmed with `easydns dnssec ds-seen`. Key states in `GET /api/v1/zones/{zone}` (`dnssec`).
- **CDS/CDNSKEY** (RFC 7344) for the KSK the parent should trust (`dnssec.publish_cds`, default on).
- **RFC 5011** automated trust anchor updates in the resolver (`recursion.rfc5011`, default on; `<data_dir>/managed-keys.json`).
- **DNAME** (RFC 6672): zone files, API/AXFR, authoritative answers with a synthesised CNAME (YXDOMAIN when the result is too long), resolver chain following, DNSSEC validation of synthesised CNAMEs through the signed DNAME.
- **`$GENERATE`** in zone files (BIND syntax incl. `${offset,width,base}` with `d o x X n N`; at most 65 536 records per directive).
- **Ed448** (algorithm 16, RFC 8080): validation in the resolver and zone signing (`dnssec.algorithm: ed448`).
- Zone files: CDS and CDNSKEY records are read back (needed for persisted signed zones).
- **Response policy zones (RPZ)** (`policy.rpz`): QNAME and wildcard, client-IP and response-IP triggers; NXDOMAIN, NODATA, PASSTHRU, DROP, TCP-only and local-data actions; per-zone overrides; zones from files or feeds (AXFR/IXFR) applied within seconds. Guide: `docs/policy.md`.
- **Per-subnet and per-record-type policies**: `policy.client_policies` (lists, blocked types, action, exempt per client group), `policy.block_types`, per-list `types`, block action `nodata`.
- **Response rate limiting** (`rate_limit.responses`, BIND-style RRL with slip, per response class and client prefix; also on cached answers).
- **UPDATE forwarding** on secondaries (`allow_update_forwarding` per zone): UPDATE messages are relayed unchanged (TSIG included) to the primaries over TCP; the secondary needs no update key and refreshes the zone right after a successful update.
- **BIND `named.conf` includes**: `zone`, `acl`, `key`, `masters`/`primaries`, `include` and `options { directory }` statements are read directly (`include: [named.conf.local]`); untranslated options are reported by `check-config`, unsafe constructs (negated ACL elements, views) are errors.
- **Per-view resolution policy**: `resolution.views[]` can set `recursion` (allow/refuse for the view, overriding `recursion.allowed_clients`), `resolution` (default route), `upstreams` (own forwarders) and `forward_zones` (own conditional forwarding).
- **Catalog zones** (RFC 9432, schema version 2): `catalog: producer` generates a catalog from the primaries with `catalog_member`; `catalog: consumer` turns the members into secondary zones, added and removed without a restart.
- **`easydns backup create | verify | restore | list`**: tar.gz archive with a SHA-256 manifest of the configuration and data directories (keys optional); restore validates paths, checksums and the configuration, saves the current state first and reloads the server.
- **Fast path for authoritative UDP queries**: plain questions (one question, class IN, at most an OPT record, no TSIG) are read straight from the wire and the answer is written straight into the output buffer, without building `Message` objects; CNAMEs leaving the zone, referrals, truncation, EDNS versions > 0, hosts files and query logging take the full path. Server CPU per query on a cache miss: ~17 us -> ~9-10 us (2-vCPU container), close to the encoded-answer cache (~8 us). Answers are byte-identical to the full path (test `fast_path_matches_full_path`).
- **Large zones**: zone files are parsed in chunks of 20 000 lines and records are de-duplicated per RRset instead of per zone; a 1 000 000-record zone loads in ~14 s instead of ~20 s and the parser's peak memory halves (1.15 GB -> 0.61 GB). Test `bigzone` (ignored by default; `cargo test -- --ignored`).
- **Aggressive use of the DNSSEC-validated cache** (RFC 8198, `recursion.aggressive_nsec`): NXDOMAIN and NODATA answers synthesised from validated NSEC/NSEC3 records (bounded: 10 000 zones x 2 000 records; never from opt-out NSEC3 or for DS). Metric `dns_resolver_aggressive_answers_total`.
- Metrics `dns_rrl_dropped_total`, `dns_rrl_slipped_total`.
- `easydns-web/`: mockup of the web panel as a separate Go project (standard library only, talks to the REST API, strict CSP and CSRF protection). Not built or packaged with EasyDNS.

### Changed

- `edoh` / `edot`: `--http3`, `--quic` and `--pin`; `ednssec` and `etrace` never answer from aggressive NSEC data, so they always show the real chain.
- Packaging examples and Docker build default to `VERSION=0.1.3`.

### Fixed

- `dns_recursion_queries_sent_total` was always 0; it now reports the resolver's counter.
- Validating resolver: a DNAME (or CNAME) chain ending in NXDOMAIN or NODATA in a signed zone was SERVFAIL - the denial proof was checked for the query name instead of the chain target. Found against a BIND-signed NSEC3 zone.
- `listen: x:0` (tests): when the UDP port number was taken for TCP by another process, start-up failed with "Address already in use"; another port is tried now.
- `rust-version` is 1.88, the version the dependencies already required.

### Tested

- Interoperability with BIND 9.18 and kdig (catalog zones, NSEC3/split-key signing checked by `dnssec-verify`, UPDATE forwarding, DoT/DoQ/DoH, validation of a BIND-signed hierarchy, RFC 8198): `docs/testing.md`.
- Performance against BIND 9.18 on the same machine (one core each): 1.1-1.6x BIND's throughput for query workloads; large and signed zones use 3-5x more memory and a 1 M-record zone loads 4-9x slower: `docs/performance.md`. New `scripts/bench-scenarios.sh`.

## [0.1.2]

### Changed

- **Zone data layout**: `data/zones/` is split by owner - `zones/primary/` (your zone files; default of `easydns zone create` and of zones created through the API), `zones/secondary/` (transferred copies, as before) and `zones/signed/` (DNSSEC, was `data/signed/`). Signed zones are moved automatically on the first start, so signatures are reused. Existing primary zones keep working from their current `file:` path; moving them is optional (commands in `docs/deployment.md`).
- Example configurations, `dev.sh`, the container (`compose.yaml` mounts `./zones/primary`) and the packages use the installed layout; sample zone files moved to `zones/primary/` in the repository, `config/hybrid.yaml` no longer uses `../` paths.
- Sample zone definitions in `config/zones.d/` are named after the zone (`example.org.yaml`), the same as `easydns zone create` writes them.
- systemd unit: removed `StateDirectory=easydns` - it created an unused, empty `/var/lib/easydns` (data lives in `/etc/easydns/data`).

### Added

- **Hosts files** (`hosts:`), like dnsmasq: names from `/etc/hosts`-format files (`hosts.files`, globs allowed) are answered before local zones, block lists, forwarding and recursion - A/AAAA for every name and alias, PTR for the address (first name), NODATA for other types so the name never leaves the host. Only for clients in `recursion.allowed_clients`. `hosts.domain` also answers bare names as `<name>.<domain>` (`expand-hosts`), `hosts.ttl` sets the TTL (default 0, like `local-ttl`), and changed files are re-read every `hosts.reload_interval` (default 5 s) without a reload. Missing files are a `check-config` warning and are read once they appear. Guide with a dnsmasq translation table: `docs/hosts.md`.

## [0.1.1]

First public release. Packages (DEB, RPM for RHEL, RPM for SUSE; amd64) are published on
<https://repo.linuxiarz.pl>; source: <https://git.linuxiarz.pl/gru/EasyDNS>.

### Changed

- **Defaults**: hybrid mode listening on `0.0.0.0:53` and `[::1]:53`; recursion allowed for `192.168.0.0/16`, `10.0.0.0/8`, `127.0.0.1/32`, `::1/128`; the installed `/etc/easydns/config.yaml` is a ready hybrid node (previous example moved to `config/hybrid.yaml`).
- **Data directory** of packages, systemd unit and container: `/etc/easydns/data` (was `/var/lib/easydns`). Purging the package no longer deletes it.
- **Zone `file:` paths are relative to `data_dir`** (`file: zones/example.com.zone` -> `/etc/easydns/data/zones/example.com.zone`); old configs with paths relative to the config directory still load. Secondary copies default to `<data_dir>/zones/secondary/`.
- **TSIG keys are optional everywhere**: examples, docs and `zone create` use IP ACLs; `check-config` no longer warns about secondaries without TSIG or update keys without an ACL.
- **API** default listener `127.0.0.1:9953` (was 8080). The server creates a local admin token (`<data_dir>/control.token`, 0640) that the CLI reads automatically - no key to generate or pass locally (`api.local_token`).
- DoH server rewritten on hyper: **HTTP/2** and HTTP/1.1 (ALPN), h2c behind a proxy, 100 streams per connection, body size/time limits.
- `[::]` listeners are IPv6-only (as in BIND), so `0.0.0.0:53` and `[::]:53` can be configured together; TCP listeners use SO_REUSEADDR.
- The server CLI is now `easydns` (short alias `edns`) instead of `mydns`.
- UDP: N sockets per listen address with SO_REUSEPORT (`server.udp_sockets`, default one per CPU, max 16), each with its own receive loop; `server.max_inflight` is now one server-wide limit. Socket buffers of 1 MiB are requested.
- Cache split into 16 independently locked shards; records are copied outside the lock.
- Rate limiter: client buckets in 16 shards, lock-free global limit (GCRA).
- **Default `rate_limit.global_qps` is now 0 (no server-wide cap)**; it was 100 000, which limited every server to 100 k QPS. Set it explicitly to keep a cap.
- Reload reports `server.udp_sockets`/`max_inflight` changes as requiring a restart.

### Added

- **Encoded-answer cache** (`cache.answer_entries`, default 20 000; `cache.answer_max_age`): repeated queries are answered by copying stored response bytes (ID, question case and TTLs patched); UDP hits are served inline in the receive loop. Key includes the client profile (view, recursion ACL, block-list exemption, client-specific forward rules, transport); TSIG queries are never cached; zone changes, expiry, reloads and cache flushes invalidate it immediately. Measured: 2.2x less server CPU per query for repeated names and for cached forwarder answers, 1.65x for a realistic authoritative mix. Metrics `dns_answer_cache_*`.
- Batched UDP receive/send on Linux (`recvmmsg`/`sendmmsg`, 32 packets per call) through `nix`'s safe wrappers; other systems keep one call per packet.
- Resolver **prefetch** (`cache.prefetch`, default on): popular entries are refreshed in the background shortly before expiry (recursion and forwarding); metric `dns_cache_prefetches_total`.
- `scripts/bench-vs-bind.sh`: EasyDNS vs BIND on the same machine and cores with dnsperf (zone, query mix and report generated).
- `easydns zone create` (alias of `zones create`): minimal valid zone (SOA, NS, glue, apex addresses) in `<data_dir>/zones/` plus its `zones.d/` definition; `--allow-transfer`, `--notify`, `--allow-update`, `--dry-run`, `--reload`.
- RFC 2136 without keys: `update_acl` (alias `allow_update`) alone authorises updates by source address (BIND `allow-update { IPs; }`).
- `update_policy`: BIND `update-policy` rules (`grant|deny <key> name|subdomain|wildcard|zonesub|self|selfsub [name] [types]`), as strings or mappings; first match decides.
- BIND key files (`key "..." { algorithm ...; secret "..."; };`) can be included unchanged; default config includes `keys.d/*.conf`.
- Persistent encrypted upstreams: DoT connection pool and multiplexed HTTP/2 DoH client (HTTP/1.1 fallback); `upstreams.tls_ca_file` for private CAs.
- TLS certificates (DoT/DoH) are re-read within 60 s after the files change; a broken pair is rejected and the old one kept.
- `edoh --http2`.
- Docs: step-by-step DNSSEC guide (key, signing, checks, DS/DNSKEY for the registrar, verification, rollover, safe disabling) in `docs/dnssec.md`; DNSSEC keys kept under `/etc/easydns/data/keys/`.
- Docs: `docs/secure-dns.md` (DoT/DoH server and secure forwarder), RFC 2136 section with a BIND translation in `docs/primary.md`, default installation layout.
- Tests: update policy + BIND key file + IP-only updates, BIND key parser, update rule parser, zone create, DoH HTTP/2 with 50 concurrent queries, DoT pool reuse, secure forwarder over DoT and DoH, certificate reload.
- Coalescing of identical in-flight resolutions (forwarder and recursion): concurrent cache misses for the same question share one upstream query.
- Tests: socket group, coalescing (burst of 40 -> 1 upstream query, cancelled leader), cache sharding and concurrency, rate limiter bounds.
- `.gitignore` covering build output, packages, runtime state, secrets, editors and OS files.
- `include:` in the configuration: zone definitions, keys, ACLs and forward zones in separate files (`zones.d/*.yaml`).
- Docs: zone transfer variants (with/without TSIG), operations guide (master, name resolution), performance estimates vs BIND.
- `scripts/build-deb.sh` + `deploy/docker/Dockerfile.deb`: .deb packages built in Docker into `dist/`.
- `dev.sh`: developer runner (dev node, secondary, DNSSEC variant, queries, API, checks, e2e).
- `docs/migration-from-bind.md`, `docs/spec-gaps.md`.

### Fixed

- Upgrades: secondary zone copies kept by older versions in `<data_dir>/secondary/` are moved to `<data_dir>/zones/secondary/` on start, so `file: null` secondaries keep serving from their local copy instead of transferring again.
- Package upgrade restarts a running server only after the new version accepted the configuration (checked as the `easydns` user); previously the old binary kept running until a manual restart.
- Zone `file:` paths with `..` relative to `data_dir` failed while the data directory did not exist yet; paths are now normalised lexically.
- `easydns dnssec keygen`: key directory created 0700 and key file created 0600 from the start (it was briefly readable before `chmod`); when run as root both are owned by the data directory's owner (`easydns`), so the service can read the key.
- One-shot commands and tools no longer panic when their output pipe is closed early (`easydns ... | head`); they exit with status 141 like classic Unix tools.
- DoT listener: TCP_NODELAY was not set, so every new DoT connection waited ~40 ms on delayed ACKs during the TLS handshake (measured 44 ms -> 0.5 ms).
- DoH: a request announcing an oversized body could keep the connection waiting; it is now rejected at once (413) and the connection closed.
- `0.0.0.0:53` together with `[::]:53` failed with "address in use" on Linux.
- Zone files: a `$TTL` directive in the middle of a file was ignored for following records that had no TTL of their own (they kept the previous record's TTL). Files written by BIND (`rndc sync`, `named-compilezone`) change `$TTL` per block, so migrated zones could be served with wrong TTLs. Records now get the `$TTL` in force at their line (RFC 2308), or the last explicit TTL when the file has no `$TTL`.
- Zone files written after a dynamic update or an API change lost the quoting of TXT and HINFO data (`v=spf1 ... -all` became separate strings, DKIM keys were split), and SVCB/HTTPS records got a trailing comma. Character strings are now always quoted and escaped; written files are re-read in tests for every record type.
- A bare `@` in record data (`www CNAME @`, `MX 10 @`) was rejected; it now means the current origin, as in BIND.

### Packaging

- Built and signed by repo.linuxiarz.pl for Debian/Ubuntu, RHEL/Alma/Rocky and SUSE: `/usr/bin/easydns` + the EasyDNS Tools, `easydns.service`, block list timer, `/etc/easydns/{config.yaml,root.hints}` as configuration files, examples in `/usr/share/doc/easydns/examples/`. The service is not started on install (port 53 is often in use); on upgrade a running server is restarted only after the new version accepts its configuration.

## [0.1.0]

Internal preview, not published.

### Added

- Workspace with crates `dns-core`, `dns-config`, `dns-authoritative`, `dns-recursive`,
  `dns-forwarder`, `dns-cache`, `dns-policy`, `dns-server`, `dns-api`, `dns-metrics`,
  `dns-cli` (`easydns`) and `dns-tools`.
- Primary: BIND zone files, wildcard (RFC 4592), delegations and glue, empty non-terminals,
  CNAME chains, AXFR, IXFR with persistent journal and AXFR-style fallback, NOTIFY with
  retries, TSIG (RFC 8945, multi-message), transfer ACLs, RFC 2136 dynamic updates with
  TSIG + ACL and audit log, atomic zone publication, serial strategies (increment/unixtime/date).
- Secondary: initial AXFR, IXFR with AXFR fallback, NOTIFY handling with ACL/TSIG, SOA
  REFRESH/RETRY/EXPIRE timers, RFC 1982 serial arithmetic, persistent snapshot with atomic
  replace, restart recovery, SERVFAIL after EXPIRE, transfer history.
- Recursive resolver: iterative resolution from root hints, bailiwick filtering, glueless
  delegations, QNAME minimisation with fallback, budgets (queries, depth, CNAME chain,
  deadline), server RTT tracking/back-off, RFC 2308 negative caching, serve-stale (opt-in).
- DNSSEC: online signing of primary zones (NSEC chain, Ed25519/ECDSA P-256/P-384, KSK/ZSK/CSK,
  automatic re-signing, persisted signed zone), validating resolver (chain of trust from the
  IANA root KSKs or configured anchors, NSEC and NSEC3 denial proofs, CD bit, AD bit).
- Forwarder: pools with round-robin/fastest/failover/random/priority, circuit breaker,
  health checks, UDP/TCP/DoT/DoH upstreams, conditional forwarding per domain/client.
- Hybrid routing with per-route cache namespaces, split-horizon views, local-only names
  (RFC 6761/6303), block/allow lists (exact, suffix, wildcard, bounded regex, hosts format).
- DoT and DoH (GET/POST) listeners; per-client and global rate limiting with RRL-style slip.
- REST API `/api/v1` with bearer tokens (admin/read-only), ETag/If-Match, pagination,
  audit trail, OpenAPI document; `/metrics` in Prometheus format; hot reload with rollback
  (SIGHUP or API); configuration precedence CLI > ENV > file > defaults.
- Tools: ed/easydig, eh/easyhost, ens/easynslookup, etrace, ednssec, eptr, ezone, econf,
  ebench, ewhois, edoh, edot, ediff; shell completions and man page for `easydns`.
- Zone file pre-processor for DNSKEY/RRSIG/NSEC/NSEC3/NSEC3PARAM and RFC 3597 generic types.
- Deployment: Dockerfile, compose, hardened systemd unit, nfpm (.deb/.rpm) packaging,
  install script with name-collision checks, CI workflow (fmt, clippy, tests, ARM64, musl,
  macOS/Windows tools, cargo-deny), fuzz targets and a stable robustness test.
