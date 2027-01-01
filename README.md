# EasyDNS

**EasyDNS** is a self-hosted DNS server for Linux written in Rust. One binary covers every
DNS role - authoritative **Primary** and **Secondary**, an iterative validating **Recursive
resolver**, a **Forwarder** and any **Hybrid** combination of them - and comes with the
**EasyDNS Tools**, practical replacements for `dig`, `host`, `nslookup`, `delv`,
`named-checkzone`, `named-checkconf` and `dnsperf`.

> Migration from BIND: [docs/migration-from-bind.md](docs/migration-from-bind.md) - Feature status and gaps: [docs/spec-gaps.md](docs/spec-gaps.md)

**Separate query logs (0.1.9):** `logging.resolver_query` covers forwarding, recursion and non-zone responses; `logging.zone_query` covers all authoritative-zone responses (also external clients and authoritative cache hits). Routing is always separate even when one logger is disabled. Both streams have independent enable flags, categories and rotation. See [query-logging.md](docs/query-logging.md).

## Project status: 0.1.17

All DNS roles listed below are implemented. The repository includes unit and loopback
integration tests for DNS, transfers, DNSSEC and the REST API.

Version **0.1.17** needs much less memory and uses all cores for UDP at every start. On one core of a server with Debian 13 it
answers 299 000 queries/s from an own zone (NSD 283 000, Knot DNS 263 000, PowerDNS 197 000, BIND 144 000) and 275 000 from the
resolver cache (Unbound 239 000, dnsmasq 180 000, BIND 120 000, AdGuard Home 22 000). A zone of a million names takes 84 MB
(Knot DNS 287 MB, NSD 288 MB, BIND 330 MB). All results, also those
where others are ahead, are in
[docs/performance.md](docs/performance.md#measured-easydns-0117-vs-eight-other-dns-servers-on-a-server-with-debian-13).

Version **0.1.15** adds an automatic change of the DNSSEC algorithm, exceptions from DNSSEC validation
(negative trust anchors), DNS64, RPZ rules by name server, the real client address for DoH behind a
proxy, and TSIG keys, update rules and DNSSEC of zones in the REST API.

Version **0.1.14** adds ANAME/ALIAS records, DNS Cookies, Extended DNS Errors, zone transfers over TLS
and, for single keys, HMAC-MD5 for old update clients such as MikroTik RouterOS.

Version **0.1.12** adds to the REST API: the most asked names and clients of the last hour, a check
of a zone against its name servers and its parent, a search in all zones, replacing an address in
all zones, and a pause of the block lists. See [CHANGELOG.md](CHANGELOG.md).

Version **0.1.9** defaults to **no active query logging categories** (no log worker, file or queue until opt-in), so DNS hot paths only perform an atomic readiness check. To log blocked requests or errors, set `logging.resolver_query.enabled: true` and explicitly select `logging.resolver_query.include.blocked/errors: true`; application/audit logs are separate. See [query logging](docs/query-logging.md).

Version **0.1.9** adds stable-ID blocklist source management and client policies, DNS-only domain/hosts/AdGuard-filter parsers, asynchronous refresh jobs, and a dedicated bounded JSONL/text DNS query logger with runtime control, privacy masking, and tail API. The REST API, CLI and EasyDNS Web panel use the same control plane. The DEB/RPM packaging includes logrotate and non-root log permissions. See [blocklists](docs/blocklists.md) and [query logging](docs/query-logging.md).

### Previous release (0.1.8)

Version **0.1.8** retains the 0.1.7 durability and API protections, adds
reliable operational error reporting for API services, audit logs, blocklists,
DNSSEC key state, RFC 5011 anchors, secondary freshness metadata, catalog files,
cache snapshots, IXFR journals and API rollback. Disk/permission/JSON errors are
reported with file and operation context, rather than silently treated as missing
state. Normal client/protocol noise remains at DEBUG.

## Features

### Authoritative - Primary (master)

* BIND-format zone files (`$ORIGIN`, `$TTL`, `$INCLUDE`, `$GENERATE`, parentheses, all
  common types incl. **DNAME**, DNSKEY/RRSIG/NSEC/NSEC3/CDS/CDNSKEY and RFC 3597 `\#` generic
  records); zones of millions of records load in chunks with bounded memory
* validation on load: SOA/NS at apex, CNAME conflicts, out-of-zone data, duplicates; lint
  warnings (missing glue, MX/NS -> CNAME, SOA timers)
* **ANAME/ALIAS**: the zone apex with the addresses of another name - [docs/aname.md](docs/aname.md)
* wildcards (RFC 4592), empty non-terminals, delegations with glue, DS at the cut,
  additional-section processing, negative answers with SOA (RFC 2308)
* **atomic publication** - a query never sees a half-applied change
* AXFR, **IXFR** from a persistent journal with AXFR-style fallback, **NOTIFY** with retries
* transfers authorised by **IP ACL** (default, no key needed) with optional **TSIG**
  (HMAC-SHA256/384/512, multi-message verification) and optional **TLS** (RFC 9103, CA or pinned
  key, both directions) - any combination
* **Dynamic DNS** (RFC 2136): by source IP without keys (BIND `allow-update`), by key, or
  per-record **`update_policy`** rules in BIND syntax (`grant key zonesub TXT`, `name`,
  `subdomain`, `wildcard`, `self`, `selfsub`); prerequisites, audit log; HMAC-MD5 per key for
  MikroTik and other old clients
* **BIND key files** (`key "..." { algorithm ...; secret "..."; };`) included unchanged
* `easydns zone create` - a valid minimal zone (SOA, NS, glue) and its definition in one command
* serial strategies: increment, unixtime, date (RFC 1982 arithmetic everywhere)
* **online DNSSEC signing**: Ed25519 / Ed448 / ECDSA P-256/P-384, KSK/ZSK/CSK, **NSEC or
  NSEC3** (RFC 9276 parameters, opt-out), automatic re-signing, stable signatures across
  restarts, **automated ZSK/KSK and algorithm rollover** with parent DS checks, **CDS/CDNSKEY**,
  `easydns dnssec keygen|ds|ds-seen`
* **catalog zones** (RFC 9432) as producer
* BIND `named.conf` `zone`/`acl`/`key`/`masters` statements read directly

### Authoritative - Secondary (slave)

* any number of zones, several primaries per zone with failover
* initial AXFR, IXFR with AXFR fallback, NOTIFY (ACL and/or TSIG)
* SOA REFRESH / RETRY / EXPIRE; after EXPIRE the zone answers SERVFAIL, never stale data
* complete validation of every transfer before an atomic swap; persistent snapshot,
  restart without the primary; chaining (secondary of a secondary)
* status per zone (serial, source, last/next refresh, expiry, last error) in CLI, API, metrics
* **UPDATE forwarding** to the primary (TSIG passed through unchanged)
* **catalog zone consumer** (RFC 9432): member zones added and removed without a restart

### Recursive resolver

* real iteration from the root hints - no upstream resolver needed
* bailiwick checks, random IDs and source ports, glueless delegations, CNAME chains
* QNAME minimisation (RFC 9156), EDNS(0), UDP->TCP fallback, budgets and timeouts
* positive and negative cache (RFC 2308) with LRU bound, TTL clamping, optional serve-stale
* **DNSSEC validation**: chain of trust from the IANA root KSKs (or own anchors),
  NSEC and NSEC3 proofs, secure / insecure / bogus / indeterminate, AD and CD bits,
  algorithms 8/10/13/14/15/16, **RFC 5011** automated trust anchor updates
* **negative trust anchors** (RFC 7646): domains with broken signatures, for a limited time
* **DNS64** (RFC 6147) for networks with only IPv6 - [docs/dns64.md](docs/dns64.md)
* **aggressive use of validated NSEC/NSEC3** (RFC 8198): answers inside proven gaps
  without asking upstream; DNAME chain following
* optional **persistent cache** across restarts
* recursion only for allowed clients (default: `192.168.0.0/16`, `10.0.0.0/8`, loopback) - no open resolver

### Forwarder and hybrid routing

* upstreams over UDP, TCP, **DoT** (pooled persistent connections) and **DoH** (persistent,
  multiplexed **HTTP/2**); private CAs; strategies round-robin, fastest, failover, random,
  priority; health checks and circuit breaker; identical concurrent queries coalesced
* conditional forwarding per domain (and per client network), fallback to recursion
* hybrid: local zones -> policy -> forward zones -> recursion/forwarding, with separate cache
  namespaces; private names never leak to the Internet (RFC 6761/6303 local-only names)
* split-horizon **views** with their own recursion/forwarding policy, block/allow lists
  (exact, suffix, wildcard, regex, hosts files) downloaded by a **built-in scheduler**
* **RPZ** (response policy zones; QNAME, client-IP, response-IP and name server triggers, from
  files or AXFR/IXFR feeds), **per-subnet and per-record-type policies** - [docs/policy.md](docs/policy.md)
* **local names from `/etc/hosts`** (and other hosts-format files) answered first, like
  dnsmasq: A/AAAA/PTR, optional domain for bare names, re-read automatically on change -
  [docs/hosts.md](docs/hosts.md)

### Transport and security

* UDP/TCP (SO_REUSEPORT socket group per core), **DNS-over-TLS**, **DNS-over-HTTPS**
  (GET/POST, **HTTP/2** and HTTP/1.1, h2c behind a proxy), **DNS-over-QUIC** (RFC 9250)
  and **DoH over HTTP/3** listeners on rustls/quinn; the same four transports for upstreams,
  with optional **certificate pinning** (`pin-sha256`);
  certificates reloaded automatically after renewal - guide: [docs/secure-dns.md](docs/secure-dns.md)
* **DNS Cookies** (RFC 7873, RFC 9018) as server and client - [docs/dns-cookies.md](docs/dns-cookies.md);
  **Extended DNS Errors** (RFC 8914) - [docs/extended-errors.md](docs/extended-errors.md)
* per-client and optional global rate limiting, **response rate limiting** (BIND-style RRL
  with slip), connection and in-flight limits
* secure defaults: no open recursion, transfers denied by default, API/metrics on loopback,
  secrets only as `env:`/`file:` references, no `unsafe`, robustness test with 30 000
  malformed packets, hardened systemd unit and non-root container

### Operations

* `config.yaml` (YAML/JSON) with **`include:`** for zone files (`zones.d/*.yaml`),
  offline validation with file/line errors, precedence CLI > ENV > file
* **hot reload** (SIGHUP / CLI / API) with automatic rollback on errors
* **REST API** `/api/v1`: zones, records (ETag/If-Match), NOTIFY/sync, transfers, cache,
  upstreams, policies, block lists, reload, audit, OpenAPI; admin and read-only tokens
* **Prometheus** metrics (low cardinality), JSON logs, optional privacy-friendly query log,
  audit log, Grafana dashboard
* `easydns` / `edns` CLI: run, check-config, status, zone create, zones, cache, upstreams,
  block lists, root hints, DNSSEC keys, **backup create/verify/restore**, completions, man page - works locally **without
  generating or passing an API key or using a port** (control socket `data/control.sock`;
  the TCP API on `127.0.0.1:9953` stays for the panel and scripts)
* one directory for everything: `/etc/easydns` (config, `zones.d/`, `keys.d/`; data in
  `data/zones/primary/`, `data/zones/secondary/`, `data/zones/signed/`)
* packages for Debian/Ubuntu, RHEL/Alma/Rocky and SUSE from
  [repo.linuxiarz.pl](https://repo.linuxiarz.pl), Dockerfile + compose, systemd units,
  install script, developer runner `dev.sh`

### EasyDNS Tools

| Short | Long | Replaces |
| --- | --- | --- |
| `ed` | `easydig` | dig (+short, +trace, +dnssec, +tcp, -x, -y TSIG, AXFR, --json/--yaml, --watch, --compare, --benchmark) |
| `eh` | `easyhost` | host |
| `ens` | `easynslookup` | nslookup (incl. interactive mode) |
| `etrace` | `easytrace` | dig +trace |
| `ednssec` | `easydnssec` | delv |
| `eptr` | `easyptr` | dig -x (+ forward-confirmed check) |
| `ezone` | `easyzone` | named-checkzone |
| `econf` | `easyconf` | named-checkconf |
| `ebench` | `easybench` | dnsperf |
| `ewhois` | `easywhois` | whois (RDAP first) |
| `edoh` / `edot` | `easydoh` / `easydot` | DoH (incl. HTTP/3) / DoT (incl. DoQ) diagnostics |
| `ediff` | `easydiff` | compare resolvers (order-insensitive) |

Short names are installed only when they do not collide with existing commands.

## Installation

Signed packages (amd64) are built from this repository and published on
**[repo.linuxiarz.pl](https://repo.linuxiarz.pl)**. Source code:
[git.linuxiarz.pl/gru/EasyDNS](https://git.linuxiarz.pl/gru/EasyDNS).

```bash
# Debian / Ubuntu
curl -fsSL https://repo.linuxiarz.pl/repo-key.gpg | sudo gpg --dearmor --yes -o /usr/share/keyrings/linuxiarz.gpg
echo "deb [signed-by=/usr/share/keyrings/linuxiarz.gpg] https://repo.linuxiarz.pl/apt stable main" \
  | sudo tee /etc/apt/sources.list.d/linuxiarz.list
sudo apt update && sudo apt install easydns

# RHEL / Alma / Rocky
sudo rpm --import https://repo.linuxiarz.pl/repo-key.gpg
sudo curl -fsSL -o /etc/yum.repos.d/linuxiarz.repo https://repo.linuxiarz.pl/linuxiarz.repo
sudo dnf install easydns

# SUSE / openSUSE
sudo rpm --import https://repo.linuxiarz.pl/repo-key.gpg
sudo zypper addrepo --refresh --gpgcheck https://repo.linuxiarz.pl/suse/x86_64/ linuxiarz
sudo zypper install easydns
```

Updates come with the normal `apt upgrade` / `dnf upgrade` / `zypper update`; your
`/etc/easydns` is kept, and a running server is restarted only if the new version accepts
its configuration ([upgrading](docs/deployment.md#upgrading)). Other ways to install
(source, Docker, tarball): [docs/deployment.md](docs/deployment.md).

## Quick start

```bash
sudo easydns zone create example.com --ns ns1.example.com=192.0.2.10 --ip 192.0.2.80
sudo easydns check-config
sudo systemctl enable --now easydns     # hybrid: your zones + recursion for the LAN
sudo easydns status                     # no API key needed
```

Port 53 must be free: on hosts with systemd-resolved turn its stub listener off or listen on
concrete addresses ([how](docs/deployment.md#port-53-and-systemd-resolved)); stop dnsmasq or
BIND first. Development from source:

```bash
./dev.sh run                    # DNS 127.0.0.1:5353, API :9953, metrics :9090
./dev.sh q www.example.com      # query it with easydig
./dev.sh api /status
```

The installed default ([config/config.yaml](config/config.yaml)): hybrid mode,
`0.0.0.0:53` + `[::1]:53`, recursion for `acl:lan`, zone files in `/etc/easydns/data/zones/primary/`,
definitions in `/etc/easydns/zones.d/`, BIND key files in `/etc/easydns/keys.d/`.

**More examples** - DNSSEC, IPv4 and IPv6 reverse zones, catalog zones, split horizon,
filtering resolver, encrypted DNS, DDNS for ACME/DHCP, hidden primary with BIND, small
office: [docs/examples.md](docs/examples.md) (all checked by `scripts/check-examples.sh`).

Example configurations: [primary](config/primary.yaml), [secondary](config/secondary.yaml),
[resolver](config/resolver.yaml), [forwarder](config/forwarder.yaml),
[hybrid example](config/hybrid.yaml) with [zones.d](config/zones.d/). None of them needs a
TSIG key; keys are optional extras.

## Roadmap

### Done in 0.1.3

Every item of the previous roadmap except the API and benchmark items below - details in the
[changelog](CHANGELOG.md):

* **transports**: DNS-over-QUIC (RFC 9250), DoH over HTTP/3, upstream certificate pinning
* **operations**: persistent cache, built-in block list scheduler, `easydns backup`
* **DNSSEC**: NSEC3 signing, automated ZSK/KSK rollover, CDS/CDNSKEY, RFC 5011 trust anchors,
  Ed448
* **zone data**: DNAME, `$GENERATE`; BIND `zone { ... }` statements read directly
* **policy**: RPZ, per-subnet and per-record-type policies, response rate limiting
* **secondary**: UPDATE forwarding, catalog zones (RFC 9432); per-view recursion/forwarding
* **performance**: allocation-free fast path for authoritative UDP queries (~ 45 % less CPU
  per query on a cache miss), zone loading in chunks (1 M records: 14 s instead of 20 s,
  half the peak memory while parsing), aggressive NSEC/NSEC3 in the resolver (RFC 8198)
* **measured against BIND 9.18** on the same machine: 1.1-1.6x BIND's queries per second
  per core; memory and loading of large or signed zones are worse
  ([performance.md](docs/performance.md#measured-easydns-013-vs-bind-918-on-the-same-machine));
  first interoperability runs with BIND ([testing.md](docs/testing.md))

### Done in 0.1.4

* **control socket** for the CLI: `easydns status`, `reload`, `zones ...` work over
  `data/control.sock` - no TCP port, no token; access by file permissions (root and the
  `easydns` group), every change audited with the caller's UID; `api: { tcp: false }`
  closes the API port completely
* **compact zone storage** - the gap to BIND measured in 0.1.3, closed for load time and
  mostly for memory (same machine, one core):

  | | 0.1.3 | 0.1.4 | BIND 9.18 |
  | --- | --- | --- | --- |
  | two 10 000-record zones (one signed) | 141-153 MB | 65-77 MB | 52-53 MB |
  | 1 M-record zone: load / memory | 10 s / 1.35-1.6 GB | 1.6 s / 350 MB | 1.1-2.6 s / 311 MB |
  | 100 000 names signed (NSEC3): restart / memory | 4.9 s / 545 MB | 2.4 s / 220 MB | 2.0 s / 172 MB (pre-signed) |

  Query throughput unchanged or better (1.0-1.5x BIND 9.18 per core, depending on the workload).

### 0.1.X - verification

* run `scripts/bench-vs-bind.sh` and `bench-scenarios.sh` on 8+ cores (0.1.3/0.1.4 measured
  one core against BIND 9.18) and against BIND 9.20
* remaining interoperability: BIND-signed zones served by an EasyDNS
  secondary, catalog zones with BIND as producer (0.1.3 covered EasyDNS -> BIND transfers,
  catalog consumer, UPDATE forwarding to BIND, validation of BIND-signed zones)
* validating resolver on the real Internet (DNSSEC test domains, broken chains, NSEC3 zones,
  RFC 8198 synthesis), `scripts/e2e.sh` against `dig`/`host`/`nslookup`
* a 72-hour soak test and a `cargo fuzz` campaign (new parsers: QUIC framing, RPZ,
  `named.conf`, `$GENERATE`, the fast path, the compact zone format)
* fixes for whatever these find

### 0.1.X - API and operations

* API token management endpoints (create, rotate, revoke) instead of configuration edits
* JWT or mTLS authentication, named users with roles, audit per user
* hot change of listeners, TLS settings and cache size without a restart

### 0.1.X - completing partial features

* the last memory gap for large unsigned zones (~14 % above BIND): one allocation per name instead of
  one per RRset; signing large zones in place instead of from a list of records (the first
  signing of 100 000 names peaks at ~260 MB)
* catalog zone properties (`group`, `coo` change of ownership) - members are provisioned
  with one template today
* coalescing of the resolver's internal lookups (NS addresses, DNSKEY/DS)
* conditional forwarding per record type
* `ed`: `ixfr=SERIAL`, several queries per invocation, real `+multiline`

### Later

* database backends (PostgreSQL/SQLite) for very large or multi-tenant deployments
* clustering helpers (multi-primary with catalog zones), anycast health integration

The web panel is a project of its own on top of the REST API,
[EasyDNS-Web](https://git.linuxiarz.pl/gru/EasyDNS-Web), with its own package `easydns-ui`.

## Query flow

```mermaid
flowchart TD
    Q[query UDP/TCP/DoT/DoH] --> P{parse ok?}
    P -- no --> FE[FORMERR]
    P -- yes --> RL{rate limit}
    RL -- exceeded --> D[drop / TC=1 slip]
    RL -- ok --> TS{TSIG valid?}
    TS -- invalid --> NA[NOTAUTH]
    TS --> OP{opcode}
    OP -- NOTIFY --> N[secondary refresh]
    OP -- UPDATE --> U[RFC 2136 on primary]
    OP -- QUERY --> X{AXFR/IXFR?}
    X -- yes --> XA[ACL + TSIG -> transfer]
    X -- no --> H{name in hosts files? client may resolve}
    H -- yes --> HA[answer from hosts file AA=1]
    H -- no --> Z{local zone in client view?}
    Z -- yes --> AA[authoritative answer AA=1]
    Z -- no --> R{client allowed to recurse?}
    R -- no --> REF[REFUSED]
    R -- yes --> L{local-only / blocked?}
    L -- yes --> NX[NXDOMAIN / policy answer]
    L -- no --> F{forward zone match?}
    F -- yes --> FW[forwarder pool + cache ns]
    F -- no --> DEF[default: recursive / forward / refuse]
    DEF --> V[DNSSEC validation -> AD / SERVFAIL]
```

## NOTIFY -> IXFR/AXFR

```mermaid
sequenceDiagram
    participant A as Admin (API/DDNS/file)
    participant P as Primary
    participant S as Secondary
    A->>P: change zone
    P->>P: bump serial, validate, write file, journal diff, atomic swap
    P->>S: NOTIFY (IP ACL, optional TSIG)
    S->>P: SOA?
    P-->>S: SOA serial N+1
    S->>P: IXFR from N (TCP)
    P-->>S: diff N->N+1 (or AXFR-style if journal too short)
    alt IXFR fails
      S->>P: AXFR
    end
    S->>S: validate, atomic swap, persist snapshot
```

## Security defaults

No open resolver (recursion only for private LAN ranges and loopback unless configured),
zone transfers and dynamic updates denied unless allowed by IP ACL and/or key, API on
loopback with mandatory tokens (the local one is created with mode 0640 for the CLI),
metrics on loopback, secrets as `env:`/`file:` references or BIND key files with
restricted permissions, runs unprivileged with `CAP_NET_BIND_SERVICE`. Details: [docs/security.md](docs/security.md).

## Documentation

[architecture](docs/architecture.md) - [configuration](docs/configuration.md) -
[primary](docs/primary.md) - [secondary](docs/secondary.md) - [recursive](docs/recursive.md) -
[forwarder](docs/forwarder.md) - [hybrid](docs/hybrid.md) - [dnssec](docs/dnssec.md) -
[security](docs/security.md) - [ANAME/ALIAS](docs/aname.md) - [DNS64](docs/dns64.md) -
[DNS Cookies](docs/dns-cookies.md) - [Extended DNS Errors](docs/extended-errors.md) - [api](docs/api.md) - [cli-tools](docs/cli-tools.md) -
[monitoring](docs/monitoring.md) - [deployment](docs/deployment.md) -
[troubleshooting](docs/troubleshooting.md) - [testing](docs/testing.md) -
[**migration from BIND**](docs/migration-from-bind.md) - [feature status](docs/spec-gaps.md) -
[**operations: master & resolution**](docs/operations.md) - [**zone transfer variants**](docs/zone-transfer-variants.md) -
[**performance vs other DNS servers (measurements)**](docs/performance.md) -
[**encrypted DNS: DoT/DoH**](docs/secure-dns.md) -
[**local names from /etc/hosts (dnsmasq style)**](docs/hosts.md)

## Tests

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo build --workspace --release
./dev.sh e2e                            # release build + scripts/e2e.sh (needs dig/host/nslookup)
```

## License

MIT - see [LICENSE](LICENSE).
