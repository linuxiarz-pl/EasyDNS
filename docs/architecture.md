# Architecture

```
crates/
  dns-core           protocol helpers on hickory-proto: client (UDP->TCP, AXFR/IXFR streams, NOTIFY),
                     TSIG (RFC 8945, multi-message), RFC 1982 serials, zone files (+DNSSEC/RFC 3597
                     pre-processor), DNSSEC primitives (sign/verify/DS/NSEC/NSEC3), DoT/DoH client
  dns-config         YAML/JSON schema, ENV/CLI precedence, offline validation with locations
  dns-authoritative  Zone (immutable snapshot + RFC 1034/4592 lookup), journal (IXFR), xfr,
                     store (Primary/Secondary entries, atomic swap), secondary (SOA timers),
                     update (RFC 2136), signing (online DNSSEC)
  dns-cache          bounded LRU answer/RRset cache, namespaces per route, RFC 2308
  dns-recursive      iterative resolver, root hints, validator (DNSSEC chain of trust)
  dns-forwarder      upstream pools, strategies, circuit breaker, health checks
  dns-policy         ACLs, views, rate limiter, block/allow lists, local-only names
  dns-server         listeners (UDP/TCP/DoT/DoH), dispatcher (handler), router (hybrid),
                     encoded-answer cache, query coalescing,
                     runtime snapshot + hot reload, audit log, offline checks
  dns-api            REST API (axum), auth/roles, metrics endpoint
  dns-metrics        low-cardinality counters/histograms, Prometheus text, logging setup
  dns-cli            `easydns`
  dns-tools          ed, eh, ens, etrace, ednssec, eptr, ezone, econf, ebench, ewhois, edoh, edot, ediff
```

## Data flow

Each listener reads a message and calls `handler::handle(shared, bytes, peer, transport)`,
which returns zero, one or many encoded messages (zone transfers). The handler takes an
`Arc<Runtime>` snapshot at the start of every query; a reload builds a complete new
`Runtime` and swaps the pointer, so in-flight queries finish on the configuration they
started with and a failed reload leaves the old one active (rollback).

Own zones over UDP: `udp_fast_path` reads the question from the wire inside the receive loop,
finds the zone by name and lets `Zone::answer_wire` copy the records, signatures and NSEC3
proofs from the packed zone into the response, with name compression. This costs about as
much as a look-up in a cache, so it comes first and these answers are not cached. CNAME, DNAME,
delegations and denial with NSEC are left to `Zone::lookup`, which stays the reference:
`fast_path_matches_full_path` compares both ways for signed and unsigned zones.

Encoded-answer cache: before parsing, `handler::handle_with` (and, for UDP, `udp_fast_path`)
looks the raw query up in the **encoded-answer cache**
(`packet_cache.rs`), keyed by the query bytes and the client profile. A hit is the
stored response with the ID, question case and TTLs patched - no parsing, policy,
lookup or encoding. Misses take the full path; their responses are stored if cacheable.
Zone publication (`ZoneEntry::install`), expiry changes, reloads and cache flushes bump a
generation number that invalidates all stored answers. On Linux the UDP loop receives
and sends in batches (`recvmmsg`/`sendmmsg`).

Every UDP socket (`server.udp_sockets`, one per CPU) has a thread `dns-udp` with a small runtime
of its own. It runs the receive loop and the queries of this socket that wait for an upstream or a
name server. TCP, TLS, the API, zone changes and background work stay in the runtime of the server.
As tasks of one runtime two receive loops could end up on the same worker and share its core.

After a miss the UDP loop polls the handler once itself. Most handlers finish there (zones,
record cache, block lists) and their answers leave with the batch. One that has to wait for
an upstream or name server moves to a task of its own, and the loop gives way to those tasks
after every batch. Rare large parts of the handler (DoT, DoH, DoQ, name server rules) are
boxed, because every waiting query carries room for the largest part that is not.

## Zone data

A `Zone` is immutable and validated on construction (single SOA at the apex, apex NS,
no CNAME conflicts, all data in-zone, TTL normalisation per RRset). Changes always build a
new `Zone` and publish it with one pointer swap (`ZoneEntry::install`), therefore a query
can never observe a half-applied change. IXFR diffs are computed between snapshots and
appended to a JSON-lines journal (`<data_dir>/journal/<zone>.jnl`, wire-format records).

In memory a name and all its RRsets are one block: the name in wire form, then for each type
the lengths and the records and signatures as they go into a response. A set of these blocks,
searched by name, is the whole zone, so a name with one address takes about 80 bytes and a
lookup reads one place in memory. While a zone is built only the name at hand is kept in a
form that can grow; names with more than 4 KiB of data are packed at the end.

The record cache of the resolver (`crates/dns-cache/src/packed.rs`) uses the same idea: key and
records are wire form, one block each, and `Record` objects are made when an answer is taken
from it. An entry of the encoded-answer cache is one block with key, response and TTL offsets.

### Why files and not SQLite?

The spec asks for a durable backend for zones, transfer journals and admin data and to
justify the choice. EasyDNS uses plain files because:
* zones stay in BIND format, editable and diffable by operators (spec: "identycznie do bind");
* the only mutable data is append-only (journal, audit) or replaced atomically
  (`write tmp -> fsync -> rename -> fsync dir`), which needs no transactions;
* no extra native dependency, trivial backup (`tar` of `/etc/easydns` + `/etc/easydns/data`).
Schema "migrations" are version-tolerant readers: unknown journal lines truncate the
journal (IXFR then falls back to AXFR); snapshots are plain zone files.

| Path (`data_dir`) | Content |
|---|---|
| `zones/primary/<zone>.zone` | primary zone files (operator, `zone create`, API, DDNS) |
| `zones/secondary/<zone>.zone` + `.meta.json` | last valid secondary copy + last successful refresh |
| `zones/signed/<zone>.zone` | last signed version of DNSSEC zones (keeps signatures stable across restarts) |
| `journal/<zone>.jnl` | IXFR differences |
| `api-overlay.yaml` | API changes (zones, upstreams, allowlist, block rules) merged on load |
| `blocklists/` | downloaded/API block lists |
| `audit.log` | JSON lines of administrative actions |

## Hybrid decision order

0. hosts files (`hosts.files`), for clients allowed to resolve -> AA answer, NODATA for other types;
1. local authoritative zone (most specific, visible in the client's view) -> AA answer;
2. client not allowed to recurse -> REFUSED;
3. local-only names (RFC 6761/6303, configurable) -> NXDOMAIN, never sent out;
4. allow/block policy;
5. conditional forwarding (longest suffix, optional client ACL);
6. default resolution: `recursive`, `forward`, `forwardthenrecursive` or `refuse`.

Each route has its own cache namespace; authoritative data is never cached.

## Extension points

* Transports: implement a listener that feeds `handler::handle` (DoQ/DoH3 planned).
* Zone backends: `ZoneEntry` owns loading/persisting; a database backend would replace
  `load_primary_file`/`modify` while keeping snapshot publication unchanged.
