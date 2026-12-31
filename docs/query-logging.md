# DNS query logging (EasyDNS 0.1.9)

Query logging is **fully idle by default** for privacy and DNS QPS: `resolver_query.enabled: false` and all `resolver_query.include.*: false`. Even if `resolver_query.enabled` is set to `true` without selecting any category, the logger does not open files, allocate sharded queues, or start writer/formatter threads. The response path pays only a single atomic guard to support turning query logging on at runtime. Application diagnostics and administrative audit logging are independent and remain enabled as configured. Selecting `blocked` and/or `errors` explicitly restores security-event logging. The old `logging.query` and `logging.query_log` keys are not supported. Explicitly configure `resolver_query` or `zone_query`.

When enabled it writes a selected event for each completed DNS query to a dedicated file writer, independent of application diagnostics (stderr/systemd journal) and the administrative audit log. Ordinary DNS workers never wait for disk I/O. Per-worker bounded queues hand raw events to background formatters; a single bounded writer queue preserves complete lines. DNS workers do not hold a global logger mutex, format JSON, or wait for disk I/O. Under pressure events are dropped instead of stalling responses. `dropped_total`, `sampled_out_total`, `written_total`, `write_errors_total`, worker count, queue occupancy and file identity are exposed through the status API.

## Resolver and authoritative-zone streams

The two streams are **always separate**, regardless of whether a stream is
configured or enabled. `logging.resolver_query` records forwarding, recursion,
blocks, local/hosts and other non-zone answers. `logging.zone_query` records
answers from authoritative DNS zones, including UDP fast path and authoritative
packet-cache hits. Clients from external networks are included; selection is
based on *response origin*, not the client IP. When a logger is disabled, its
traffic is not redirected to the other logger.

Each stream has independent `enabled`, categories, sampling, queue, counters,
format and file path; both can be disabled. The zone logger is **off by
default** and allocates no queues or threads until enabled. Its default
selected categories are `allowed`, `cached` and `errors`, so
`easydns logging zone-query enable` creates records with no extra setup.
Since 0.1.16 most answers over UDP are copied from the zone and count as `allowed` each time; only
zone answers with a CNAME, a delegation or NSEC proofs, and those over TCP, can be `cached`.

```yaml
logging:
  resolver_query:
    enabled: true
    path: /var/log/easydns/resolver-query.log
    include: { allowed: true, blocked: true, cached: true, errors: true }
  zone_query:
    enabled: true
    path: /var/log/easydns/zone-query.log
    include: { allowed: true, blocked: false, cached: true, errors: true }
```

Both paths must be different when both streams are active; configuration
validation rejects a collision. If you only want zone queries, disable
`logging.resolver_query` and enable `logging.zone_query`. To change settings from the
panel, use **Query log → Authoritative zones**. The routing is always split; toggling a logger never changes DNS response routing.

## YAML and defaults

```yaml
logging:
  level: info
  format: text
  audit_path: /var/log/easydns/audit.log
  resolver_query:
    enabled: false
    path: /var/log/easydns/resolver-query.log
    format: jsonl             # jsonl | text
    anonymize_clients: true
    include:
      allowed: false
      blocked: false
      cached: false
      errors: false
    sample_every: 1         # 1..10000, only allowed/cache events
    queue_capacity: 8192     # 1..65536
    batch_size: 256           # 1..8192; <= queue_capacity
    flush_interval: 1s       # 100ms..60s
```

Relative `resolver_query.path` and `audit_path` are relative to `server.data_dir`. Query log records timestamp (RFC3339 UTC), client IP/prefix, qname, qtype, class, RCODE, decision, source, transport, latency in µs, cache-hit flag and optional blocking source. Client privacy masks IPv4 to `/24` and IPv6 to `/48`. Disabling anonymization exposes personal/sensitive metadata: restrict API roles, file access and retention accordingly. `text` uses compact single-line text and the API returns entries with a `text` field; `jsonl` supports structured filtering. Logging covers normal handler, packet-cache hits and the UDP/stream authoritative fast path, without disabling these optimizations. Invalid/malformed packets and rate-limited drops may not generate query records.

## Runtime CLI

```bash
easydns logging status
easydns logging resolver-query enable
easydns logging resolver-query disable
easydns logging resolver-query stats
easydns logging resolver-query tail --limit 50 --qname example.org
easydns logging resolver-query set-format text
easydns logging resolver-query set-anonymization true
easydns logging resolver-query set-path /var/log/easydns/resolver-query.log
easydns logging resolver-query reopen
easydns logging zone-query enable
easydns logging zone-query disable
easydns logging zone-query stats
easydns logging zone-query tail --limit 50 --qname example.org
easydns logging zone-query reopen
```

Operations require the same control socket or admin REST credentials as the other administrator commands. `enable`, `disable`, `set-*` and `reopen` do not require DNS listener restart. Settings are persisted in the API overlay and reloaded. If a new log path cannot be opened, the update fails; the previous configuration and active writer are preserved. Query history is **not** a searchable database, SIEM or historical telemetry store.

## REST API

`GET /api/v1/logging` returns `resolver_query`, `resolver_status`, `zone_query`, `zone_status` and an application-logging summary. `PUT /api/v1/logging/resolver-query` accepts the resolver configuration object (not the entire wrapper):

```http
PUT /api/v1/logging/resolver-query
Content-Type: application/json

{"enabled":true,"path":"/var/log/easydns/resolver-query.log","format":"jsonl","anonymize_clients":true,"include":{"allowed":false,"blocked":true,"cached":false,"errors":true},"sample_every":1,"queue_capacity":8192,"batch_size":256,"flush_interval":"1s"}
```

`POST /api/v1/logging/resolver-query/enable|disable|reopen` controls the writer. `enable` without any `include` category requests an **idle** logger; to create logs explicitly opt in to at least one category. `status.enabled` reports the operator's requested setting, `status.active` reports whether a writer exists, and `status.workers` is 0 for idle/off modes. `GET /api/v1/logging/resolver-query/status` (alias `/stats`) exposes counters. `GET /api/v1/logging/resolver-query?limit=50&qname=example.org&decision=blocked` returns newest-first `items`, opaque `next_cursor`, `has_more`, `rotated` and `generation`. The tail scan reads blocks backwards from the file, with max **200 items**, **4 MiB** scanned and ~1 MiB response bytes per call; no full log is loaded into memory. Cursor encodes file identity and offset; after log rotation a stale cursor resumes in the new file with `rotated:true`. Other supported filters: `client`, `qtype`, `rcode`, `source`. **Tail needs admin role**, even if status endpoints accept read-only role.

`PUT /api/v1/logging/zone-query` accepts a complete
`QueryLoggingConfig` object for the zone stream; `POST /api/v1/logging/zone-query/enable|disable|reopen` controls it.
`GET /api/v1/logging/zone-query/status` (`/stats` alias) and
`GET /api/v1/logging/zone-query?limit=50` return independent counters and history.
The zone history endpoint also requires admin privileges. These endpoint names replace the previous `/logging/query` and `/logging/zones` paths; no compatibility aliases are exposed.

## Files, permissions and rotation

The DEB/RPM package initializes `/var/log/easydns` mode `0750`, owned by `easydns:easydns`, and query/audit files with mode `0640`. Its systemd unit grants that directory as a writable sandbox path. `/etc/logrotate.d/easydns` rotates resolver, zone and audit logs daily, keeps 14 archives, compresses them and calls `easydns logging resolver-query reopen` and `easydns logging zone-query reopen` after rotation. For the packaged logrotate rule, configure the zone path as `/var/log/easydns/zone-query.log`. The audit writer opens files per event, so it needs no reopen; application errors go to `journalctl -u easydns`, not an unused `error.log` file. No `copytruncate`; the writer explicitly closes/reopens after rotation. To diagnose retention, check `logrotate -d /etc/logrotate.d/easydns` and journal/CLI status. File path changes for `audit_path` require a service restart.

## Performance and failure model

DNS threads enqueue selected raw values without waiting for JSON serialization. Per-worker formatter threads serialize the event and forward it to a single file writer that batches appends and flushes on its configured interval. The caller bypasses QNAME formatting and packet-cache packet parsing when logging is disabled, no event categories are selected, the query category is excluded, or an allowed/cache request is sampled out. With the default configuration there are no logging threads, queues, file I/O or event objects. A single atomic check remains to support live activation; an absolutely zero-instruction query-log path would require a separately compiled binary without runtime logging support. For selected authoritative or packet-cache answers, the producer copies already validated DNS wire QNAME bytes into the queue; names up to 64 bytes are stored inline without a heap allocation. The formatter decodes and formats them without changing the log schema. DNS hot paths use static metadata labels, avoid copying already-owned slow-path strings, and consult one atomic category mask. Sampling and pending/dropped counters are per shard rather than a global hot-path atomic. Each shard still uses a reader lock to obtain its current channel sender when logging is selected. Cached blocklist responses retain `decision=blocked` and `cached=true`. Allowed/cache events can be sampled with `sample_every` (`1`: all; `100`: ~1%); blocked and error events are never sampled out. Existing explicit `include` settings remain respected during upgrades; defaults apply only when the field is omitted. Under overload events may be lost, counted by `dropped_total`. The writer catches I/O errors, records them in `write_errors_total`, and does not crash DNS service. Full disk, unwritable directories and rotation errors must be resolved operationally. Query logs carry DNS names and client network prefixes: send them only over a secured management connection and apply local privacy/retention policies.
