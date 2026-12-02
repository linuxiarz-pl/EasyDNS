# DNS query logging (EasyDNS 0.1.9)

Query logging is **disabled by default** for privacy. When enabled it writes one line per completed DNS query to a dedicated writer thread, independent of application diagnostics (stderr/systemd journal) and the administrative audit log. Ordinary DNS workers never wait for disk I/O. A fixed-size MPSC queue drops events under pressure instead of stalling DNS responses. `dropped_total`, `written_total`, `write_errors_total`, queue occupancy and file identity are exposed through the status API.

## YAML and defaults

```yaml
logging:
  level: info
  format: text
  audit_path: /var/log/easydns/audit.log
  query:
    enabled: false
    path: /var/log/easydns/query.log
    format: jsonl             # jsonl | text
    anonymize_clients: true
    include:
      allowed: true
      blocked: true
      cached: true
      errors: true
    queue_capacity: 8192     # 1..65536
    batch_size: 256           # 1..8192; <= queue_capacity
    flush_interval: 1s       # 100ms..60s
```

Relative `query.path` and `audit_path` are relative to `server.data_dir`. Query log records timestamp (RFC3339 UTC), client IP/prefix, qname, qtype, class, RCODE, decision, source, transport, latency in µs, cache-hit flag and optional blocking source. Client privacy masks IPv4 to `/24` and IPv6 to `/48`. Disabling anonymization exposes personal/sensitive metadata: restrict API roles, file access and retention accordingly. `text` uses compact single-line text and the API returns entries with a `text` field; `jsonl` supports structured filtering. Logging covers normal handler, packet-cache hits and the UDP/stream authoritative fast path, without disabling these optimizations. Invalid/malformed packets and rate-limited drops may not generate query records.

## Runtime CLI

```bash
easydns logging status
easydns logging query enable
easydns logging query disable
easydns logging query stats
easydns logging query tail --limit 50 --qname example.org
easydns logging query set-format text
easydns logging query set-anonymization true
easydns logging query set-path /var/log/easydns/query.log
easydns logging query reopen
```

Operations require the same control socket or admin REST credentials as the other administrator commands. `enable`, `disable`, `set-*` and `reopen` do not require DNS listener restart. Settings are persisted in the API overlay and reloaded. If a new log path cannot be opened, the update fails; the previous configuration and active writer are preserved. Query history is **not** a searchable database, SIEM or historical telemetry store.

## REST API

`GET /api/v1/logging` returns `query`, `status`, and application logger summary. `PUT /api/v1/logging` accepts the **query object**, not the entire logging wrapper:

```http
PUT /api/v1/logging
Content-Type: application/json

{"enabled":true,"path":"/var/log/easydns/query.log","format":"jsonl","anonymize_clients":true,"include":{"allowed":true,"blocked":true,"cached":true,"errors":true},"queue_capacity":8192,"batch_size":256,"flush_interval":"1s"}
```

`POST /api/v1/logging/query/enable|disable|reopen` controls the writer. `GET /api/v1/logging/query/status` (alias `/stats`) exposes counters. `GET /api/v1/logging/query?limit=50&qname=example.org&decision=blocked` returns newest-first `items`, opaque `next_cursor`, `has_more`, `rotated` and `generation`. The tail scan reads blocks backwards from the file, with max **200 items**, **4 MiB** scanned and ~1 MiB response bytes per call; no full log is loaded into memory. Cursor encodes file identity and offset; after log rotation a stale cursor resumes in the new file with `rotated:true`. Other supported filters: `client`, `qtype`, `rcode`, `source`. **Tail needs admin role**, even if status endpoints accept read-only role.

## Files, permissions and rotation

The DEB/RPM package initializes `/var/log/easydns` mode `0750`, owned by `easydns:easydns`, and query/audit files with mode `0640`. Its systemd unit grants that directory as a writable sandbox path. `/etc/logrotate.d/easydns` rotates query and audit logs daily, keeps 14 archives, compresses them and calls `easydns logging query reopen` after rotation. The audit writer opens files per event, so it needs no reopen; application errors go to `journalctl -u easydns`, not an unused `error.log` file. No `copytruncate`; the writer explicitly closes/reopens after rotation. To diagnose retention, check `logrotate -d /etc/logrotate.d/easydns` and journal/CLI status. File path changes for `audit_path` require a service restart.

## Performance and failure model

Each event serializes JSON or compact text and attempts a nonblocking enqueue; the writer batches appends and flushes at least once per configured interval. Under overload events may be lost, counted by `dropped_total`. The writer catches I/O errors, records them in `write_errors_total`, and does not crash DNS service. Full disk, unwritable directories and rotation errors must be resolved operationally. Query logs carry DNS names and client network prefixes: send them only over a secured management connection and apply local privacy/retention policies.
