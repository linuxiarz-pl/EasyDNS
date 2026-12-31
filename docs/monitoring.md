# Monitoring and logs

### 0.1.9 DNS event monitoring

Use `easydns logging resolver-query stats` or `GET /api/v1/logging/resolver-query/status` for writer depth, dropped/written/error totals and file generation; `GET /api/v1/logging/resolver-query` for admin-only bounded tail with filters. Normal application logs remain in `journalctl -u easydns` and the audit log records administrative actions separately. Enable query logging only with an explicit privacy policy; see [query-logging.md](query-logging.md).


## Metrics (`metrics.listen`, default 127.0.0.1:9090, path `/metrics`)

| Metric | Labels |
| --- | --- |
| `dns_queries_total` | transport (udp, tcp, dot, doh) |
| `dns_queries_by_type_total` | qtype (A, AAAA, ..., OTHER) |
| `dns_responses_total` | rcode (NOERROR, NXDOMAIN, SERVFAIL, ...) |
| `dns_answers_by_source_total` | source (authoritative, cache, recursive, forward, blocked, local, refused) |
| `dns_query_duration_seconds` | histogram |
| `dns_upstream_latency_seconds`, `dns_upstream_errors_total` | |
| `dns_cache_hits_total`, `dns_cache_misses_total`, `dns_cache_evictions_total`, `dns_cache_entries` | |
| `dns_blocked_total`, `dns_rate_limited_total`, `dns_malformed_total` | |
| `dns_xfr_out_total`, `dns_xfr_out_refused_total`, `dns_notify_received_total`, `dns_notify_refused_total` | |
| `dns_updates_total`, `dns_updates_refused_total`, `dns_tsig_failures_total` | |
| `dns_dnssec_secure_total`, `dns_dnssec_insecure_total`, `dns_dnssec_bogus_total` | |
| `dns_recursion_queries_sent_total`, `dns_resolver_aggressive_answers_total` (RFC 8198) | |
| `dns_rrl_dropped_total`, `dns_rrl_slipped_total` | response rate limiting |
| `dns_cookies_valid_total`, `dns_cookies_unverified_total`, `dns_cookies_malformed_total` | DNS Cookies, see [dns-cookies.md](dns-cookies.md) |
| `dns_zone_queries_total` | zone, views (queries answered from a local zone) |
| `dns_zone_serial`, `dns_zone_expired`, `dns_zone_last_sync_timestamp_seconds` | zone (bounded by configured zones) |
| `dns_tcp_connections`, `dns_inflight_queries`, `process_resident_memory_bytes`, `process_start_time_seconds` | |

No label ever contains a queried name or a client address. A Grafana dashboard is in
`deploy/grafana/easydns.json`.

## Logs

`tracing` with `logging.level` (error, warn, info, debug, trace or a filter such as
`info,query=info`), text or JSON (`logging.format: json`) on stderr. Optional query log
(`logging.resolver_query.enabled: true`): client (anonymised by default), name, type, RCODE, source,
transport, latency and a note (upstream used, block reason). Audit entries use target
`audit`, policy decisions target `policy`.

## Health

`/healthz` (metrics and API listeners), `/readyz` (API: all primary zones loaded),
`/api/v1/health` (`degraded` when a secondary zone is expired).

## Error diagnostics in 0.1.8

Unexpected filesystem, state-deserialization, persistence, rollback and listener
errors include the operation and relevant `path`, `zone`, `list`, or listener
address, plus the underlying OS/parse error. Normal missing first-run state
files are not reported as errors. Network-level errors for individual clients
remain at DEBUG to avoid flooding logs on busy DNS servers.

For a systemd deployment, view the last startup/reload errors with:

```sh
journalctl -u easydns -b -p warning --no-pager
journalctl -u easydns -f
```

A failed start or rejected reload exposes the reason to the CLI and service
logs; reload retains the previous active configuration. A corrupted RFC 5011
state file or DNSSEC rollover timing file is a configuration/state error, not
an indication to silently recreate a default trust anchor or restart key timing.
Correct the offending file or restore it from a verified backup before retrying.

**Audit durability:** an audit event is still emitted to the `audit` tracing
stream, but an on-disk write may fail. Such failures are logged at ERROR; the
current audit API does not provide a synchronous guarantee of disk persistence.
