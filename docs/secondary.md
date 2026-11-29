# Secondary (slave)

```yaml
zones:
  - name: example.net
    type: secondary
    primaries: ["192.168.1.10:53", "192.168.1.11:53"]   # tried in order
    allow_notify: ["192.168.1.10/32"]                   # default: the primaries' addresses
    transfer: { prefer: ixfr, fallback_axfr: true, timeout: 120s, max_records: 2000000 }
    # optional TSIG: add `tsig_key: xfr-key` to `transfer:` (see zone-transfer-variants.md)
    file: null    # snapshot path, default <data_dir>/zones/secondary/<zone>.zone
```

Life cycle:
1. **Startup:** the last persisted snapshot is loaded. It is served only if the last
   successful refresh (from `.meta.json`) is within SOA EXPIRE.
2. **Refresh:** SOA query (TSIG) to the primaries; if the primary serial is RFC 1982-newer,
   IXFR (or AXFR when no local copy); IXFR failure falls back to AXFR when enabled.
3. **Validation:** the stream must be framed by identical SOAs; IXFR differences must start
   at the local serial and end at the announced serial; the resulting zone is fully
   validated. Only then is it swapped in atomically and persisted (tmp+fsync+rename).
   An incomplete or invalid transfer never replaces the valid copy.
4. **Timers:** success → next refresh after REFRESH; failure → after RETRY;
   no success within EXPIRE → the zone is **expired**: queries get SERVFAIL (never stale
   authoritative data) until a refresh succeeds.
5. **NOTIFY** from allowed sources (or signed with the zone's TSIG key) triggers an
   immediate refresh. `easydns zones sync <zone>` / `POST /api/v1/zones/{zone}/sync` too.

**Dynamic updates sent to a secondary** (clients that only know the secondary, e.g. a DHCP
server in a branch office) are relayed to the primary with
`allow_update_forwarding: ["10.20.0.0/16"]`: the UPDATE goes unchanged over TCP to the
first primary that answers, so its TSIG signature is checked by the primary (the secondary
does not need the key), and the primary's answer is returned to the client. After a
successful update the secondary refreshes the zone at once. Without the setting a
secondary answers UPDATE with NOTIMP. Do not let two secondaries list each other as
primaries – an update would bounce between them until it times out.

Status (serial, source, last/next refresh, expiry, last error):
`easydns zones show <zone>`, `GET /api/v1/zones/{zone}`, metrics `dns_zone_serial`,
`dns_zone_expired`, `dns_zone_last_sync_timestamp_seconds`.

A secondary answers authoritatively (AA) from its own copy; it never proxies queries to
the primary. A secondary can itself NOTIFY further secondaries (`notify:`).
