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

Over TLS (RFC 9103): `primaries: ["192.168.1.10:853"]` and `transfer: { tls: { name: ns1.example.net } }`;
certificates, pins and examples for BIND and Knot are in
[zone-transfer-variants.md](zone-transfer-variants.md#variant-11---optional-transfers-over-tls-xot-rfc-9103).

Life cycle:
1. **Startup:** the last persisted snapshot is loaded. It is served only if the last
   successful refresh (from `.meta.json`) is within SOA EXPIRE.
2. **Refresh:** SOA query (TSIG) to the primaries; if the primary serial is RFC 1982-newer,
   IXFR (or AXFR when no local copy); IXFR failure falls back to AXFR when enabled.
3. **Validation:** the stream must be framed by identical SOAs; IXFR differences must start
   at the local serial and end at the announced serial; the resulting zone is fully
   validated. Only then is it swapped in atomically and persisted (tmp+fsync+rename).
   An incomplete or invalid transfer never replaces the valid copy.
4. **Timers:** success -> next refresh after REFRESH; failure -> after RETRY;
   no success within EXPIRE -> the zone is **expired**: queries get SERVFAIL (never stale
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
primaries - an update would bounce between them until it times out.

Status (serial, source, last/next refresh, expiry, last error):
`easydns zones show <zone>`, `GET /api/v1/zones/{zone}`, metrics `dns_zone_serial`,
`dns_zone_expired`, `dns_zone_last_sync_timestamp_seconds`.

A secondary answers authoritatively (AA) from its own copy; it never proxies queries to
the primary. A secondary can itself NOTIFY further secondaries (`notify:`).

## Catalog zones (RFC 9432)

Provision secondaries through a zone instead of editing every secondary's configuration.

On the **primary** (producer) - the catalog is generated from the zones that name it:

```yaml
zones:
  - { name: catalog.example, type: primary, catalog: producer, transfer_acl: ["acl:secondaries"], notify: ["192.0.2.2:53"] }
  - { name: example.com, type: primary, file: zones/primary/example.com.zone, catalog_member: catalog.example, transfer_acl: ["acl:secondaries"] }
  - { name: example.net, type: primary, file: zones/primary/example.net.zone, catalog_member: catalog.example, transfer_acl: ["acl:secondaries"] }
```

The catalog (`<data_dir>/zones/catalog/catalog.example.zone`, schema version 2) lists one
`<id>.zones PTR <member>.` per member; ids are stable and the serial changes only when the
member list changes. Adding a zone with `catalog_member` and reloading is all it takes.

On each **secondary** (consumer) - one entry for the catalog:

```yaml
zones:
  - name: catalog.example
    type: secondary
    catalog: consumer
    primaries: ["192.0.2.1:53"]
    transfer: { tsig_key: xfr-key }
```

Every member becomes a secondary zone with the catalog's `primaries`, `transfer` settings,
`allow_notify`, `views` and ACLs, created and removed without a restart (the list is kept
in `<data_dir>/catalog/catalog.example.members.json`). A zone configured explicitly on the
secondary always takes precedence over a catalog member. Catalogs with another schema
version, members inside the catalog itself and more than 50 000 members are rejected.
Not supported yet: member properties (`group`, `coo`).
