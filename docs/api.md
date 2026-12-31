# REST API (`/api/v1`)

### 0.1.9 protection and query-log endpoints

The 0.1.9 query-logging contract intentionally replaces the old logging routes under `/api/v1`; all mutations require an admin token or local control socket. Read-only credentials can inspect source definitions, policy and logging status, but **DNS query log contents require admin**. `GET /blocklists` lists source configuration, current rule counts and update state. `POST /blocklists` accepts either `{ "rule": "..." }` or a full source object with `id`, `name`, `file`/`url`, optional `type` and `format`. `/blocklists/{id}` supports GET, PUT, PATCH and DELETE; `/blocklists/{id}/enable|disable|refresh|validate` supports POST, `/blocklists/{id}/stats` GET. `/blocklists/refresh` POST returns `job_id`; GET `/blocklists/jobs/{job_id}` polls a job. `/policies` GET/PUT, `/policies/test` POST, `/policies/effective` GET, `/policies/validate` GET, `/policies/enable|disable` POST, `/policies/clients` GET/POST, `/policies/clients/{name}` GET/PUT/DELETE, `/policies/allowlist` GET/POST/DELETE. `/logging` GET (both streams); `/logging/resolver-query` and `/logging/zone-query` GET (admin tail), PUT (stream configuration); `/logging/{resolver-query|zone-query}/status` GET and `/enable|disable|reopen` POST. Legacy `/logging/query` and `/logging/zones` routes are removed. Tail pagination returns `items`, `next_cursor`, `has_more`, `rotated`, `generation`, and supports `limit` (1..200), `cursor`, `qname`, `qtype`, `client`, `rcode`, `decision`, `source`. See [blocklists.md](blocklists.md), [query-logging.md](query-logging.md).

Two ways in, the same endpoints:

* **Control socket** `<data_dir>/control.sock` (`api.socket`, mode 0660). No token: whoever
  can open the socket file - root and members of the `easydns` group - acts as admin, and
  the audit log records the caller's UID and PID (`unix:uid=0,pid=4711`). The `easydns` CLI
  uses it automatically.
* **TCP** `127.0.0.1:9953` (`api.tcp`, `api.listen`) for the web panel, scripts and remote
  access: bearer tokens (`Authorization: Bearer <token>`), roles `admin` (all) and
  `read-only` (GET), client ACL and rate limit. The server creates a local admin token in
  `<data_dir>/control.token` (0640, `api.local_token`) while TCP is enabled; define
  `api.tokens` for remote tools and automation. `api: { tcp: false }` leaves only the socket.

```bash
sudo curl --unix-socket /etc/easydns/data/control.sock http://localhost/api/v1/status
```

Errors: `{"error": {"status": 403, "message": "..."}}`. Machine-readable description:
`GET /api/v1/openapi.json`.

| Method | Endpoint | Notes |
| --- | --- | --- |
| GET | `/api/v1/health`, `/healthz`, `/readyz` | public |
| GET | `/api/v1/status` | version, mode, roles, listeners, zone states |
| GET | `/api/v1/stats/top` | admin only: most asked names, most active clients, blocked, NXDOMAIN and SERVFAIL names of the last `?minutes=` (5 to 60, in steps of 5), `?limit=` up to 100 |
| GET | `/api/v1/stats` | totals by response code, record type, transport and source; latency; both caches; DNSSEC results; upstreams; transfers, NOTIFY, updates; rate limiting; `cookies` (`valid`, `unverified`, `malformed`); memory |
| GET/POST | `/api/v1/zones` | list (`?page&per_page&name&kind`) / create Primary (`zone_file` or `ns` + `hostmaster`) or Secondary (`kind: secondary`, `primaries: ["IP:port"]`) |
| GET/PUT/DELETE | `/api/v1/zones/{zone}` | details + SOA-serial ETag; `aliases` lists the ANAME records with `target`, `ttl`, `addresses`, `checked_unix`, `changed_unix`, `next_unix` and `error` ([aname.md](aname.md)) / replace complete Primary zone (`zone_file`, `If-Match`, maximum 8 MiB): saves record **and SOA** edits atomically, returns `unchanged` on no-op, bumps unchanged serial automatically or accepts an explicitly newer RFC 1982 serial; 412 stale ETag, 422 invalid zone, 500 storage failure / delete API-created zone (409 for config zones; generated primary file archived under `data/zones/deleted/`) |
| GET | `/api/v1/zones/{zone}/file` | Normalized editable zone and serial + ETag; unsigned source for DNSSEC-signed Primary zones (signatures regenerated during PUT), current snapshot for Secondary zones. Never returns original comments or `$INCLUDE` directives. |
| PUT | `/api/v1/zones/{zone}/settings` | Update API-owned ACL/NOTIFY/views; Secondary `transfer` (preferred AXFR/IXFR, fallback, timeout, max records, outgoing TSIG key, `tls: {name, ca_file, pin_sha256}`; without the field `tls` it stays as it is, `null` turns it off); `transfer_require_tls`; Primary `journal_size`, `update_keys` and `update_acl`; optional `If-Match` with `settings_etag` from GET zone -> 412 on conflict; 409 for file-owned zone |
| GET/POST | `/api/v1/zones/{zone}/records` | list (`?name&type&page&per_page`) / add `{name,type,ttl,data}`; `ANAME` (or `ALIAS`) is listed and changed as such, not as the addresses it stands for |
| POST | `/api/v1/zones/{zone}/records/batch` | up to 1000 changes as one new version of the zone (one serial, one NOTIFY), or none: `{"changes": [{"op":"add","name","type","ttl","data"}, {"op":"update","id",...}, {"op":"delete","id"}]}`; an error names the change by its position; `If-Match` as above |
| GET | `/api/v1/zones/{zone}/check` | mistakes in the zone (missing targets, targets that are CNAMEs, differing TTLs, SOA timers, SPF, DMARC, CAA, ANAME targets without an address), the serial each address of its name servers answers with (`state` is `ok`, `not-authoritative`, `no-answer`, or `unreachable` when this machine has no route, for example no IPv6), and NS and DS in the parent zone. Each finding has `level` (`error`, `warning`, `info`), `code`, `name`, `detail`; `unchecked` and `parent: null` tell what could not be looked up. Names outside the zone are resolved by this server, or by the system resolver if it does not resolve |
| GET | `/api/v1/zones/{zone}/history` | versions kept in the zone journal, newest first (`?limit`, at most 200): serials, `time_unix`, `added`, `removed` (200 records listed per side, totals given); generated DNSSEC records are only counted; `alias_refresh` marks versions in which only addresses of ANAME targets changed |
| POST | `/api/v1/zones/{zone}/restore` | `{"serial": N}` brings back the records of a version in the journal as a new version with a higher serial; SOA timers stay; 404 if the journal no longer has it |
| GET/PUT/DELETE | `/api/v1/zones/{zone}/records/{id}` | replace / delete; `If-Match: "<serial>"` -> 412 on conflict |
| POST | `/api/v1/zones/{zone}/notify` | send NOTIFY |
| POST | `/api/v1/zones/{zone}/sync` | refresh a secondary now |
| GET | `/api/v1/zones/{zone}/transfers` | transfer history (in/out) |
| GET | `/api/v1/records/search` | records of all zones whose name or data contains `?q=` (optional `type`, `limit` up to 1000), with `zone` and `editable` |
| POST | `/api/v1/records/replace` | `{"from","to","dry_run","zones":[{"name","serial"}]}` puts a new address (A, AAAA) or host name (CNAME, NS, PTR, MX, SRV) in place of an old one in all primary zones, or only in those listed. Each zone changes as a whole; one whose serial is no longer the given one is left alone and has `error`. `other` lists records that contain the old value but are not changed, such as SPF |
| GET | `/api/v1/keys` | TSIG keys: `name`, `algorithm`, `source` (`file`, `api`), `used_by` (`zone`, `use`); never a secret |
| POST | `/api/v1/keys` | `{"name", "algorithm": "hmac-sha256", "allow_md5": false}` makes a key; `secret` (base64) may be given, otherwise it is generated. **The answer is the only place where the secret appears.** `hmac-md5` needs `allow_md5: true`; 409 if the name exists |
| POST | `/api/v1/keys/{name}/rotate` | new secret, returned once; the old one stops working at once |
| DELETE | `/api/v1/keys/{name}` | 409 while a zone uses the key, or if it is defined in a file |
| GET/PUT | `/api/v1/zones/{zone}/update-rules` | which key may change which records: `{"rules": ["grant router1 name office.example.com. A"]}` replaces the rules made here; those of the file come first and stay ([primary.md](primary.md#keys-and-rules-through-the-api)) |
| GET/PUT/DELETE | `/api/v1/zones/{zone}/dnssec` | state, keys and DS for the registrar / switch on or change / switch off (`?ds_removed=true`), see [dnssec.md](dnssec.md#signing-through-the-api-and-the-panel) |
| POST | `/api/v1/zones/{zone}/dnssec/ds-seen` | `{"tag": N}`: the parent has the DS of the new key; it is checked, 409 if it is not there |
| GET | `/api/v1/dnssec/negative-trust-anchors` | domains whose DNSSEC is not checked, and `validation`: whether this server checks at all |
| PUT/DELETE | `/api/v1/dnssec/negative-trust-anchors/{domain}` | `{"minutes": 0..527040, "reason"}` do not check it for that time (0 = until removed) / check it again, see [dnssec.md](dnssec.md#negative-trust-anchors-domains-that-are-not-checked) |
| GET/DELETE | `/api/v1/cache` | stats / flush (`?domain=`) |
| GET/POST | `/api/v1/upstreams` | pool status and API-managed addresses, each with opaque `id` / add upstream |
| PUT/DELETE | `/api/v1/upstreams/{id}` | Update or remove only API-managed upstream; returns new ID after update |
| GET/PUT | `/api/v1/policies` | Read effective ACLs/views/limits and API ownership metadata / update allowlist, block action |
| PUT/DELETE | `/api/v1/policies/acls/{name}` | Create/update/delete API-owned named ACL (`clients` array) |
| PUT/DELETE | `/api/v1/policies/views/{name}` | Create/update/delete API-owned split-horizon view (complete ViewConfig JSON) |
| POST/DELETE | `/api/v1/policies/pause` | `{"minutes": 1..1440}` does not apply block lists for that time / applies them again now. RPZ zones stay in force; a restart ends the pause. `blocking` in `GET /status` and `GET /policies` tells the state |
| PUT/DELETE | `/api/v1/policies/rate-limit` | Set complete effective DNS limiter config / restore file-defined config |
| GET/POST | `/api/v1/blocklists` | effective feeds/counts / add a validated API-owned rule |
| GET | `/api/v1/blocklists/rules` | List API-owned rules only, each with opaque ID |
| PUT/DELETE | `/api/v1/blocklists/rules/{id}` | Edit or remove API-owned rule |
| GET | `/api/v1/config/check` | Read-only disk/overlay configuration validation, no reload; returns `valid`, counts, and issues |
| POST | `/api/v1/config/reload` | hot reload with rollback; returns `zone_errors` (rejected zone file) and `restart_required` (pending restart), with partial status in audit |
| GET | `/api/v1/audit` | audit log tail (`?n=`) |
| GET | `/api/v1/query?name=&type=` | resolve through this server |

Names inside record data (`MX`, `NS`, `CNAME`, `SRV`, `PTR`, `NAPTR`, `SVCB`, `HTTPS`) that do not
end with a dot belong to the zone, as in a zone file: `10 mail` in `example.com` is
`10 mail.example.com.` Zone text sent to the API must not contain `$INCLUDE`.

All state-changing calls are audited (`<data_dir>/audit.log`, JSON lines). Record IDs are
stable hashes of (name, type, data). Changes made via the API persist in the zone files
and in `<data_dir>/api-overlay.yaml`.

```bash
# over the socket: no token
sudo curl -s --unix-socket /etc/easydns/data/control.sock http://localhost/api/v1/zones
# over TCP: a token
T=$(sudo cat /etc/easydns/data/control.token)     # or a token from api.tokens
curl -H "Authorization: Bearer $T" localhost:9953/api/v1/zones
curl -X POST -H "Authorization: Bearer $T" -H 'Content-Type: application/json' \
     -d '{"name":"www","type":"A","ttl":300,"data":"192.0.2.10"}' \
     localhost:9953/api/v1/zones/example.com/records
```

## API-owned resources and operator boundaries

`api-overlay.yaml` belongs to EasyDNS and can be changed through authenticated admin REST operations. An absent overlay is treated as empty; any I/O or encoding error aborts mutations instead of erasing the overlay. Zone settings have their own content-hash `settings_etag` independent of the zone serial; clients can pass it in `If-Match` on `PUT .../settings` to avoid lost updates. This is optional for older clients and enforced by the panel. New Primary zones receive generated zone files; new Secondary zones receive transfer settings and populate their records through AXFR/IXFR. Reload validates the full resulting config; a rejected reload restores the previous overlay. All REST mutations are audited; the Go panel adds its own session/CSRF checks and never exposes API tokens.

The API does **not** overwrite definitions from `config.yaml` or included BIND/YAML files. Those definitions retain their existing update procedure. `GET /zones/{zone}/file` exports the **current normalized RR snapshot**, not the original text, comments or `$INCLUDE` structure. ACL/view creation requires valid references; changing a remote Primary's transfer ACL is a separate operation on that installation. TSIG keys can be made, renewed and deleted under `/keys`; keys from files are listed and can be used, but only the file changes them. DNSSEC and update rules can be added to any primary zone, also to one from a file, as long as the file does not set them itself: they are stored in `api-overlay.yaml` (`zone_additions`), the secrets in `<data_dir>/tsig-keys/` (mode 0600). On Secondary, `transfer.tsig_key` signs outgoing SOA/AXFR/IXFR; on Primary, top-level `transfer_tsig_key` gates incoming transfers. Primary DDNS update ACL via this API is rejected unless a signing key/update policy is configured, preventing accidental unsigned updates. `GET /config/check` runs schema and static validation, not live bind/transfer checks.

Native clustering/election/quorum, multi-server replication orchestration, OS process lifecycle, listener changes requiring restart, per-zone QPS and historical query logs are **not claimed** as REST functions in 0.1.8. `GET /audit` is administrative audit, not a DNS query log. Views from the overlay follow file-owned views in match order. API upstream addresses can exist while default resolution is not using a forwarder; those are listed separately as inactive. Upstream/record IDs are opaque and can change after updates.

### Examples

```bash
# New Secondary zone; Primary must already permit this server to transfer.
curl -X POST -H "Authorization: Bearer $T" -H 'Content-Type: application/json' \
  -d '{"name":"copy.example.org","kind":"secondary","primaries":["192.0.2.53:53"]}' \
  http://127.0.0.1:9953/api/v1/zones

# Change ACL of an API-managed zone.
curl -X PUT -H "Authorization: Bearer $T" -H 'Content-Type: application/json' \
  -d '{"transfer_acl":["192.0.2.0/24"]}' \
  http://127.0.0.1:9953/api/v1/zones/example.org/settings

# Export the active zone snapshot.
curl -H "Authorization: Bearer $T" \
  http://127.0.0.1:9953/api/v1/zones/example.org/file
```
