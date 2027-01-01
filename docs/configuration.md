# Configuration

### 0.1.9: DNS filtering sources and query logging

`policy.enabled` defaults to `true`; it disables the blocklist policy without changing unrelated DNS routing. Blocklist definitions support stable `id`, `name`, `type: domain-list`, `format: auto|domain-list|hosts|adguard-filter`, `file` or HTTPS `url`, `category`, `description`, `tags`, `enabled`, `types` and `update_interval` (alias `refresh_interval`). Client policies refer to source IDs. `logging.audit_path` defaults to `audit.log` under `server.data_dir`; `logging.top_queries` (default `true`) counts the most asked names and clients of the last hour in memory for `GET /api/v1/stats/top`. `logging.resolver_query` controls the bounded writer and defaults to `enabled: false`, `path: resolver-query.log`, `format: jsonl`, `anonymize_clients: true`, queue 8192, batch 256 and 1s flush. See [blocklists.md](blocklists.md) and [query-logging.md](query-logging.md) for executable YAML and all options.


`config.yaml` (JSON is accepted too). Unknown keys are rejected with file/line information.
Precedence: **CLI > ENV > file > defaults**, then changes made through the API
(`<data_dir>/api-overlay.yaml`) are merged.

Validate offline: `easydns check-config -c config.yaml` or `econf check config.yaml`
(also loads every primary zone file). Exit code 2 on errors.

## Default installation layout

| Path | Contents | Owner / mode |
|---|---|---|
| `/etc/easydns/config.yaml` | main configuration ([config/config.yaml](../config/config.yaml)) | root:easydns 0640 |
| `/etc/easydns/zones.d/*.yaml` | zone definitions, one file per zone (`easydns zone create` writes here) | root:easydns 0750 |
| `/etc/easydns/keys.d/*.conf` | TSIG keys - BIND `key "..." { ... };` files copied unchanged | root:easydns 0640 |
| `/etc/easydns/data/` | `server.data_dir`: everything the server writes | easydns:easydns 0750 |
| `/etc/easydns/data/zones/primary/` | **your** primary zone files (`file: zones/primary/example.com.zone`); `zone create`, the API and DDNS write here too - back them up | easydns |
| `/etc/easydns/data/zones/secondary/` | copies of secondary zones (+ `.meta.json`) - recreated by a transfer | easydns |
| `/etc/easydns/data/zones/signed/` | signed versions of DNSSEC zones - recreated by signing | easydns |
| `/etc/easydns/data/journal/` | IXFR journals | easydns |
| `/etc/easydns/data/control.sock` | control socket for the CLI (no token; 0.1.4) | easydns 0660 |
| `/etc/easydns/data/control.token` | local admin token for the TCP API (only while `api.tcp` is on) | easydns 0640 |
| `/etc/easydns/data/audit.log`, `api-overlay.yaml`, `blocklists/` | audit trail, API changes, downloaded block lists | easydns |

In short: `/etc/easydns/` is configuration you write, `data/zones/primary/` is zone data
you own, everything else under `data/` is created by the server.

The default configuration runs a **hybrid** node: authoritative for the zones in
`zones.d/`, recursive resolver for `acls.lan` (`192.168.0.0/16`, `10.0.0.0/8`,
`127.0.0.1/32`; add `172.16.0.0/12` if you use it), listening on `0.0.0.0:53` and
`[::1]:53`.

## Zone file paths

A relative zone `file:` is relative to `server.data_dir`: `file: zones/primary/example.com.zone`
is `/etc/easydns/data/zones/primary/example.com.zone`. Absolute paths are used as they are,
and any other relative path works too - `zones/primary/` is the convention used by
`easydns zone create`, the API and the examples, not a requirement.
(Older configurations whose relative paths point next to the config file keep working:
if the file is not found under `data_dir` but exists relative to the configuration
directory, that one is used.)

## Include files

Zone definitions (and keys, ACLs, forward zones) can be split into separate files, like
BIND's `include "named.conf.zones";`:

```yaml
# /etc/easydns/config.yaml
include:
  - "zones.d/*.yaml"        # glob in the file name; sorted; empty directory is fine
  - "keys.yaml"             # literal path; must exist
server: { ... }
```

An included file is either a **list of zones**:
```yaml
- { name: example.org, type: secondary, primaries: ["192.0.2.53:53"] }
- { name: example.net, type: secondary, primaries: ["192.0.2.53:53"] }
```
or a **mapping** with any of `zones`, `keys`, `acls`, `forward_zones` and a nested
`include` (relative to that file):
```yaml
keys:  [ { name: example-net-xfr, secret: "env:DNS_TSIG_EXAMPLE_NET" } ]
acls:  { example-net-primaries: ["198.51.100.10/32"] }
zones: [ { name: example.net, type: secondary, primaries: ["198.51.100.10:53"], transfer: { tsig_key: example-net-xfr } } ]
```

A file whose first statement is a BIND **`key`** statement is read as a BIND key file, so
`keys.conf` from a BIND server can be included unchanged:
```
key "ddns.example.com" {
        algorithm hmac-sha512;
        secret "base64-secret";
};
```
Only `key { algorithm; secret; };` is accepted there (comments `#`, `//`, `/* */` allowed);
any other statement is an error with its line number. Keep such files `0640 root:easydns`
- `check-config` warns when they are world-readable.

Rules: include patterns are relative to the including file; zone `file:` paths are
relative to `data_dir` (see above) and `file:` secret references to the **main**
configuration file's directory;
hidden files and `*~` backups are skipped; recursive/duplicate includes and redefined ACLs
are errors; duplicate zones are reported with the file they come from; nesting depth <= 8.
Includes are re-read on every reload, so adding a zone = drop a file into `zones.d/` and
run `easydns reload`. Zone files themselves support BIND `$INCLUDE`.

## Environment overrides

| Variable | Effect |
|---|---|
| `EASYDNS_LISTEN` | comma-separated listen addresses |
| `EASYDNS_LOG_LEVEL` | log level / filter |
| `EASYDNS_DATA_DIR` | data directory |
| `EASYDNS_API_LISTEN` | API listen address |
| `EASYDNS_LOG` | full `tracing` filter (e.g. `info,query=info`) |

CLI: `easydns run --listen 127.0.0.1:5353 --log-level debug --data-dir /tmp/x`.

## Secrets

TSIG secrets and API tokens are **references**: `env:VAR`, `file:/path` or (discouraged,
warned) `base64:...`; API tokens may also be `sha256:<hex>` (`easydns hash-token`).
TSIG keys can also come from BIND key files in `keys.d/` (see above); `allow_md5` can only be set in YAML.
Keys made through the API are in `<data_dir>/tsig-keys/` ([primary.md](primary.md#keys-and-rules-through-the-api)).
The secret of DNS Cookies (`server.cookies.secret`) is a reference too.
Secrets are never logged (`TsigKey` redacts itself in debug output).

TSIG keys are **optional** everywhere: zone transfers, NOTIFY and dynamic updates can be
authorised by IP address alone (see [zone-transfer-variants.md](zone-transfer-variants.md)
and [primary.md](primary.md#dynamic-updates-rfc-2136)).

Local administration goes through the **control socket** `<data_dir>/control.sock`
(`api.socket`, mode 0660): `easydns status`, `easydns reload` etc. work right after
installation for root and members of the `easydns` group, without a port, a token or a
key - the file permissions are the access control, and the audit log names the caller's
UID. The TCP API (`api.tcp`, default on, `127.0.0.1:9953`) stays for the web panel and
scripts; for it the server creates a local token in `<data_dir>/control.token` (0640,
`api.local_token`). A server that only needs the CLI can run with `api: { tcp: false }`.

## Sections (defaults in brackets)

```yaml
server:
  mode: hybrid            # primary|master, secondary|slave, recursive|resolver, forwarder, hybrid|mixed, cache-only
  listen: ["0.0.0.0:53", "[::1]:53"]   # [::] addresses are IPv6-only, so they can be listed next to 0.0.0.0
  udp: true
  tcp: true
  data_dir: data          # relative to the config file -> /etc/easydns/data
  max_tcp_connections: 1024
  tcp_idle_timeout: 10s
  max_udp_payload: 1232
  max_inflight: 10000      # server-wide limit of UDP queries being processed at once
  udp_sockets: 0           # UDP sockets per address (SO_REUSEPORT); 0 = one per CPU, max 16
  extended_errors: true    # say why in SERVFAIL, REFUSED and blocked answers (extended-errors.md)
  cookies:                 # DNS Cookies (dns-cookies.md)
    enabled: true
    secret: null           # shared by servers behind one address: 32 hex digits or base64 of 16 bytes, by reference
    previous_secrets: []   # accepted during a change of the secret
    require: false         # true: BADCOOKIE for UDP clients that know cookies but show no valid one
    upstream: true         # use cookies when asking other servers
  identity: null          # answers id.server/version.bind (CH TXT) only when set
logging: { level: info, format: text, resolver_query: {enabled: false}, zone_query: {enabled: false} }
keys:   [ { name, algorithm: hmac-sha256, secret: "env:...", allow_md5: false } ]   # hmac-sha256|384|512; hmac-md5 only with allow_md5: true (primary.md)
alias:  { resolvers: [], min_interval: 60s, max_interval: 1h }   # looking up ANAME targets (aname.md); no resolvers = own resolution
acls:   { name: ["10.0.0.0/8", "acl:other", "any", "none"] }
recursion:
  enabled: false
  root_hints: null        # built-in IANA hints when unset
  allowed_clients: ["192.168.0.0/16", "10.0.0.0/8", "127.0.0.1/32", "::1/128"]
  qname_minimization: true
  dnssec_validation: false
  trust_anchors: null     # DS/DNSKEY file; built-in root KSKs when unset
  rfc5011: true           # automated trust anchor updates (dnssec.md)
  negative_trust_anchors: []   # domains that are not validated (dnssec.md); timed ones: easydns dnssec nta
  aggressive_nsec: true   # answer from validated NSEC/NSEC3 gaps, RFC 8198 (dnssec.md)
  max_depth: 30
  max_queries: 100
  max_cname_chain: 8
  query_timeout: 1500ms
  total_timeout: 10s
  local_only_suffixes: []
  use_ipv6_transport: false
zones:                    # see primary.md / secondary.md
  - name: example.com
    type: primary
    file: zones/primary/example.com.zone   # relative to data_dir
    transfer_acl: []               # IPs allowed to AXFR/IXFR
    transfer_tsig_key: null        # optional key for transfers
    transfer_require_tls: false    # AXFR/IXFR only over TLS or QUIC (needs tls.dot_listen or doq_listen)
    # secondary: transfer: { tls: { name, ca_file, pin_sha256: [] } }   # fetch over TLS, zone-transfer-variants.md variant 11
    notify: []                     # secondaries to NOTIFY
    notify_tsig_key: null
    update_acl: []                 # alias allow_update; alone = updates by IP without a key
    update_keys: []                # keys that may change the whole zone
    update_policy: []              # BIND-style rules: "grant <key> name|subdomain|wildcard|zonesub|self|selfsub [name] [types]"
    serial_strategy: increment
    journal_size: 100
    views: []
    dnssec: null                   # sign the zone: { keys_dir, algorithm: ed25519|ecdsap256|ecdsap384|ed448, denial: nsec|nsec3,
                                   #   split_keys, zsk_lifetime, ksk_lifetime, parental_agents, algorithm_rollover: false }, all keys in dnssec.md
forward_zones: [ { domain, upstreams, strategy, clients, fallback_recursion } ]
upstreams: { strategy: failover, servers: [], timeout: 2s, health_check_interval: 30s, tls_ca_file: null }
resolution: { default: refuse|recursive|forward|forwardthenrecursive,
              views: [ { name, clients, recursion, resolution, upstreams, forward_zones } ] }   # per-view policy: hybrid.md
dns64: [ { clients: [], prefix: 64:ff9b::/96, exclude: ["::ffff:0:0/96"], exclude_ipv4: [], break_dnssec: false } ]   # default: no rule (dns64.md)
cache: { enabled: true, max_entries: 100000, min_ttl: 0, max_ttl: 86400, max_negative_ttl: 3600, serve_stale: false, stale_ttl: 30,
         answer_entries: 100000,  # encoded-answer (packet) cache; 0 = off
         answer_max_age: 30s,     # max reuse of local-zone answers (zone changes invalidate at once)
         prefetch: true,          # refresh popular resolver entries before they expire
         persist: false,          # keep the cache across restarts (<data_dir>/cache.snapshot)
         persist_interval: 10m }  # snapshot interval while running (also written at shutdown)
policy: { blocklists: [ { name, file|url, category, enabled, types, update_interval } ], allowlist: [],
          block_action: nxdomain|refused|null|address|nodata,
          block_address_v4: 0.0.0.0, block_address_v6: "::", block_ttl: 60, exempt_clients: [], log_blocked: true,
          update_interval: 0s,          # built-in downloader for `url` lists (e.g. 6h); 0 = off
          update_ca_file: null,         # extra CA for private list servers
          block_types: [], client_policies: [], rpz: [] }   # see policy.md
hosts: { files: [], ttl: 0, domain: null, reload_interval: 5s }   # /etc/hosts-format files answered first (dnsmasq style), see hosts.md
rate_limit: { enabled: true, per_client_qps: 200, burst: 400, global_qps: 0, slip: 2, exempt_clients: [loopback],  # global_qps 0 = no server-wide cap
              responses: { enabled: false, responses_per_second: 10, window: 15, slip: 2 } }  # response RRL, see policy.md
tls: { cert_file, key_file, dot_listen: [], doh_listen: [], doh_plaintext_behind_proxy: false,
       doh_trusted_proxies: [], doh_client_header: x-forwarded-for,   # or x-real-ip (secure-dns.md)
       doq_listen: [], doh3_listen: [] }   # DoQ/DoH3 are UDP; certificate files re-read within 60 s of a change
api: { enabled: true, socket: control.sock, tcp: true, listen: 127.0.0.1:9953, auth_required: true, local_token: true, tokens: [], allowed_clients: [loopback], requests_per_minute: 600 }
metrics: { enabled: true, listen: 127.0.0.1:9090 }
```

Durations accept `500ms`, `2s`, `5m`, `1h`, `1d` or plain seconds.

### Encoded-answer cache (`cache.answer_entries`)

Complete responses are kept in encoded form and reused for identical queries: the copy
gets the client's message ID and question spelling, and TTLs of resolved data are
counted down. A hit costs no parsing, no policy evaluation and no zone lookup, and UDP
hits are answered directly in the receive loop (batched with `sendmmsg` on Linux).

* Most answers from own zones over UDP do not need this cache: since 0.1.16 they are copied from the zone, which costs
  about the same. It still serves zone answers with a CNAME, a delegation or NSEC proofs, and TCP.
* The key includes everything that can change the answer: the query (flags, EDNS, DO bit,
  UDP size) and the client's view, recursion permission, block-list exemption,
  client-specific forward rules and transport (UDP/TCP). TSIG-signed queries are never
  cached; only NOERROR/NXDOMAIN answers are stored.
* Zone changes (file reload, API, DDNS, re-signing, secondary transfer or expiry), a
  configuration reload and `easydns cache clear` invalidate it immediately.
* In 0.1.9, query logging does **not** disable the packet cache or the authoritative fast path. Logging depends on the selected categories (`logging.resolver_query.include`) and `sample_every`; when only blocked/errors are selected, successful cached resolver answers are not written. Authoritative responses use the independent `logging.zone_query` stream.
* Once it is one eighth full, a new answer is taken when its query comes for the second time, so names asked only
  once need no memory and do not push out the popular ones. Raise `answer_entries` when `..._inserts_total` keeps
  growing under steady load.
* Memory: about 0.25-1 KiB per entry in use (100 000 entries: 25-100 MB at most; the default was 20 000 before 0.1.16).
  It is taken as the cache fills, so a small server does not need it. Lower the value on a device with little memory.
* Metrics: `dns_answer_cache_hits_total`, `..._misses_total`, `..._inserts_total`, `dns_answer_cache_entries`.

### Block list scheduler (`policy.update_interval`)

With `update_interval: 6h` the server downloads every enabled `url` list itself: once at
start if no copy exists, then every interval (per list: `update_interval` on the list).
Requests are conditional (`If-None-Match`/`If-Modified-Since`), so unchanged lists cost a
`304`. An HTTP error, an empty body or an HTML page keeps the previous copy and is retried
after a quarter of the interval (at least 5 min). Changed lists are applied without a
reload. State per list: `easydns blocklists status`, `GET /api/v1/blocklists` (`state`).
Only `https://` URLs are fetched; `update_ca_file` trusts a private CA.

### Hosts files (`hosts`)

`hosts.files: ["/etc/hosts"]` answers the names in those files (A, AAAA and PTR) before
local zones, block lists, forwarding and recursion - the dnsmasq behaviour. A name that
is in the files but lacks the asked type gets NODATA and is not forwarded. Only clients
in `recursion.allowed_clients` get these answers. `domain: lan` also answers bare names
as `<name>.lan`; files are re-read automatically every `reload_interval` when they
change. Details and a dnsmasq translation table: [hosts.md](hosts.md).

## Upstream syntax

`1.1.1.1`, `1.1.1.1:53`, `[2606:4700::1111]:53`, `tcp://1.1.1.1`,
`tls://1.1.1.1#cloudflare-dns.com`, `https://1.1.1.1/dns-query#cloudflare-dns.com`,
`quic://94.140.14.14#dns.adguard-dns.com` (DoQ, port 853), `h3://1.1.1.1/dns-query#cloudflare-dns.com`
(DoH over HTTP/3, port 443). `#name` is the TLS certificate name and is mandatory for
encrypted upstreams; `;pin-sha256=BASE64` after it pins the server key (repeatable).
DoT upstreams use a pool of persistent connections; DoH upstreams use one persistent,
multiplexed HTTP/2 connection (HTTP/1.1 if the server lacks h2). Certificates are checked
against the built-in Mozilla roots plus `upstreams.tls_ca_file`. See
[secure-dns.md](secure-dns.md).

## Hot reload

`kill -HUP <pid>`, `systemctl reload easydns`, `easydns reload` or `POST /api/v1/config/reload`.
The new configuration is validated and built completely before it is switched in; on any
error the running configuration stays active. Settings that need a restart are reported
(`restart_required`).
