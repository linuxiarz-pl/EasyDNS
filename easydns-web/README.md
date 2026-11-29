# easydns-web — web panel mockup

A clickable mockup of the EasyDNS web panel, written in Go (standard library only, no
JavaScript). It shows every planned screen with fixed sample data and **does not connect to
an EasyDNS server or change anything**: forms are accepted and answered with a notice.

```bash
cd easydns-web
go run ./cmd/easydns-web            # http://127.0.0.1:8054
go test -race ./...
```

## Screens

| Screen | Roadmap items it covers |
|---|---|
| Dashboard | stats (`/api/v1/stats`), zone states, attention list, recent audit entries |
| Zones / zone detail | records, `$GENERATE` input, DNAME, NOTIFY, transfers incl. forwarded UPDATE, compact storage, catalog membership, import from `named.conf` |
| DNSSEC | NSEC3 parameters, ZSK/KSK rollover schedule, CDS/CDNSKEY, DS at parent, Ed448, RFC 5011 trust anchors |
| Resolver & cache | persistent cache snapshot, aggressive NSEC (RFC 8198) counters, flush |
| Transports & upstreams | DoQ / DoH3 listeners and upstreams, SPKI pins |
| Policy & RPZ | response policy zones, per-subnet and per-type policies, response RRL |
| Block lists | built-in update scheduler (interval, last/next run, result) |
| Views & catalogs | per-view recursion and forwarding, catalog zones (RFC 9432) |
| Backup & restore | archives, create / restore |
| Audit log | `/api/v1/audit` |

## Design

* `internal/api` — types that mirror the JSON of the EasyDNS REST API, plus the `Backend`
  interface the pages read from. Fields marked *planned* need new API endpoints.
* `internal/mock` — the fixed sample backend used by the mockup.
* `internal/web` — server-rendered `html/template` pages and one embedded stylesheet.

Security choices that the real panel will keep: strict `Content-Security-Policy`
(`default-src 'none'`, no inline styles or scripts), `X-Frame-Options: DENY`, `no-referrer`,
CSRF token (double-submit cookie, `SameSite=Strict`) on every POST, redirects restricted to
local paths, request size and time limits, loopback listener by default.

Next step for a working panel: an `api.Backend` that calls `/api/v1` with a bearer token,
plus a login page (the API has tokens with admin/read-only roles).
