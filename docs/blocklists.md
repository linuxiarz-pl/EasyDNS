# Blocklist sources (EasyDNS 0.1.9)

EasyDNS blocks DNS names from independently managed sources. Each source has a **stable `id`** (ASCII `[A-Za-z0-9_-]`, 1-63 chars), a human-readable `name`, one `file` or `url`, `format`, `type`, `enabled`, optional `category`, `description`, `tags`, `types` (DNS record types), and `update_interval`. `name` may change; client policies refer to the **ID**. Source `type` currently supports **`domain-list` only**: a hosts file with `0.0.0.0` is interpreted as domain blocking, not local DNS A-record mapping. The independent DNS response hosts mechanism is documented in [hosts.md](hosts.md); RPZ remains a separate facility.

## YAML

```yaml
policy:
  enabled: true
  update_interval: 24h
  block_action: nxdomain
  blocklists:
    - id: ads
      name: Ad and tracker feed
      url: https://example.net/dns/ads.txt
      format: auto
      type: domain-list
      enabled: true
      category: ads
      description: Example feed
      tags: [adblocking]
      update_interval: 12h
    - id: office-block
      name: Internal denylist
      file: /etc/easydns/blocked.txt
      format: domain-list
      type: domain-list
      enabled: true
  client_policies:
    - name: staff
      clients: ["192.168.10.0/24"]
      blocklists: [ads, office-block]
```

`update_interval` omitted inherits global interval; `0s` disables automatic refresh. Scheduler retries failed downloads sooner, with a bounded delay and jitter. Only **HTTPS** download URLs are accepted by the current network stack (plain HTTP is intentionally rejected). Limit: 64 MiB per list. ETag/Last-Modified allow conditional requests. The downloader validates UTF-8, payload and rule counts; HTML, empty files, binary input, no supported rules, or invalid rules above the 10% threshold fail. The previous good cached file stays active on network/parse/atomic-write failures. API-managed sources are persisted in `data_dir/api-overlay.yaml` and cannot overwrite YAML-owned IDs. Downloaded files are cached under `data_dir/blocklists/<id>.txt` with state in `<id>.state.json`. Refresh jobs are memory-resident, bounded to 128 recent jobs.

## Supported syntax and exclusions

| Format | Implemented | Not implemented / rejected |
| --- | --- | --- |
| `domain-list` | One domain per line, `#` comments, `=example.com` exact-match, `*.example.com` subtree-only, `/regex/` (legacy bounded regex), IDNA, de-duplication | Free-form browser filters, invalid domains, binary/HTML |
| `hosts` | `0.0.0.0`, `127.0.0.1`, `::`, `::1` with one or more names | Mappings to real/non-loopback IPs: **rejected**; no address rewriting |
| `adguard-filter` | `||example.com^` (block suffix), `@@||example.com^` (exception) | Cosmetic rules (`##`, `#@#`), `$` modifiers, browser-only matching, general URL filters: **counted unsupported** |
| `auto` | Detects AdGuard-like entries first, then hosts records, otherwise domain-list; within detected hosts feeds, standalone domain entries are also accepted | Other mixed formats are not guaranteed; set explicit `format` when uncertain |

For AdGuard lists, `@@` exceptions take precedence over block rules. Global `policy.allowlist` also takes precedence over blocklists. `unsupported` and `rejected` are separate counters; a downloaded source with **zero** supported rules fails rather than silently disabling protection. `*.foo.example` matches subdomains, not the apex. No claim is made of full AdGuard/EasyList compliance.

## CLI and API

```bash
easydns blocklists list
easydns blocklists add --id ads --name Ads --url https://example.net/ads.txt --format adguard-filter --interval 12h
easydns blocklists show ads
easydns blocklists validate ads
easydns blocklists refresh ads
easydns blocklists refresh --all
easydns blocklists stats ads
easydns blocklists enable ads
easydns blocklists disable ads
easydns blocklists remove ads
```

Local CLI uses the Unix control socket when available, otherwise authenticated loopback API. REST examples (admin bearer token required for mutations):

```http
POST /api/v1/blocklists
Content-Type: application/json

{"id":"ads","name":"Ads","url":"https://example.net/ads.txt","format":"adguard-filter","type":"domain-list"}
```

`GET /api/v1/blocklists` returns `lists`, `loaded`, `rules`, `state`, `update_interval`, `protection_enabled`. `GET /api/v1/blocklists/{id}` includes `source`, `api_managed` and `state`; `PATCH /api/v1/blocklists/{id}` changes supplied fields without exposing URL query secrets. `POST /api/v1/blocklists/{id}/refresh` and `/blocklists/refresh` respond `202` with `job_id`; poll `GET /api/v1/blocklists/jobs/{job_id}`. `GET /api/v1/blocklists/{id}/stats` gives counters, and `POST /api/v1/blocklists/{id}/validate` checks saved source data. Source `DELETE` removes the definition, not arbitrary local files. The original managed-rule endpoints under `/blocklists/rules` remain distinct. All errors are returned as JSON `error` responses with meaningful HTTP status. Read-only credentials cannot mutate sources.

## Troubleshooting

Inspect `easydns blocklists stats <id>` and `easydns blocklists job <job_id>`. A new remote source cannot block domains until it has successfully downloaded. Check TLS trust chain (optional `policy.update_ca_file`), HTTPS URL, disk permissions for `data_dir/blocklists`, DNS connectivity, parser `unsupported` count and ETag state. `easydns check-config` validates the merged configuration; a rejected hot reload restores the previous overlay. Downloads, parsing and file updates run outside DNS request processing.
