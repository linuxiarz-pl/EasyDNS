# ANAME (ALIAS): an address by name at the zone apex

A CNAME is not allowed next to other records, so `example.com` itself, which needs SOA, NS and
usually MX and TXT, cannot be a CNAME to a CDN or a hosting provider. An ANAME record can:

```
$ORIGIN example.com.
@     300  IN  ANAME  customer-17.cdn.example.net.
@          IN  MX     10 mail
```

EasyDNS looks up `customer-17.cdn.example.net` and publishes its addresses at `example.com` as
ordinary A and AAAA records. Clients, resolvers and secondaries need no support for ANAME.

`ALIAS` is accepted as another name of the same record in zone files, in the API and in queries for
the type; it is always written back as `ANAME` (type number 65305; the draft
draft-ietf-dnsop-aname did not become a standard).

## What is stored and what is answered

| | Contains |
|---|---|
| Zone file, API, panel, dynamic updates | the ANAME record |
| Answers, AXFR/IXFR to secondaries, DNSSEC signatures | A and AAAA records with the TTL of the ANAME record |

When the addresses of a target change, the zone gets a new serial, a journal entry (marked
`alias_refresh` in `GET /zones/{zone}/history`) and NOTIFY goes out. The zone file is **not** rewritten:
the addresses and the serial reached are kept in `<data_dir>/zones/alias/` and survive a restart.
A signed zone is signed with the new addresses at once.

## Rules

* One ANAME per name, and no A, AAAA or CNAME next to it. Everything else (MX, TXT, CAA, ...) may
  stay there. Such a conflict is an error of the zone file or of the change.
* The target may be in the same zone, in another local zone or anywhere else, and may be a CNAME.
  It cannot be the name itself or the root.
* At most 32 addresses are taken from a target.
* TTL: clients get the TTL of the ANAME record. Choose it as short as the target's own TTL, 300 for
  most CDNs.
* The addresses are those the *server* gets. A CDN that gives an address near the asker sees EasyDNS
  or its resolver, not the visitor.
* A target that gives other addresses at every query (round robin out of a large pool) makes a new
  version of the zone at every lookup. Raise `alias.min_interval` for it.

## Looking up the targets

```yaml
alias:
  resolvers: []          # e.g. ["9.9.9.9", "192.0.2.53:5353"]; empty = this server's own resolution
  min_interval: 60s      # not more often than this (at least 5s)
  max_interval: 1h       # at least this often
```

1. Names in zones of this server are answered from these zones.
2. Others are asked at `alias.resolvers`, over plain DNS. Without them the server uses its own
   recursion or upstreams (`resolution`, `forward_zones`).
3. The next lookup is due when the TTL of the answer runs out, within the two limits above.

A purely authoritative server (`resolution: { default: refuse }`) has no resolution of its own: set
`alias.resolvers`, otherwise only targets in local zones work.

**When a lookup fails** (timeout, SERVFAIL) the last known addresses stay published and the reason is
shown as `error`. When the target answers that it has no address, or that it does not exist, its
addresses are removed. IPv4 and IPv6 are treated separately.

## Changing it

```bash
# API: add it (the addresses are looked up before the answer, up to 3 s)
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"@","type":"ANAME","ttl":300,"data":"customer-17.cdn.example.net."}' \
  http://127.0.0.1:9953/api/v1/zones/example.com/records

# dynamic update; type 65305 because nsupdate does not know the name: "\# length wire-format"
# is needed there, so the API is easier
```

The state of every ANAME record is in `aliases` of `GET /api/v1/zones/{zone}`:

```json
{ "name": "example.com.", "target": "customer-17.cdn.example.net.", "ttl": 300,
  "addresses": ["192.0.2.80", "2001:db8::80"],
  "checked_unix": 1798700000, "changed_unix": 1798690000, "next_unix": 1798700300, "error": null }
```

`GET /zones/{zone}/check` reports a target without addresses as `alias-unresolved`. EasyDNS Web shows
the addresses and the last error under the record.

## Moving from another server

| Server | There | Here |
|---|---|---|
| PowerDNS | `ALIAS` records, `expand-alias=yes`, `resolver=` | the same records; `alias.resolvers` |
| Knot DNS, BIND | nothing equal; often a script that writes A records | one ANAME record |
| Providers (Cloudflare "CNAME flattening", Route 53 "alias") | own feature, not in an exported zone file | write an ANAME record |

AXFR **from** a PowerDNS that does not expand ALIAS brings the raw record; an EasyDNS secondary serves
the zone as it got it and does not look targets up. ANAME is a function of primary zones.
