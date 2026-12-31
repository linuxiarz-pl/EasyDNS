# Policies: block lists, per-subnet rules, RPZ, response rate limiting

### 0.1.9 protection precedence

Protection can be enabled or disabled with `policy.enabled`, `easydns policy enable|disable`, or `POST /api/v1/policies/enable|disable`. For a query reaching the blocklist stage, **global exempt client** wins, then **first matching client policy** (possibly exempt), record-type block rules, **global and AdGuard exceptions/allowlist**, client-selected blocklists, then the configured block action. Hosts and local authoritative zones are evaluated before this blocklist stage; RPZ is a separate earlier stage and is not disabled by `policy.enabled`. Supported block actions: `nxdomain`, `nodata`, `refused`, `null` and `address` (A/AAAA address answers, otherwise NODATA). Client `blocklists` entries are **stable source IDs**; empty means all. See [blocklists.md](blocklists.md) for supported syntax, and [query-logging.md](query-logging.md) for logging and privacy.


Order of checks for a query that is resolved (forwarded or recursive; authoritative
answers from local zones are not filtered):

1. hosts files, local zones, local-only names,
2. **response policy zones** (`policy.rpz`, in order; client-IP and QNAME triggers),
3. **block lists** with the client's policy (`policy.client_policies`) and blocked types,
4. resolution, then RPZ **response-IP** triggers on the addresses in the answer and **name server**
   triggers on the servers it comes from.

## Block lists and automatic updates

```yaml
policy:
  update_interval: 6h                 # built-in downloader for `url:` lists; 0 = off (default)
  update_ca_file: null                # extra CA for a private list server
  blocklists:
    - { name: ads,     url: "https://lists.example/ads.txt" }                    # every 6 h
    - { name: malware, url: "https://lists.example/malware.txt", update_interval: 1h }
    - { name: local,   file: lists/local.txt }                                   # never downloaded
```

Downloads are conditional (ETag / Last-Modified); an error, an empty body or an HTML page
keeps the previous copy. Changed lists are applied without a reload.

```bash
easydns blocklists status            # per list: last check, last change, entries, error
easydns blocklists update --force    # download now, ignoring ETag/Last-Modified
```

The systemd timer `easydns-blocklists.timer` from 0.1.2 still works; with
`update_interval` set it can be disabled.

## Per-subnet and per-type rules

```yaml
policy:
  block_action: nxdomain              # nxdomain | refused | null | address | nodata
  block_types: [ANY]                  # these query types are answered with the block action for everyone
  blocklists:
    - { name: ads,   url: "https://lists.example/ads.txt" }
    - { name: adult, file: lists/adult.txt, category: adult }
    - { name: no-v6, file: lists/no-v6.txt, types: [AAAA] }   # this list blocks AAAA queries only
  client_policies:                    # first matching entry wins
    - { name: admin, clients: ["10.9.9.9/32"], exempt: true }
    - { name: kids, clients: ["192.168.50.0/24"], blocklists: [ads, adult], block_types: [HINFO], action: nodata }
    - { name: servers, clients: ["acl:servers"], blocklists: [ads] }
```

* `blocklists` in a client policy selects which lists apply to those clients (default: all);
  a name on several lists is blocked for a client that has any of them.
* At most 64 lists can be enabled. Clients outside every policy get all lists.
* Answers are cached per client group, so different groups never share a cached answer.

## Response policy zones (RPZ)

An RPZ is an ordinary zone: a local file, or a feed transferred from a provider.

```yaml
zones:
  - { name: rpz.local, type: primary, file: zones/primary/rpz.local.zone }
  - { name: threats.rpz.example, type: secondary, primaries: ["203.0.113.7"], tsig_key: rpz-key }
policy:
  rpz:
    - { zone: rpz.local }                              # policy: given (the zone's own actions)
    - { zone: threats.rpz.example, policy: nxdomain }  # override every action
```

| Rule in the zone | Meaning |
|---|---|
| `bad.example CNAME .` | NXDOMAIN for `bad.example` |
| `*.bad.example CNAME .` | NXDOMAIN for every name below |
| `empty.example CNAME *.` | NODATA |
| `ok.bad.example CNAME rpz-passthru.` | allowed (no further RPZ or block list checks) |
| `x.example CNAME rpz-drop.` | no answer at all |
| `x.example CNAME rpz-tcp-only.` | TC=1 over UDP (client must retry over TCP) |
| `shop.example A 192.0.2.99` | answer with these records instead ("walled garden") |
| `redir.example CNAME *.garden.example.net.` | CNAME to `redir.example.garden.example.net.` |
| `32.66.100.51.198.rpz-ip CNAME *.` | answers containing 198.51.100.66 become NODATA |
| `48.zz.1.db8.2001.rpz-ip CNAME .` | answers in 2001:db8:1::/48 become NXDOMAIN |
| `24.0.113.0.203.rpz-client-ip CNAME rpz-drop.` | clients in 203.0.113.0/24 get no answers |
| `ns.bad.example.rpz-nsdname CNAME .` | NXDOMAIN for every domain served by `ns.bad.example` |
| `*.bad.example.rpz-nsdname CNAME .` | the same for every server below `bad.example` |
| `32.53.100.51.198.rpz-nsip CNAME .` | NXDOMAIN for every domain with a name server at 198.51.100.53 |

Overrides: `policy: nxdomain | nodata | passthru | drop | tcp-only | cname` (with
`cname_target`) `| disabled` (log only). Matches are logged (target `rpz`) unless `log: false`.
A changed zone (reload, API, IXFR from the feed) is applied within 5 seconds; indexes are
built in the background, never while answering.

### Rules about name servers (`rpz-nsdname`, `rpz-nsip`)

Whoever registers hundreds of throw-away domains usually runs them on a few name servers. These rules
stop all of them at once, also those registered tomorrow.

* Looked at are the name servers of the zones the name is in and of those above it, for the asked name and for the
  end of its CNAME chain. Servers of top-level domains do not count, and at most 16 servers are looked at.
* The rules need the answer, so the name is resolved first. When several RPZ zones have a matching rule, the first zone in
  `policy.rpz` wins, as with the other triggers; inside one zone a client-IP or QNAME rule comes first, then
  response IP, then name server name, then name server address.
* **Cost.** The names, and for `rpz-nsip` the addresses, of the servers have to be looked up. That
  happens only while such rules exist, and only for answers that do not come from the answer cache; what
  is found is cached. If it takes more than 3 s, the answer goes out without these rules and a warning is logged.
* A forwarder has to ask its upstream for the servers. An upstream that does not answer NS questions makes the
  rules ineffective.
* A name server used by many innocent domains as well (a registrar, a large provider) blocks them all. Try a new
  rule with `policy: disabled` first, which only logs.

## Response rate limiting (RRL)

Protects authoritative servers from being used to reflect traffic at a spoofed victim:
identical UDP responses to one client network are limited, as in BIND.

```yaml
rate_limit:
  responses:
    enabled: true
    responses_per_second: 10      # same name + type to the same /24 (/56)
    nxdomains_per_second: 5       # per zone: random names do not evade the limit
    errors_per_second: 5
    window: 15                    # excess is remembered this many seconds
    slip: 2                       # every 2nd limited response is truncated (TC=1), others dropped
    ipv4_prefix_length: 24
    ipv6_prefix_length: 56
    exempt_clients: [loopback, "acl:internal"]   # default: 127.0.0.0/8 and ::1 - set [] to test from localhost
```

Responses are classified as answer, NXDOMAIN (keyed by the zone), NODATA, referral or
error. The limit applies to every UDP response, including those from the encoded-answer
cache; TCP, DoT, DoH, DoQ and DoH3 are not limited (a TCP client cannot be spoofed).
Metrics: `dns_rrl_dropped_total`, `dns_rrl_slipped_total`. Check from another host (loopback is exempt by
default): `dnsperf -d q.txt -Q 2000 -l 3` with one name - about half of the excess is dropped and
half answered with TC=1 (`slip: 2`). The per-client query limit
(`rate_limit.per_client_qps`) is separate and still applies.
