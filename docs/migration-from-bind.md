# Migrating from BIND 9

This guide covers the common BIND deployments. In every case the safe pattern is the
same: **run EasyDNS next to BIND, compare answers, switch traffic, keep BIND ready for
rollback.** Commands use the long tool names; short names (`ed`, `ediff`, ...) work too.

## 0. Inventory and translation table

**Shortcut:** zone definitions can be taken over unchanged. Copy the file with your `zone`
statements (e.g. `named.conf.local`) next to `config.yaml` and include it:

```yaml
include: ["named.conf.local", "zones.d/*.yaml", "keys.d/*.conf"]
```

`zone` (master/primary, slave/secondary, forward), `acl`, `key`, `masters`/`primaries`
lists, `include` and `options { directory }` are read directly: `file`, `masters`/`primaries`
(with `port` and `key`), `allow-transfer`, `also-notify`, `allow-notify`, `allow-update`,
`update-policy`, `allow-update-forwarding`, `forwarders`/`forward only`. Options without an
EasyDNS equivalent are listed by `easydns check-config` as warnings; constructs whose
meaning cannot be kept (negated ACL elements `!x`, `localnets`, `view`) stop the load with
an error instead of being widened silently. The table below is for writing YAML by hand.

```bash
named-checkconf -p > /tmp/named.full.conf        # flattened BIND config (all includes)
rndc zonestatus example.com                      # type, serial, files, signing
```

| BIND (`named.conf`) | EasyDNS (`config.yaml`) |
|---|---|
| `listen-on port 53 { 192.0.2.1; };` / `listen-on-v6` | `server.listen: ["192.0.2.1:53", "[2001:db8::1]:53"]` |
| `directory "/var/named";` | `server.data_dir` (default install: `/etc/easydns/data`); zone `file:` paths are relative to it (`zones/primary/example.com.zone`) |
| `key "xfr" { algorithm hmac-sha256; secret "..."; };` | copy the BIND key file unchanged to `/etc/easydns/keys.d/` (included by default), or `keys: [ { name: xfr, secret: "file:..." } ]` |
| `acl lan { 10.0.0.0/8; };` | `acls: { lan: ["10.0.0.0/8"] }`, referenced as `acl:lan` |
| `zone "x" { type master; file "..."; };` | `zones: [ { name: x, type: primary, file: ... } ]` |
| `allow-transfer { 192.0.2.20; };` | `transfer_acl: ["192.0.2.20/32"]` |
| `allow-transfer { 192.0.2.20; key xfr; };` | `transfer_acl: ["192.0.2.20/32"]` + optional `transfer_tsig_key: xfr` (both must match when the key is set) |
| `also-notify { 192.0.2.20; };` / `notify yes;` | `notify: ["192.0.2.20:53"]` (+ optional `notify_tsig_key: xfr`) |
| `zone "x" { type slave; masters { 192.0.2.10; }; };` | `type: secondary`, `primaries: ["192.0.2.10:53"]` (+ optional `transfer: { tsig_key: xfr }` for `masters { ... key xfr; }`) |
| `allow-notify { ... };` | `allow_notify: [...]` (default: the primaries' addresses) |
| `allow-update { 192.0.2.7; };` | `update_acl: ["192.0.2.7"]` (alias `allow_update`) - updates without a key |
| `allow-update { key ddns; };` | `update_keys: [ddns]`, optional `update_acl` |
| `update-policy { grant k name x. TXT; ... };` | `update_policy: ["grant k name x. TXT", ...]` - same syntax |
| `recursion yes; allow-recursion { lan; };` | `recursion: { enabled: true, allowed_clients: ["acl:lan"] }` + `resolution: { default: recursive }` |
| `cookie-secret "HEX"; cookie-algorithm siphash24;` | `server.cookies.secret`: a reference to the same 32 hex digits ([dns-cookies.md](dns-cookies.md)) |
| `require-server-cookie yes;` | `server.cookies.require: true` |
| `primaries { 192.0.2.10 port 853 tls t; };` with `tls t { remote-hostname "ns1"; ca-file "ca.pem"; };` | `primaries: ["192.0.2.10:853"]`, `transfer: { tls: { name: ns1, ca_file: ca.pem } }` |
| `allow-transfer port 853 transport tls { ... };` | `transfer_acl: [...]`, `transfer_require_tls: true` |
| `forwarders { 1.1.1.1; }; forward only;` | `upstreams: { servers: ["1.1.1.1"] }` + `resolution: { default: forward }` |
| `forward first;` | `resolution: { default: forwardthenrecursive }` |
| `zone "corp" { type forward; forwarders { 10.0.0.53; }; };` | `forward_zones: [ { domain: corp, upstreams: ["10.0.0.53"] } ]` |
| `dnssec-validation auto;` | `recursion.dnssec_validation: true` (built-in IANA root anchors) |
| `trust-anchors { ... initial-key ...; };` | `recursion.trust_anchors: file` with DNSKEY records, updated by RFC 5011 (`recursion.rfc5011`, default on); DS anchors stay static |
| `view "lan" { match-clients { lan; }; zone ... };` | `resolution.views: [ { name: lan, clients: ["acl:lan"] } ]` + `zones[].views: [lan]` |
| `response-policy { zone "rpz"; };` | `policy.rpz: [ { zone: rpz } ]` (section 8) |
| `rate-limit { responses-per-second 10; slip 2; };` | `rate_limit.responses: { enabled: true, responses_per_second: 10, slip: 2 }` |
| `allow-update-forwarding { ... };` (secondary) | `allow_update_forwarding: [...]` |
| `dnssec-policy { keys { zsk lifetime P90D; ... }; nsec3param; };` | `dnssec: { zsk_lifetime: 90d, denial: nsec3 }` |
| `catalog-zones { zone "cat" ... };` | secondary zone with `catalog: consumer` ([secondary.md](secondary.md)) |
| `$GENERATE`, DNAME in zone files | supported as is |
| DoT/DoH/DoQ listeners (`tls`, `http`, `listen-on tls ... http ...`) | `tls.dot_listen`, `doh_listen`, `doq_listen`, `doh3_listen` ([secure-dns.md](secure-dns.md)) |
| `statistics-channels` | `metrics.listen` (Prometheus) + `GET /api/v1/stats` |
| `controls` / `rndc` | REST API on loopback + `easydns` (table below) |
| `version "none";` | default: `version.bind` is REFUSED unless `server.identity` is set |

| rndc / BIND tool | EasyDNS |
|---|---|
| `rndc reload` / `rndc reconfig` | `easydns reload` or `systemctl reload easydns` (SIGHUP) |
| `rndc reload zone` | `easydns reload` (only changed zones are re-published) |
| `rndc retransfer zone` / `rndc refresh zone` | `easydns zones sync zone` |
| `rndc notify zone` | `easydns zones notify zone` |
| `rndc flush` / `rndc flushname x` | `easydns cache clear` / `easydns cache clear --domain x` |
| `rndc status`, `rndc zonestatus` | `easydns status`, `easydns zones show zone` |
| `named-checkconf` / `named-checkzone` | `econf check` / `ezone check FILE --origin ZONE` |
| `dig`, `host`, `nslookup`, `delv`, `dig +trace` | `easydig`, `easyhost`, `easynslookup`, `easydnssec`, `easytrace` |
| `dnssec-keygen` / `dnssec-dsfromkey` | `easydns dnssec keygen` / `easydns dnssec ds` |

### Zone file compatibility

BIND zone files are read as they are ($ORIGIN, $TTL, $INCLUDE, parentheses, comments,
relative names, all common types, DNSSEC types and RFC 3597 `\#` syntax). Check every
file first:

```bash
for f in /var/named/*.zone; do easyzone check "$f" --origin "$(basename "$f" .zone)"; done
```

`$GENERATE` (BIND syntax, expanded when the zone is loaded; a zone changed through the
API/DDNS is written back expanded) and DNAME records are supported. Not supported:
DNSSEC/RFC 3597/DNAME records inside `$INCLUDE`d files (move them into the main file). Files without `$TTL` get 3600 s for records
without an explicit TTL (BIND uses the SOA MINIMUM and warns) - add `$TTL` to be explicit.
Zones changed through the EasyDNS API/DDNS are rewritten in canonical form (comments are lost).

## 1. Authoritative primary (hidden or public master)

1. Copy zone files and TSIG secrets; translate the zone statements (table above).
2. Validate: `easyconf check /etc/easydns/config.yaml`.
3. Start EasyDNS on a test port (e.g. `--listen 127.0.0.1:5300`) on the BIND host or a new host.
4. Compare every zone with BIND (order-insensitive, TTLs reported separately):
   ```bash
   for z in example.com example.net; do
     easydig @127.0.0.1 -p 53   $z AXFR -y hmac-sha256:xfr:$SECRET --json > /tmp/bind.$z.json
     easydig @127.0.0.1 -p 5300 $z AXFR -y hmac-sha256:xfr:$SECRET --json > /tmp/easy.$z.json
   done
   easydiff www.example.com A @127.0.0.1:53 @127.0.0.1:5300
   ```
5. Cut over: stop BIND, start EasyDNS on port 53 (same IPs -> secondaries and the registry
   need no change). Make sure the **SOA serial does not go backwards** - keep the files'
   serials or raise them.
6. Secondaries (BIND or others) keep working: EasyDNS answers SOA/IXFR/AXFR with TSIG and
   sends NOTIFY to `notify:` targets. Watch `easydns zones transfers ZONE`.
7. Rollback: stop EasyDNS, start BIND (zone files changed via the EasyDNS API stay valid
   BIND files, with a higher serial).

## 2. Secondary servers

**Replace a BIND secondary** (primary unchanged, possibly BIND):

1. Configure the zone as `type: secondary` with the same primaries and TSIG key; add the
   new host to the primary's `allow-transfer`/`also-notify` if the IP changes.
2. Start EasyDNS; it performs AXFR, then IXFR on NOTIFY or SOA REFRESH. Check
   `easydns zones show ZONE` (serial, source, `last_error`) and compare with
   `easydiff ZONE SOA @old-secondary @new-secondary`.
3. Swap the service IP or update NS/glue at the registry; decommission BIND after the
   old NS TTL has expired.

**Mixed operation** is supported both ways: EasyDNS secondary of a BIND primary, and BIND
secondary of an EasyDNS primary (standard AXFR/IXFR/NOTIFY/TSIG). Useful as a migration
stage: make EasyDNS a secondary first, then promote it (next section).

**Promote an EasyDNS secondary to primary:** copy the snapshot
`<data_dir>/zones/secondary/ZONE.zone` to `<data_dir>/zones/primary/ZONE.zone`, change the zone to `type: primary` with
`file:` pointing to it, reload. The serial continues from the transferred one.

## 3. Recursive resolver (caching resolver for a LAN)

1. `recursion.enabled: true`, `allowed_clients` = BIND `allow-recursion`
   (`allow-query-cache` is implied), `resolution.default: recursive`,
   `dnssec_validation: true` if BIND had `dnssec-validation auto`.
2. Local/private zones that BIND served as `type master` stay `type: primary`; BIND
   `empty-zones-enable` behaviour corresponds to EasyDNS local-only names (RFC 6303),
   extend with `recursion.local_only_suffixes`.
3. Compare with the old resolver for a sample of names (e.g. from BIND query logs):
   ```bash
   while read n t; do easydiff "$n" "$t" @old-resolver @127.0.0.1:5300 >/dev/null || echo "DIFF $n $t"; done < sample.txt
   ```
   Differences in address order or TTLs are normal; RCODE/record set differences are not.
4. Load test the new resolver with traffic you own: `easybench @127.0.0.1:5300 -d sample.txt --qps 500`.
5. Switch DHCP/resolv.conf or move the service IP. The cache starts cold (no cache import).

## 4. Forwarder

`forwarders` + `forward only|first` and `type forward` zones map 1:1 (table above).
EasyDNS adds strategies (`failover` ~ BIND order, `fastest` ~ BIND RTT selection),
health checks and encrypted upstreams (`tls://ip#name`, `https://ip/dns-query#name`).

## 5. DNSSEC-signed zones

BIND private keys (`K*.private`) cannot be imported. Options:

* **A. Keep signing outside EasyDNS** (BIND as hidden signer, or offline
  `dnssec-signzone`): EasyDNS is a secondary of the signer, or serves the pre-signed file
  as a `primary` **without** `dnssec:` (RRSIG/NSEC/NSEC3/DNSKEY are loaded from the file).
  Re-signing remains the signer's job. No DS change needed.
* **B. Move signing to EasyDNS** (online signing, NSEC) with a DS rollover:
  1. `easydns dnssec keygen --zone Z --dir /etc/easydns/data/keys/Z --algorithm ecdsap256`;
  2. publish the new DNSKEY in the BIND-signed zone (pre-publish, `dnssec-settime`/`rndc`)
     and wait the DNSKEY TTL;
  3. add the new DS (`easydns dnssec ds`) at the parent next to the old DS, wait the DS TTL;
  4. switch serving to EasyDNS with `dnssec:` enabled (it signs with its key only), and
     verify with `easydnssec www.Z`;
  5. after the DNSKEY TTL, remove the old DS at the parent.
  A zone using NSEC3 in BIND keeps NSEC3 with `dnssec: { denial: nsec3 }` (parameters per
  RFC 9276: 0 extra iterations, no salt); BIND's `dnssec-policy` key lifetimes map to
  `zsk_lifetime` / `ksk_lifetime` ([dnssec.md](dnssec.md#automated-key-rollover-zsk-ksk-cds)).
* **C. Unsign and re-sign** (simplest, short insecure window): remove the DS at the
  parent, wait the DS TTL, switch to EasyDNS signing, publish the new DS.

## 6. Views / split horizon

Each BIND `view` becomes a `resolution.views` entry (same order; first match wins) and
each zone inside a view gets `views: [name]`; the same zone name may be defined once per
view with different files. `recursion`, `forwarders` and `type forward` zones of a BIND view
become `recursion`, `upstreams`/`resolution` and `forward_zones` of the EasyDNS view
(example in [hybrid.md](hybrid.md#views-split-horizon)). A `named.conf` with `view`
statements cannot be included directly (`check-config` reports an error) - translate the
views and include the zone statements without them.

## 7. Dynamic DNS (DHCP, ACME, nsupdate)

* `allow-update { 192.0.2.7; };` -> `update_acl: ["192.0.2.7"]` (no key).
* `allow-update { key k; };` -> `update_keys: [k]` (+ `update_acl`).
* `update-policy { ... };` -> `update_policy:` with the rules copied as strings (rule types
  `name`, `subdomain`, `wildcard`, `zonesub`, `self`, `selfsub`; Kerberos identities are not
  supported).
* Keys: copy `keys.conf` from BIND into `/etc/easydns/keys.d/` unchanged. Exception: a key with
  `algorithm hmac-md5` must be written under `keys` in YAML, or made through the API, with `allow_md5: true`
  ([primary.md](primary.md#clients-that-sign-only-with-hmac-md5-mikrotik-routeros)).

`nsupdate`, DHCP servers and ACME clients (certbot `dns-rfc2136`, acme.sh, lego) work
unchanged. A complete translated example is in [primary.md](primary.md#example-translating-a-bind-master-zone).
Every update is in `<data_dir>/audit.log`.

## 8. RPZ (response policy zones)

RPZ zones are supported: keep the zone (file or secondary feed) and list it in
`policy.rpz` - `response-policy { zone "rpz.local"; };` becomes
`policy: { rpz: [ { zone: rpz.local } ] }`, `policy nxdomain` etc. become `policy: nxdomain`.
All triggers work: QNAME, client-IP, response-IP, NSDNAME and NSIP. Details:
[policy.md](policy.md). Plain block lists (`policy.blocklists`, hosts or domain lists) are
an alternative; feeds (`url:`) are refreshed by the built-in scheduler
(`policy.update_interval`) or by `easydns blocklists update`.

## 9. DNSSEC exceptions and DNS64

* `validate-except { "corp.example"; };` becomes `recursion: { negative_trust_anchors: [corp.example] }`;
  `rndc nta -lifetime 1d broken.example` becomes `easydns dnssec nta add broken.example --minutes 1440`.
* `dns64 <prefix> { ... };` becomes `dns64:`, option by option in [dns64.md](dns64.md#from-bind).

## 10. Final checklist

- [ ] `easyconf check` clean, every zone passes `easyzone check`
- [ ] `easydiff`/AXFR comparison done for every zone
- [ ] transfers and NOTIFY verified with every secondary (`easydns zones transfers`)
- [ ] DNSSEC: `easydnssec` -> *secure* for signed zones, DS at the parent matches
- [ ] recursion not open (`easydig @PUBLIC_IP example.org` from outside -> REFUSED)
- [ ] API and metrics only on loopback / behind a firewall
- [ ] monitoring (`/metrics`), log shipping, backups of `/etc/easydns` and `/etc/easydns/data`
- [ ] rollback plan: BIND config and files untouched and startable
