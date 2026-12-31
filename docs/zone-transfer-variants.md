# Zone transfer variants (Primary <-> Secondary)

Examples use documentation names and addresses: zones `example.com`, `example.net`,
`example.org`; primary `192.0.2.10` / `2001:db8::10`; secondaries `198.51.100.20`,
`198.51.100.21`. Keys are optional; when used, secrets are references (`file:`/`env:`)
or BIND key files included from `keys.d/`.

## Is a TSIG key required?

**No.** The default - in the example configurations, in `easydns zone create` and below -
is **authorisation by IP address only**, exactly like BIND's
`allow-transfer { 198.51.100.20; }; also-notify { 198.51.100.20; };`. A TSIG key is an
**optional** extra layer that you can add at any time without changing anything else.

When the key is worth adding:

* it authenticates both directions (the secondary verifies that the zone really came from
  the primary - IP-only transfers can be spoofed or altered on the path over the Internet),
* it protects against misconfigured or shared NAT addresses,
* it signs NOTIFY.

| Situation | Suggested setup |
|---|---|
| Primary and secondary in the same private network / VPN / WireGuard tunnel | IP ACL (default) |
| Your own servers talking over the public Internet | IP ACL; optionally + TSIG |
| Third-party secondary service with many / changing addresses | TSIG (the IP list is impractical) |
| The zone must not be readable on the path, or the primary must prove who it is | TLS ([variant 11](#variant-11---optional-transfers-over-tls-xot-rfc-9103)), with IP ACL or TSIG |
| DNSSEC-signed zones | IP ACL is enough - the data is verifiable anyway |

`easydns check-config` does not require keys. It reports an error only for a dangerous
combination: transfers open to `any` address without a key.

### How EasyDNS evaluates access

| Side | Setting | Rule |
|---|---|---|
| Primary - AXFR/IXFR | `transfer_acl` only (default style) | client IP must be in the ACL |
| | `transfer_tsig_key` only | valid TSIG with that key, any IP |
| | both | valid TSIG **and** IP in the ACL |
| | neither | refused (default deny) |
| Secondary - NOTIFY | `allow_notify` (default: the `primaries` addresses) | source IP must match |
| | optional `transfer.tsig_key` | NOTIFY must be signed with that key; a correctly signed NOTIFY is accepted from any address |
| Secondary - refresh | optional `transfer.tsig_key` | SOA query, IXFR and AXFR are signed and every response message is verified |

NOTIFY only *triggers* a refresh; the secondary always checks the SOA serial on the
primaries it is configured with, so a forged NOTIFY cannot inject data.

---

## Variant 1 - IP only (default, no key)

Primary (`192.0.2.10`):
```yaml
zones:
  - name: example.com
    type: primary
    file: zones/primary/example.com.zone            # = /etc/easydns/data/zones/primary/example.com.zone
    transfer_acl: ["198.51.100.20/32", "198.51.100.21/32"]
    notify: ["198.51.100.20:53", "198.51.100.21:53"]
```
Secondary (`198.51.100.20`):
```yaml
zones:
  - name: example.com
    type: secondary
    primaries: ["192.0.2.10:53"]          # NOTIFY accepted from this address by default
    transfer: { prefer: ixfr, fallback_axfr: true }
```
The same with the CLI on the primary:
`easydns zone create example.com --ns ns1.example.com=192.0.2.10 --ns ns2.example.net --allow-transfer 198.51.100.20 --notify 198.51.100.20`.
Restricting port 53/TCP on the primary to the secondaries with a firewall is a good extra.

## Variant 2 - optional: IP ACL + TSIG key

Add the key on both sides; everything else stays as in variant 1.

Primary:
```yaml
keys:
  - { name: xfr-key, algorithm: hmac-sha256, secret: "file:/etc/easydns/keys/xfr.secret" }
  # or a key file copied from BIND:  include: ["keys.d/*.conf"]
zones:
  - name: example.com
    type: primary
    file: zones/primary/example.com.zone
    transfer_acl: ["198.51.100.20/32", "198.51.100.21/32"]
    transfer_tsig_key: xfr-key           # optional
    notify: ["198.51.100.20:53", "198.51.100.21:53"]
    notify_tsig_key: xfr-key             # optional
```
Secondary:
```yaml
keys:
  - { name: xfr-key, algorithm: hmac-sha256, secret: "file:/etc/easydns/keys/xfr.secret" }
zones:
  - name: example.com
    type: secondary
    primaries: ["192.0.2.10:53"]
    transfer: { prefer: ixfr, fallback_axfr: true, tsig_key: xfr-key }   # optional
```
Generate a secret: `head -c 32 /dev/urandom | base64 > /etc/easydns/keys/xfr.secret`.

## Variant 3 - optional: TSIG only (secondary with changing addresses)

```yaml
# primary
  - name: example.com
    type: primary
    file: zones/primary/example.com.zone
    transfer_tsig_key: xfr-key            # no transfer_acl: any address with a valid key
    notify: ["203.0.113.5:53"]
    notify_tsig_key: xfr-key
```

## Variant 4 - several primaries (failover)

```yaml
  - name: example.com
    type: secondary
    primaries: ["192.0.2.10:53", "192.0.2.11:53", "[2001:db8::10]:53"]   # tried in order
    allow_notify: ["192.0.2.10/32", "192.0.2.11/32", "2001:db8::10/128"]
    transfer: { prefer: ixfr }            # add tsig_key: xfr-key if you use a key
```
The first primary that answers the SOA query is used; on failure the next one is tried.

## Variant 5 - hidden primary

The primary is not listed in the zone's NS records and is reachable only by the
secondaries (firewall). Public servers are only the secondaries.

```yaml
# hidden primary - listens only on the management network
server: { mode: primary, listen: ["10.0.0.10:53"] }
zones:
  - name: example.com
    type: primary
    file: zones/primary/example.com.zone
    transfer_acl: ["10.0.0.20/32", "10.0.0.21/32"]
    notify: ["10.0.0.20:53", "10.0.0.21:53"]
resolution: { default: refuse }
```
The zone file's NS records list only the public secondaries; SOA MNAME may stay the
hidden name (it is informational).

## Variant 6 - chained secondaries (primary -> secondary -> secondary)

A secondary can be the source for other secondaries:
```yaml
# middle server: secondary of 192.0.2.10, primary-like source for 198.51.100.30
  - name: example.com
    type: secondary
    primaries: ["192.0.2.10:53"]
    transfer_acl: ["198.51.100.30/32"]
    notify: ["198.51.100.30:53"]          # NOTIFY is sent after each successful update
    # optional keys: transfer: { tsig_key: upstream-key }, transfer_tsig_key / notify_tsig_key: downstream-key
```
IXFR works along the chain (the middle server keeps its own journal).

## Variant 7 - polling only (no NOTIFY)

Omit `notify` on the primary. Secondaries refresh every SOA REFRESH seconds and retry every
RETRY seconds; set them in the zone's SOA accordingly (e.g. `REFRESH 300 RETRY 60`).
`easydns zones sync example.com` forces an immediate refresh.

## Variant 8 - BIND as primary, EasyDNS as secondary

Without a key (default) - BIND side:
```
zone "example.com" {
    type primary; file "/var/named/example.com.zone";
    allow-transfer { 198.51.100.20; };
    also-notify { 198.51.100.20; };
    notify-source 192.0.2.10;                        // the address EasyDNS expects NOTIFY from
    ixfr-from-differences yes;                       // IXFR also for file-edited zones
};
```
and on EasyDNS `primaries: ["192.0.2.10:53"]` with no `tsig_key`.

Optional, with a key - BIND side:
```
key "xfr-key" { algorithm hmac-sha256; secret "<base64 from xfr.secret>"; };
server 198.51.100.20 { keys { xfr-key; }; };      // NOTIFY to EasyDNS is signed
options { notify-source 192.0.2.10; };             // the address EasyDNS expects
zone "example.com" {
    type primary; file "/var/named/example.com.zone";
    allow-transfer { key xfr-key; };
    also-notify { 198.51.100.20 key xfr-key; };
    ixfr-from-differences yes;                       // IXFR also for file-edited zones
};
```
The same key file can be copied to EasyDNS unchanged (`/etc/easydns/keys.d/xfr.conf`,
included by the default configuration) and used as `tsig_key: xfr-key`.
Details and checks: [migration-from-bind.md](migration-from-bind.md).

## Variant 9 - EasyDNS as primary, BIND as secondary

Without a key: EasyDNS `transfer_acl: ["<BIND IP>/32"]`, `notify: ["<BIND IP>:53"]`; BIND:
`zone "example.com" { type secondary; primaries { 192.0.2.10; }; file "secondary/example.com.db"; };`

Optional, with a key:
```
key "xfr-key" { algorithm hmac-sha256; secret "<same base64>"; };
server 192.0.2.10 { keys { xfr-key; }; };
zone "example.com" {
    type secondary;
    primaries { 192.0.2.10 key xfr-key; };
    file "secondary/example.com.db";
};
```

## Variant 10 - optional: different keys per zone / per secondary

Keys are per zone, so different customers or providers can have separate secrets:
```yaml
keys:
  - { name: provider-a, secret: "file:/etc/easydns/keys/provider-a.secret" }
  - { name: provider-b, secret: "file:/etc/easydns/keys/provider-b.secret" }
zones:
  - { name: example.com, type: primary, file: zones/primary/example.com.zone, transfer_tsig_key: provider-a, notify: ["198.51.100.20:53"], notify_tsig_key: provider-a }
  - { name: example.net, type: primary, file: zones/primary/example.net.zone, transfer_tsig_key: provider-b, notify: ["203.0.113.7:53"],   notify_tsig_key: provider-b }
```

## Variant 11 - optional: transfers over TLS (XoT, RFC 9103)

A plain transfer shows the whole zone to everyone on the path. Over TLS it is encrypted, and the
secondary checks the certificate, so it knows that it talks to its primary. TSIG and the IP ACL work
as before and can be combined with it.

**Primary** - transfers are answered on the DoT and DoQ listeners as soon as these are on:

```yaml
tls:
  cert_file: /etc/easydns/tls/fullchain.pem
  key_file: /etc/easydns/tls/privkey.pem
  dot_listen: ["0.0.0.0:853", "[::]:853"]
zones:
  - name: example.com
    type: primary
    file: zones/primary/example.com.zone
    transfer_acl: ["198.51.100.20/32"]
    transfer_require_tls: true      # optional: refuse AXFR/IXFR of this zone over plain TCP
```

`transfer_require_tls` needs a DoT or DoQ listener and concerns only transfers; queries are answered on
every transport. It also works on a secondary that gives the zone on.

**Secondary** - `transfer.tls` turns it on; `primaries` then need the TLS port:

```yaml
zones:
  - name: example.com
    type: secondary
    primaries: ["192.0.2.10:853"]
    transfer:
      tls:
        name: ns1.example.com                       # must be in the certificate of the primary
        # ca_file: /etc/easydns/tls/primary-ca.pem  # private CA, or the self-signed certificate
        # pin_sha256: ["sha256/<base64>"]           # keys that are accepted
```

| Certificate of the primary | Set |
|---|---|
| public CA (Let's Encrypt) | `name` |
| private CA | `name`, `ca_file` |
| self-signed | `name`, and `ca_file` with a copy of it **or** `pin_sha256` |
| pinned in addition to a CA | `name`, `ca_file`, `pin_sha256`: both must be right |

With `pin_sha256` and no `ca_file` the key alone decides: neither name nor end date nor issuer is
checked, so a renewed certificate with the same key keeps working.

* SOA queries, AXFR, IXFR and relayed UPDATEs of the zone all use TLS 1.3 with ALPN `dot`. There is
  **no fallback** to plain TCP: when the certificate is wrong, the zone is not refreshed and
  `last_error` (`easydns zones show`, API, panel) gives the reason.
* NOTIFY stays plain UDP. It carries only the zone name and serial and only starts a refresh.
* `ca_file` is read again at each refresh, so a new certificate needs no reload.
* All `primaries` of a zone must have a certificate for the same `name`, or keys in `pin_sha256`.
* The transfer list shows such peers with "(TLS)".

**Make a self-signed certificate** for the primary. `CA:FALSE` matters: openssl makes a CA certificate
otherwise, which is not accepted as the certificate of a server.

```bash
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
  -subj /CN=ns1.example.com -addext subjectAltName=DNS:ns1.example.com \
  -addext basicConstraints=critical,CA:FALSE -keyout privkey.pem -out fullchain.pem
# its pin
openssl x509 -in fullchain.pem -pubkey -noout | openssl pkey -pubin -outform der \
  | openssl dgst -sha256 -binary | base64
```

**Test it** from the secondary: `ed @192.0.2.10 example.com AXFR +tls +tls-hostname=ns1.example.com`
(with `+tls-ca=FILE` for a private one).

**BIND 9.18 or newer as secondary:**
```
tls easydns { ca-file "/etc/bind/primary-ca.pem"; remote-hostname "ns1.example.com"; protocols { TLSv1.3; }; };
zone "example.com" { type secondary; primaries { 192.0.2.10 port 853 tls easydns; }; file "secondary/example.com.db"; };
```

**BIND as primary:**
```
tls local { cert-file "/etc/bind/fullchain.pem"; key-file "/etc/bind/privkey.pem"; protocols { TLSv1.3; }; };
options { listen-on port 853 tls local { any; }; };
zone "example.com" { type primary; file "example.com.zone"; allow-transfer port 853 transport tls { 198.51.100.20; }; also-notify { 198.51.100.20; }; };
```

**Knot DNS as secondary** (needs a version with `tls` for remotes; compare with its manual):
```
remote:
  - { id: easydns, address: 192.0.2.10@853, tls: on, cert-hostname: [ns1.example.com], ca-file: [/etc/knot/primary-ca.pem] }
zone:
  - { domain: example.com, master: easydns, acl: notify }
```

The exchange with BIND 9.20 in both directions is tested by `scripts/test-interop.sh`; the Knot part of
that script has not been run yet.

## Key rotation (only when you use keys)

A zone accepts one transfer key at a time, so rotate in this order:
1. add the new key (`xfr-key-2`) to `keys:` on both sides and reload;
2. switch the **secondary** to `tsig_key: xfr-key-2` and the **primary** to
   `transfer_tsig_key: xfr-key-2` / `notify_tsig_key: xfr-key-2` in one maintenance step
   (reload both; a failed refresh in between is retried after RETRY and the zone keeps
   being served);
3. remove the old key.
To avoid the short window, temporarily use variant 1 (IP only) during the switch.

## Splitting zone definitions into files

With many zones keep one file per zone or per customer:
```yaml
# /etc/easydns/config.yaml
include: ["zones.d/*.yaml"]
```
See [configuration.md](configuration.md#include-files).
