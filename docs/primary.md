# Primary (master)

A primary serves zones from zone files (BIND format) stored in
`/etc/easydns/data/zones/primary/`, sends NOTIFY to its secondaries, serves AXFR/IXFR and accepts
RFC 2136 dynamic updates when allowed.

## Quick start

```bash
easydns zone create example.com --ns ns1.example.com=192.0.2.10 --ns ns2.example.net \
    --ip 192.0.2.80 --allow-transfer 198.51.100.20 --notify 198.51.100.20 --reload
```
This writes `/etc/easydns/data/zones/primary/example.com.zone` and
`/etc/easydns/zones.d/example.com.yaml` (see [cli-tools.md](cli-tools.md#creating-a-zone)).

## Zone definition

```yaml
zones:
  - name: example.com
    type: primary
    file: zones/primary/example.com.zone            # relative to data_dir -> /etc/easydns/data/zones/primary/example.com.zone
    transfer_acl: ["198.51.100.20/32"]      # secondaries allowed to AXFR/IXFR (default: nobody)
    notify: ["198.51.100.20:53"]            # NOTIFY after every change
    serial_strategy: increment              # increment | unixtime | date (YYYYMMDDnn)
    journal_size: 100                       # IXFR history
    # optional:
    # transfer_tsig_key: xfr-key            # also require a TSIG key for transfers
    # notify_tsig_key: xfr-key              # sign NOTIFY
    # dnssec: { keys_dir: /etc/easydns/data/keys/example.com }   # see dnssec.md
    # catalog_member: catalog.example       # provision it on secondaries (secondary.md)
```

No key is needed: transfers are authorised by the secondaries' IP addresses. All
variants (with or without TSIG, hidden primary, BIND interop) are in
[zone-transfer-variants.md](zone-transfer-variants.md).

* **Loading/validation:** exactly one SOA at the apex, NS at the apex, no CNAME with other
  data, no out-of-zone data, class IN. Errors abort startup (or keep the old version on reload).
* **Changing a zone file:** edit, increase the serial, `easydns reload`. A changed file with a
  serial that is not RFC 1982-newer is rejected and the old zone keeps being served.
* **API / DDNS changes** bump the serial automatically, write the zone file atomically,
  publish the new snapshot, append the diff to the IXFR journal and send NOTIFY.
* **AXFR/IXFR:** TCP only for AXFR; IXFR over UDP answers the SOA (client retries over TCP).
  IXFR uses the journal; if the client's serial is not in the journal an AXFR-style response
  is sent (RFC 1995 fallback). With TSIG every message of the stream is signed.
* **Wildcards** (RFC 4592), **empty non-terminals**, **delegations with glue**, **DS at the cut**,
  additional-section processing for MX/NS/SRV targets.
* Transfer statistics: `GET /api/v1/zones/{zone}/transfers`, `easydns zones transfers <zone>`.
* Queries are answered for everyone (`allow-query { any; }` is the default for
  authoritative data); recursion is a separate, ACL-restricted function.

## Zone file extras: `$GENERATE`, DNAME

`$GENERATE` (BIND syntax) is expanded when the zone is loaded:

```
$ORIGIN example.com.
$GENERATE 1-100     host-$       A     192.0.2.$          ; host-1 ... host-100
$GENERATE 0-15/5    dhcp-${0,3,d} A    10.0.0.$           ; dhcp-000, dhcp-005, dhcp-010, dhcp-015
$GENERATE 1-254     $.2.0.192.in-addr.arpa. PTR  host-$.example.com.
$GENERATE 10-12     srv${-9,2,x}  CNAME s$                ; srv01 -> s10 ... (offset -9, width 2, hex)
```

Modifiers `${offset,width,base}` with base `d o x X n N`; at most 65 536 records per
directive. A zone changed through the API or DDNS is written back expanded.

DNAME (RFC 6672) redirects a whole subtree:

```
old         IN DNAME  new.example.com.
www.new     IN A      192.0.2.9
```

`www.old.example.com A` is answered with the DNAME, a synthesised CNAME
(`www.old -> www.new`) and the A record; when the synthesised name would be longer than
255 octets the answer is YXDOMAIN. The resolver follows DNAME chains and validates them
in signed zones. Check: `easydig www.old.example.com A`.

### ANAME (ALIAS): the apex as an alias

```
@  300  IN  ANAME  customer-17.cdn.example.net.
```

Answered with the A and AAAA records of the target, next to MX, TXT and the rest of the apex.
The server looks the target up again as its TTL runs out and publishes a new version of the zone
when the addresses change. Everything about it: [aname.md](aname.md).

## Dynamic updates (RFC 2136)

Dynamic updates are off until one of three models is configured per zone. They work
with standard clients: `nsupdate`, ISC/Kea DHCP, certbot `dns-rfc2136`, acme.sh
`dns_nsupdate`, lego `rfc2136`, Home Assistant, routers with RFC 2136 DDNS.

| Model | Configuration | BIND equivalent |
|---|---|---|
| **IP only, no key** | `update_acl: [addresses]` (alias `allow_update`) | `allow-update { 192.0.2.7; };` |
| **Key, whole zone** | `update_keys: [key]` (+ optional `update_acl`) | `allow-update { key k; };` |
| **Per-record rules** | `update_policy: ["grant ...", ...]` (+ optional `update_acl`) | `update-policy { grant ...; };` |

`update_policy` and `update_keys` cannot be combined (as in BIND). When `update_acl` is
set together with keys or a policy, the source address must match **as well**.
Every accepted and refused update is written to the audit log
(`<data_dir>/audit.log`, `GET /api/v1/audit`) and counted in `dns_updates_total` / `dns_updates_refused_total`.

### Model 1 - IP-based updates, no keys

```yaml
  - name: example.com
    type: primary
    file: zones/primary/example.com.zone
    update_acl: ["198.51.100.50", "203.0.113.2"]   # these hosts may change any record
```
```bash
nsupdate <<'EOF'
server 192.0.2.10
zone example.com
update delete host.example.com A
update add host.example.com 300 A 192.0.2.77
send
EOF
```
Unsigned updates are trusted by source address only. UDP source addresses can be spoofed
on networks without anti-spoofing filters, so keep the list short (single hosts, not
networks), limit port 53 with a firewall, or use a key for anything reachable from the
Internet. `easydns check-config` refuses `update_acl: [any]` without a key.

### Model 2 - one key for the whole zone

```yaml
  - name: example.com
    type: primary
    file: zones/primary/example.com.zone
    update_keys: [ddns-key]
    update_acl: ["192.168.1.0/24"]       # optional extra restriction
```

### Model 3 - per-record rules (`update_policy`, BIND `update-policy`)

Rules are written exactly as in BIND (without the trailing `;`):

```
grant|deny <key name> <rule type> [<name>] [<types> ...]
```

| Rule type | Matches records whose owner is... | Needs `<name>` |
|---|---|---|
| `name` | exactly `<name>` | yes |
| `subdomain` | `<name>` or anything below it | yes |
| `wildcard` | anything strictly below `<name>` (written `*.dyn.example.com.`) | yes |
| `zonesub` | anywhere in the zone | no |
| `self` | equal to the key name | no (BIND's placeholder `*` is accepted) |
| `selfsub` | the key name or below it | no |

* Types: a list such as `TXT` or `A AAAA DHCID` (case-insensitive; `TYPE<n>` for others). No list = every type except
  SOA, NS, RRSIG, NSEC, NSEC3 (as in BIND); `ANY` = every type, including deleting all
  RRsets at a name.
* Identity: the TSIG key name; `*` = any key known to the server.
* Every record of an update must be granted; the **first matching rule** decides
  (`deny` rules can carve out exceptions). Unsigned updates are refused.
* Not supported: Kerberos/GSS identities (`krb5-*`, `ms-*`), `tcp-self`, `6to4-self`,
  `external` - `check-config` reports them as errors instead of ignoring them.

### Keys and rules through the API

A device that keeps its own name up to date needs a key and a rule. Both can be made while the server
runs, without editing files, also for a zone that is defined in a file:

```bash
easydns keys create office.example.com                       # prints the secret, once
S="sudo curl -s --unix-socket /etc/easydns/data/control.sock -H Content-Type:application/json"
$S -X PUT -d '{"rules":["grant office.example.com name office.example.com. A AAAA"]}' \
   http://localhost/api/v1/zones/example.com/update-rules
easydns keys list                                            # names and where they are used
easydns keys rotate office.example.com                       # new secret; the old one ends at once
easydns keys delete office.example.com                       # refused while a zone uses it
```

* The secret is shown in the answer that makes it and never again. It is stored in
  `<data_dir>/tsig-keys/`, readable by the server's user only. Lost secret: `rotate`.
* `PUT` replaces the rules made through the API. Rules from the file stay and are looked at first.
* A rule must name a key that exists and a name inside the zone; `grant *` (every key) is only possible in a file.
* Refused for a zone with `update_keys`, whose holders may change everything anyway, and for one that takes
  unsigned updates by address alone: a rule would end these. Write `update_policy` in the file there.
* Old devices such as MikroTik: `easydns keys create router1 --algorithm hmac-md5 --allow-md5`, see below.
* If the same key name appears in a file later, the file wins.

### Clients that sign only with HMAC-MD5 (MikroTik RouterOS)

HMAC-MD5 is refused by default. Some devices know nothing else: RouterOS `/tool dns-update`, old
routers, printers and DHCP servers. For them it can be allowed **for one key**:

```yaml
keys:
  - { name: router1, algorithm: hmac-md5, secret: "file:/etc/easydns/keys/router1.secret", allow_md5: true }
zones:
  - name: example.com
    type: primary
    file: zones/primary/example.com.zone
    update_policy: ["grant router1 name office.example.com. A"]   # this one record, nothing else
```

* `allow_md5: true` belongs to the key, there is no switch for the whole server. Without it
  `check-config` reports an error for an MD5 key and the server refuses its signatures.
* The key must be defined under `keys` in YAML or be made through the API with `allow_md5: true`. A key file in BIND format (`keys.d/*.conf`) cannot
  allow MD5, so that a copied file does not bring it in unnoticed.
* `check-config` keeps a warning about each such key. No practical forgery of HMAC-MD5 is known, but
  it is outdated; give the key only the record it needs (`update_policy`), and add `update_acl` when
  the device has a fixed address. All other clients should get HMAC-SHA256.
* The names `hmac-md5` and `hmac-md5.sig-alg.reg.int` mean the same.

Create the secret, on the EasyDNS server:

```bash
install -m 0640 -o root -g easydns /dev/null /etc/easydns/keys/router1.secret
openssl rand -base64 16 > /etc/easydns/keys/router1.secret
easydns check-config && easydns reload
```

On the MikroTik (`name` is relative to `zone`; the router sends to TCP port 53 of the server and
replaces all A records of the name):

```
/tool/dns-update dns-server=192.0.2.10 zone=example.com name=office address=198.51.100.20 ttl=300 key-name=router1 key="BASE64-FROM-THE-FILE"
```

For a changing address, a script run by the scheduler (WAN interface `ether1`):

```
/system/script/add name=dns-update policy=read,write,test source={
  :local ip [/ip/address/get [find interface="ether1" disabled=no] address]
  :set ip [:pick $ip 0 [:find $ip "/"]]
  :local old ""
  :do { :set old [:tostr [:resolve "office.example.com" server=192.0.2.10]] } on-error={}
  :if ($ip != $old) do={
    /tool/dns-update dns-server=192.0.2.10 zone=example.com name=office address=$ip ttl=300 key-name=router1 key="BASE64-FROM-THE-FILE"
    :log info "dns-update: office.example.com is now $ip"
  }
}
/system/scheduler/add name=dns-update interval=5m on-event="/system/script/run dns-update"
```

The script needs one address on the interface. Behind the NAT of a provider the interface has a
private address; use `[/ip/cloud/get public-address]` there.

The same update by hand, to test the key without the router:

```bash
nsupdate -y "hmac-md5:router1:$(cat /etc/easydns/keys/router1.secret)" <<'EOF'
server 192.0.2.10
zone example.com
update delete office.example.com A
update add office.example.com 300 A 198.51.100.20
send
EOF
```

A refused update answers REFUSED (the rule does not cover the record), or NOTAUTH: BADKEY means that
the key name or algorithm is not known here, BADSIG a different secret, BADTIME clocks more than 300 s
apart (set NTP on the router). Each update is in the audit log as `dns-update` by `tsig:router1`.

#### Example: translating a BIND master zone

BIND (names and addresses changed to documentation examples):
```
zone "example.com" {
        type master;
        file "/etc/bind/example.com.conf";
        notify yes;
        allow-transfer { 198.51.100.10; 198.51.100.11; 203.0.113.20; 127.0.0.1; };
        also-notify { 198.51.100.11; 203.0.113.20; };
        update-policy {
           grant wildcard.h.example.com. zonesub TXT;
           grant wildcard.h.example.com. name _acme-challenge.app1.h.example.com. TXT;
           grant certbot-key. name _acme-challenge.example.com. txt;
           grant certbot-key. name _acme-challenge.ns1.example.com. txt;
           grant ddns.example.com. name h.ddns.example.com. A;
        };
        allow-query { any; };
};
```

EasyDNS - `/etc/easydns/zones.d/example.com.yaml`:
```yaml
- name: example.com
  type: primary
  file: zones/primary/example.com.zone        # copy of /etc/bind/example.com.conf into /etc/easydns/data/zones/primary/
  transfer_acl: ["198.51.100.10", "198.51.100.11", "203.0.113.20", "127.0.0.1"]
  notify: ["198.51.100.11:53", "203.0.113.20:53"]   # notify yes + also-notify
  update_policy:
    - "grant wildcard.h.example.com. zonesub TXT"
    - "grant wildcard.h.example.com. name _acme-challenge.app1.h.example.com. TXT"
    - "grant certbot-key. name _acme-challenge.example.com. TXT"
    - "grant certbot-key. name _acme-challenge.ns1.example.com. TXT"
    - "grant ddns.example.com. name h.ddns.example.com. A"
  # update_acl: ["198.51.100.50"]    # optional: additionally require these source addresses
```
`allow-query { any; }` needs no setting (authoritative answers are public by default).

The keys named in the rules are copied from BIND **unchanged** into
`/etc/easydns/keys.d/` (the default configuration includes `keys.d/*.conf`):
```bash
cp /etc/bind/keys.conf /etc/easydns/keys.d/keys.conf
chown root:easydns /etc/easydns/keys.d/keys.conf && chmod 640 /etc/easydns/keys.d/keys.conf
```
```
# /etc/easydns/keys.d/keys.conf - BIND syntax, as is
key "wildcard.h.example.com" {
        algorithm hmac-sha512;
        secret "base64-secret";
};
key "certbot-key" { algorithm hmac-sha256; secret "base64-secret"; };
```
Only `key { algorithm; secret; };` statements are read from such files (comments `#`,
`//`, `/* */` are fine); anything else is reported with its line number. Key names are
compared as DNS names, so `certbot-key` and `certbot-key.` are the same key.
`check-config` warns when a key file is world-readable.

Clients keep working without changes, e.g. certbot:
```ini
# /etc/letsencrypt/rfc2136.ini
dns_rfc2136_server = 192.0.2.10
dns_rfc2136_name = certbot-key.
dns_rfc2136_secret = base64-secret
dns_rfc2136_algorithm = HMAC-SHA256
```
and `nsupdate -k /etc/bind/keys/ddns.key` (or `-y hmac-sha512:ddns.example.com:secret`).

Validation (`easydns check-config`) reports unknown keys, unsupported rule types, record
types it does not know and rules whose name lies outside the zone.
