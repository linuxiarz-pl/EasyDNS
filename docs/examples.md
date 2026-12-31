# Example configurations

Complete, working configurations for common setups are in
[`config/examples/`](../config/examples/). Each directory has a commented `config.yaml`
(or several) and the zone files it uses. They are checked with the real tools by
`scripts/check-examples.sh` (`easydns check-config` for every configuration, `ezone check`
for every zone file), so they match the current version.

All addresses are documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24,
2001:db8::/32) and all names are `example.*` - replace them with yours.

| # | Directory | Shows |
|---|---|---|
| 01 | [01-signed-zone](../config/examples/01-signed-zone/) | DNSSEC: NSEC3, ECDSA P-256, KSK+ZSK, automated rollover, CDS/CDNSKEY; SPF, DMARC, DKIM, CAA, SRV, TLSA (DANE), SSHFP, wildcard |
| 02 | [02-reverse-ipv4](../config/examples/02-reverse-ipv4/) | IPv4 reverse zones, `$GENERATE` for PTR ranges, PTR updates from DHCP, RFC 2317 classless delegation of a /26 |
| 03 | [03-reverse-ipv6](../config/examples/03-reverse-ipv6/) | `ip6.arpa` for a /48, nibble names, `$ORIGIN` per /64, generated ranges, DDNS with TSIG for DHCPv6, delegation of a /56 |
| 04 | [04-catalog-secondaries](../config/examples/04-catalog-secondaries/) | catalog zones (RFC 9432): producer and consumer, TSIG with a BIND key file, the same for a BIND secondary |
| 05 | [05-split-horizon](../config/examples/05-split-horizon/) | views: internal/guest/external answers for the same zone, recursion per view, guests through a DoT forwarder |
| 06 | [06-filtering-resolver](../config/examples/06-filtering-resolver/) | validating resolver, RFC 5011, RFC 8198, block lists with the built-in scheduler, RPZ (local + feed), per-subnet rules, RRL, persistent cache |
| 07 | [07-encrypted-dns](../config/examples/07-encrypted-dns/) | DoT, DoQ, DoH, DoH3 listeners; DoT/DoQ/DoH/DoH3 upstreams with certificate pinning; conditional forwarding over DoT |
| 08 | [08-ddns-acme-dhcp](../config/examples/08-ddns-acme-dhcp/) | dynamic updates with `update-policy` rules: ACME DNS-01 (wildcard certificates), DHCP forward and reverse, IP-only updates |
| 09 | [09-hidden-primary-bind](../config/examples/09-hidden-primary-bind/) | hidden primary with BIND secondaries, zones from `named.conf` included unchanged, UPDATE forwarding |
| 10 | [10-small-office](../config/examples/10-small-office/) | hybrid box: local zone + reverse, `/etc/hosts`, Active Directory forwarding, DoT upstreams, block list, API only on the control socket |
| 11 | [11-alias-and-tls-transfers](../config/examples/11-alias-and-tls-transfers/) | ANAME at the zone apex, transfers only over TLS (primary and secondary), DNS Cookies with a common secret, one record updated by a MikroTik with HMAC-MD5 |
| 12 | [12-ipv6-only-network](../config/examples/12-ipv6-only-network/) | DNS64 for a network without IPv4, DoH behind nginx with the real client addresses, a DNSSEC exception, RPZ rules by name server |

## Using an example

```bash
sudo cp config/examples/01-signed-zone/config.yaml /etc/easydns/config.yaml
sudo cp config/examples/01-signed-zone/zones/*.zone /etc/easydns/data/zones/primary/
sudo chown easydns:easydns /etc/easydns/data/zones/primary/*.zone
sudo easydns check-config          # errors stop here, nothing is changed
sudo systemctl restart easydns     # or: sudo easydns reload
sudo easydns status
```

Files named `keys.d/*` and the key statements in `named.conf.local` contain **example
secrets**: create your own (`tsig-keygen -a hmac-sha256 <name>`) before use.

## Highlights

### Reverse DNS for IPv4

```
$ORIGIN 2.0.192.in-addr.arpa.
10      IN PTR  www.example.com.                       ; 192.0.2.10
$GENERATE 100-199 $ PTR dhcp-$.example.com.            ; 192.0.2.100-199
$GENERATE 200-209 $ PTR pc-${-199,3,d}.example.com.    ; pc-001 ... pc-010
```

Classless delegation (RFC 2317) of 203.0.113.64/26 - in the /24 zone:

```
64/26   IN NS   ns1.example.com.
$GENERATE 64-127 $ CNAME $.64/26
```

and the customer's zone is `64/26.113.0.203.in-addr.arpa` (the slash is accepted in zone
names and owner names, as in BIND).

### Reverse DNS for IPv6

The reverse name of an address is its 32 hex digits, reversed, one per label:

```bash
python3 -c 'import ipaddress; print(ipaddress.ip_address("2001:db8:1::53").reverse_pointer)'
# 3.5.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.1.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa
```

For the /48 `2001:db8:1::/48` the zone is `1.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa`; with an
`$ORIGIN` per /64 the owner names shrink to 16 nibbles:

```
$ORIGIN 0.0.0.0.1.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.        ; 2001:db8:1:0::/64
3.5.0.0.0.0.0.0.0.0.0.0.0.0.0.0  IN PTR ns3.example.com.  ; 2001:db8:1::53
$GENERATE 0-15 ${0,1,x}.0.1.0.0.0.0.0.0.0.0.0.0.0.0.0 PTR host-10${0,1,x}.example.com.
```

Check: `easydig -x 2001:db8:1::53`, and `eptr 2001:db8:1::53 --check` (forward-confirmed:
the PTR name must resolve back to the address).

### DNSSEC in five lines

```yaml
dnssec:
  keys_dir: /etc/easydns/data/keys/example.com
  algorithm: ecdsap256
  denial: nsec3
  zsk_lifetime: 90d
  ksk_lifetime: 365d
```

then `easydns dnssec ds --zone example.com --dir /etc/easydns/data/keys/example.com` for
the registrar. Full guide: [dnssec.md](dnssec.md).

### Dynamic updates limited to what a key needs

```yaml
update_keys: [acme, dhcp]
update_policy:
  - "grant acme wildcard _acme-challenge.example.com. TXT"
  - "grant dhcp subdomain dhcp.example.com. A AAAA DHCID"
```

### Administration without a port

```yaml
api: { tcp: false }      # only <data_dir>/control.sock; `sudo easydns status` works
```

The control socket always lives in the data directory (`<data_dir>/control.sock`): change
`server.data_dir` and the socket moves with it - the CLI reads the same configuration and
finds it. A different place: `api: { socket: /run/easydns/control.sock }` (absolute path;
at most 107 bytes, the limit of UNIX socket names). With the packaged systemd unit the server
may only write below `/etc/easydns/data`; for `/run/easydns` add `RuntimeDirectory=easydns`
and `ReadWritePaths=/run/easydns` in a drop-in (`systemctl edit easydns`).
