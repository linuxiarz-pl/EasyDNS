# DNS64: names for clients that have only IPv6

A network without IPv4 reaches the IPv4 Internet through a **NAT64** gateway: the gateway translates
addresses that lie in a certain IPv6 prefix. DNS64 (RFC 6147) is the other half. When a name has no
AAAA record, EasyDNS puts the IPv4 address into that prefix and answers with the result:

```
www.example.com  A     192.0.2.33
www.example.com  AAAA  64:ff9b::c000:221        made by EasyDNS for clients of the rule
```

EasyDNS does not translate packets. The gateway is separate: Jool or Tayga on Linux, `pf` with `af-to` on
OpenBSD, or the router.

## Configuration

```yaml
dns64:
  - clients: ["2001:db8:64::/64"]       # who gets such addresses; `acl:<name>` works too
    prefix: 64:ff9b::/96                # default; the same prefix as in the gateway
    exclude: ["::ffff:0:0/96"]          # default; real AAAA records in these networks do not count
    exclude_ipv4: ["10.0.0.0/8"]        # default: none; IPv4 addresses that are not translated
    break_dnssec: false                 # default
recursion:
  allowed_clients: ["2001:db8:64::/64"] # they also have to be allowed to resolve
```

* Several rules are possible, for example two networks with a gateway each. The first one whose `clients` match counts.
* The prefix must have a length of 32, 40, 48, 56, 64 or 96 bits. `64:ff9b::/96` is the well-known one of
  RFC 6052; it must not be used for private IPv4 addresses, so list these in `exclude_ipv4`, or use a
  prefix of your own.
* A change takes effect with `easydns reload`.

## What is answered

| Question of a client of the rule | Answer |
|---|---|
| AAAA, the name has a real one | the real one, nothing is made up |
| AAAA, only A exists | one address for each A record |
| AAAA through a CNAME | the CNAME, then the addresses of its target |
| AAAA, all real ones are in `exclude` | as if there were none |
| AAAA, the name does not exist | NXDOMAIN |
| A and all other types | unchanged |
| PTR of an address in the prefix | a CNAME to the `in-addr.arpa` name of the IPv4 address, and its PTR |

It works for resolved and forwarded names and for the zones of this server. The TTL is that of the
A record, but not longer than the empty answer for AAAA would have been kept. Other clients see
nothing of it, and answers for the two groups are cached separately. Block lists and RPZ apply as usual.

## DNSSEC

A made-up address has no signature. The resolver validates the A record itself, so clients that trust
it lose nothing; the answer has no AD flag. A client that validates **itself** (DO and CD set, or DO for a
signed name) would take the address for a forgery, so it gets the true, empty answer and can do the translation on
its own. `break_dnssec: true` gives these clients made-up addresses as well.

## Checking it

```bash
easydig @2001:db8::53 ipv4only.arpa AAAA +short          # 64:ff9b::c000:aa and 64:ff9b::c000:ab
easydig @2001:db8::53 www.example.com AAAA               # from a client of the rule
easydig @2001:db8::53 -x 64:ff9b::c000:221
```

`ipv4only.arpa` is the name by which phones and computers find out the prefix (RFC 7050).

Nothing happens: the client is not in `clients` (behind NAT66 or a proxy it has another address), the
name has a real AAAA record, or the A record is in `exclude_ipv4`. Addresses are given but
connections fail: the prefix differs from that of the gateway, or it is not routed there.

## Cost

Without a `dns64` section nothing changes. With one, only questions for AAAA from its clients that
have no real address need a second lookup, for A; both answers are cached.

## From BIND

| BIND | EasyDNS |
|---|---|
| `dns64 64:ff9b::/96 { clients { a; }; };` | `dns64: [ { prefix: 64:ff9b::/96, clients: ["acl:a"] } ]` |
| `mapped { !10/8; any; };` | `exclude_ipv4: ["10.0.0.0/8"]` |
| `exclude { ... };` | `exclude: [...]` |
| `break-dnssec yes;` | `break_dnssec: true` |
| `suffix`, `recursive-only`, `dns64-server`, `dns64-contact` | not available |
