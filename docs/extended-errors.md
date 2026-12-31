# Extended DNS Errors (RFC 8914)

SERVFAIL, REFUSED and NXDOMAIN do not say why. EasyDNS adds a code and a short text to such answers
when the client uses EDNS, as practically all do. `dig` prints it:

```
$ dig @192.0.2.53 ads.example.net
;; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN, id: 4711
; EDE: 15 (Blocked): (block list ads)
```

It is on by default; `server: { extended_errors: false }` turns it off.

## What is sent

| Code | Name | When |
|---|---|---|
| 3 | Stale Answer | an expired answer from the cache, because no server could be reached (`cache.serve_stale`) |
| 19 | Stale NXDOMAIN Answer | the same for a name that did not exist |
| 6 | DNSSEC Bogus | validation failed for another reason than the ones below |
| 7, 8 | Signature Expired, Signature Not Yet Valid | the signature is outside its time; for "not yet valid" check the clock of this server too |
| 9 | DNSKEY Missing | no key fits the DS record, or the keys could not be fetched |
| 10 | RRSIGs Missing | the zone is signed, but the answer is not |
| 12 | NSEC Missing | the proof that a name or type does not exist is missing |
| 14 | Not Ready | the zone is configured, but not loaded yet |
| 15 | Blocked | a block list or a response policy zone; the text names the list |
| 18 | Prohibited | recursion, a transfer, an update or NOTIFY is not allowed for this address or key |
| 20 | Not Authoritative | no such zone here |
| 21 | Not Supported | operation or class not supported |
| 22 | No Reachable Authority | recursion got no answer from any server of the zone |
| 23 | Network Error | no upstream resolver gave an answer |
| 24 | Invalid Data | the copy of a secondary zone expired |
| 29 | Synthesized | the answer was made from a validated NSEC record (RFC 8198) |

An error reported by an upstream resolver is passed on to the client. The addresses of upstreams are not
told to clients; they are in the query log and in the server log.

The text names the block list. Whoever does not want clients to read these names turns the function
off.

## Where to see it

* `ed` prints a line `EDE:`, and with `--json` the object `ede`.
* `GET /api/v1/query?name=...&type=...` returns `"ede": {"code": 15, "name": "Blocked", "text": "block list ads"}`,
  or `null`. EasyDNS Web shows it on the page "DNS lookup".
* `dig` 9.18 and `kdig` 3 show it; older versions print `OPT=15`.
