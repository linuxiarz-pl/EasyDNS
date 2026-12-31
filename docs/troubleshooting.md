# Troubleshooting

| Symptom | Check |
|---|---|
| `bind UDP ...: Address family not supported` | host without IPv6: remove `[::]` listeners (`EASYDNS_LISTEN=0.0.0.0:53`) |
| `Permission denied` on port 53 | run with `CAP_NET_BIND_SERVICE` (systemd unit / Docker image) |
| REFUSED for external names | client not in `recursion.allowed_clients` or `resolution.default: refuse` |
| REFUSED for AXFR | `transfer_acl` / `transfer_tsig_key`; `dns_xfr_out_refused_total` |
| NOTAUTH | TSIG key name/secret/algorithm mismatch or clocks differ > 300 s |
| Secondary SERVFAIL | zone expired: `easydns zones show ZONE` -> `last_error`; check primary reachability |
| "serial is not newer" on reload | increment the SOA serial of the edited zone file |
| any SERVFAIL or REFUSED | the line `EDE:` in the output of `ed` or `dig` names the reason ([extended-errors.md](extended-errors.md)) |
| SERVFAIL for one domain, others work | broken DNSSEC there: `ednssec NAME A -v`; exception: `easydns dnssec nta add DOMAIN` ([dnssec.md](dnssec.md#negative-trust-anchors-domains-that-are-not-checked)) |
| all DoH clients share one rate limit or view | proxy in front: `tls.doh_trusted_proxies` ([secure-dns.md](secure-dns.md#clients-behind-a-reverse-proxy)) |
| ANAME gives no address | `aliases` in `GET /zones/ZONE` has the error; an authoritative-only server needs `alias.resolvers` ([aname.md](aname.md)) |
| transfer over TLS fails | `last_error` of the zone; port 853 in `primaries`, the name in the certificate, `CA:FALSE` in a self-signed one; test with `ed @PRIMARY ZONE AXFR +tls +tls-hostname=NAME` |
| MikroTik cannot update (NOTAUTH) | `allow_md5: true` on the key, in YAML or through the API; same base64 secret; NTP on the router ([primary.md](primary.md#clients-that-sign-only-with-hmac-md5-mikrotik-routeros)) |
| BADCOOKIE again and again | several servers behind one address without a common `server.cookies.secret` |
| SERVFAIL with DNSSEC on | `ednssec NAME TYPE` shows the failing link; with `+cd` the data is returned unvalidated |
| `trust anchors: ...` at startup | the `recursion.trust_anchors` file must contain DS or DNSKEY records |
| API 401/403 | token reference (`env:`/`file:`/`sha256:`), role, `api.allowed_clients` |
| changes not applied after reload | see `restart_required` in the reload report |

Useful commands: `easydns check-config`, `econf check`, `ezone check`, `etrace NAME`,
`ed @server NAME +norecurse`, `ediff NAME @a @b`, `curl localhost:9090/metrics`,
`EASYDNS_LOG=debug easydns run ...`.
