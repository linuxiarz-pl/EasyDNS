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
| SERVFAIL with DNSSEC on | `ednssec NAME TYPE` shows the failing link; with `+cd` the data is returned unvalidated |
| `trust anchors: ...` at startup | the `recursion.trust_anchors` file must contain DS or DNSKEY records |
| API 401/403 | token reference (`env:`/`file:`/`sha256:`), role, `api.allowed_clients` |
| changes not applied after reload | see `restart_required` in the reload report |

Useful commands: `easydns check-config`, `econf check`, `ezone check`, `etrace NAME`,
`ed @server NAME +norecurse`, `ediff NAME @a @b`, `curl localhost:9090/metrics`,
`EASYDNS_LOG=debug easydns run ...`.
