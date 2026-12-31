# CLI: `easydns` and EasyDNS Tools

### 0.1.9 filtering and query-log commands

`easydns blocklists list|show <id>|stats [id]|validate <id>|enable <id>|disable <id>|remove <id>|refresh [id] [--all] [--force]|job <job-id>` operates through the API. Add with `easydns blocklists add --id ads --name Ads --url https://example.net/ads.txt --format auto --interval 12h`; edit with `blocklists set <id> --name ...`. Existing `blocklists update [--force]` is an offline downloader; `blocklists refresh` is the online job API. `easydns policy show|validate|test --name ... --client ... [--type A]|enable|disable|action <nxdomain|nodata|refused|null|address>|clients` manages policy. `easydns logging status|query enable|query disable|query stats|query tail [--limit N] [--qname DOMAIN]|query reopen|query set-path PATH|query set-format FORMAT|query set-anonymization BOOLEAN` manages the separate writer. All CLI operations target the daemon via control socket when present; see [blocklists.md](blocklists.md) and [query-logging.md](query-logging.md).


## easydns

```
easydns run [--listen ADDR]... [--log-level L] [--data-dir D]
easydns check-config | config validate | config show
easydns status | version | query NAME [TYPE] | reload
easydns zone create ZONE [--ns NAME[=IP]]... [--ip IP]... [--email E] [--allow-transfer IP]...
                         [--notify IP]... [--allow-update IP]... [--ttl S] [--dry-run] [--force] [--reload]
easydns zones list|show|sync|notify|transfers|records ZONE      (`zone` is an alias of `zones`)
easydns cache clear [--domain D] | cache stats
easydns upstreams list
easydns blocklists update [--force] | blocklists status        easydns root-hints update
easydns backup create [-o FILE] [--no-keys] | verify FILE | restore FILE [--dry-run|--to DIR|--yes] | list
easydns dnssec keygen --zone Z --dir D [--role csk|ksk|zsk] [--algorithm ed25519]
easydns dnssec ds --zone Z --dir D | dnssec ds-seen --zone Z --dir D --tag N
easydns dnssec nta list | nta add DOMAIN [--minutes 1440] [--reason TEXT] | nta remove DOMAIN
easydns keys list | create NAME [--algorithm hmac-sha256] [--allow-md5] | rotate NAME | delete NAME
easydns hash-token TOKEN         easydns tools
easydns completions bash|zsh|fish|elvish|powershell      easydns man
```
Global: `-c/--config` (default `/etc/easydns/config.yaml`), `--api URL`, `--token`
(`EASYDNS_API_TOKEN`), `--json`.
Exit codes: 0 ok, 1 operation failed, 2 invalid usage/configuration, 3 API unreachable.

**No port, no key needed locally.** Commands that talk to the running server (`status`,
`reload`, `zones ...`, `cache ...`, `query`) use the control socket `<data_dir>/control.sock`
(0.1.4): no TCP port, no token - the socket's file permissions (root and the `easydns`
group) decide, and every change is audited with your UID. So after installation
`sudo easydns status` simply works; add your admin user to the `easydns` group to drop
`sudo`. Without the socket (older server, `api.socket: null`, or `--api URL` given) the CLI
uses the TCP API on `127.0.0.1:9953` with the local control token
(`<data_dir>/control.token`) or `--token`, as before.

`easydns keys` makes and renews TSIG keys ([primary.md](primary.md#keys-and-rules-through-the-api)); the secret is
printed once. `easydns dnssec nta` lists the domains whose DNSSEC the resolver does not check
([dnssec.md](dnssec.md#negative-trust-anchors-domains-that-are-not-checked)). Both work on the running server, without a reload.

### Creating a zone

`easydns zone create` writes a minimal, valid primary zone - SOA, NS, glue for in-zone
name servers and optional apex addresses - into `<data_dir>/zones/primary/<zone>.zone`
(`/etc/easydns/data/zones/primary/`) and its definition into `/etc/easydns/zones.d/<zone>.yaml`.
The zone is parsed and validated before anything is written; existing files are never
overwritten without `--force`.

```bash
# name servers inside the zone need an address (glue)
easydns zone create example.com --ns ns1.example.com=192.0.2.10 --ns ns2.example.net --ip 192.0.2.80
# external name servers only, mailbox, secondary allowed to transfer + NOTIFY, reload at once
easydns zone create example.org --ns ns1.example.net --ns ns2.example.net \
    --email dns-admin@example.net --allow-transfer 198.51.100.20 --notify 198.51.100.20 --reload
# preview only
easydns zone create example.net --ns ns.example.org --dry-run
```

Result for the first command:
```
; example.com. - created by `easydns zone create`
$ORIGIN example.com.
$TTL 3600
@	IN SOA ns1.example.com. hostmaster.example.com. (
		2026112201 ; serial
		3600       ; refresh
		900        ; retry
		1209600    ; expire
		300 )      ; negative TTL
@	IN NS  ns1.example.com.
@	IN NS  ns2.example.net.
ns1	IN A    192.0.2.10
@	IN A    192.0.2.80
```
```yaml
# /etc/easydns/zones.d/example.com.yaml
- name: example.com
  type: primary
  file: zones/primary/example.com.zone
```

| Option | Meaning (default) |
|---|---|
| `--ns NAME[=IP]` | name server, repeatable (`ns1.<zone>`; in-zone names need `=IP` unless `--ip` is given) |
| `--ip IP` | `@ A`/`@ AAAA`, repeatable; also glue for a default `ns1` without its own address |
| `--email` | SOA mailbox (`hostmaster@<zone>`) |
| `--ttl` | `$TTL` (3600) |
| `--allow-transfer IP` | `transfer_acl` - secondaries allowed to transfer, **no key needed** |
| `--notify IP[:PORT]` | secondaries to NOTIFY |
| `--allow-update IP` | RFC 2136 updates from these addresses without a key |
| `--no-config` | write only the zone file and print the definition |
| `--dry-run`, `--force`, `--reload` | preview / overwrite / reload the server afterwards |

Serial: `YYYYMMDD01`. Files are created mode 0640 and, when run as root, owned by the
owner of the data directory (the `easydns` user), so the server can later write DDNS and
API changes. Then add records to the file and run `easydns reload` (or use the REST API).

## Tools

Every tool has a short and a long binary name, `--help`, `--version`, `--json` where the
output is structured. Exit codes: 0 success (a DNS answer, also NXDOMAIN for `ed`),
1 usage error / negative result (eh, eptr) / differences (ediff), 9 no reply, 10 internal error.

| Tool | Replaces | Examples |
|---|---|---|
| `ed` / `easydig` | dig | `ed @1.1.1.1 example.com MX +short`, `ed -x 8.8.8.8`, `ed example.com +dnssec +tcp`, `ed example.com --json`, `--yaml`, `--watch 5s`, `--compare 1.1.1.1,8.8.8.8`, `--benchmark 1000`, `-y hmac-sha256:key:SECRET example.com AXFR` |
| `eh` / `easyhost` | host | `eh example.com`, `eh -t MX example.com`, `eh 8.8.8.8`, `eh --all example.com`, `eh --json example.com` |
| `ens` / `easynslookup` | nslookup | `ens example.com 8.8.8.8`, `ens -type=MX example.com`, `ens --interactive` (`server X`, `set type=AAAA`, `exit`) |
| `etrace` / `easytrace` | dig +trace | `etrace example.com --dnssec --json` |
| `ednssec` / `easydnssec` | delv | `ednssec example.com A -v` (secure/insecure/bogus with reason; exit 2 = bogus) |
| `eptr` / `easyptr` | dig -x | `eptr 192.0.2.1 2001:db8::1 --verify` (forward-confirmed) |
| `ezone` / `easyzone` | named-checkzone | `ezone check zones/primary/example.com.zone --origin example.com`, `ezone validate --all -c config.yaml`, `ezone canonical ...` |
| `econf` / `easyconf` | named-checkconf | `econf check config.yaml`, `econf print config.yaml` |
| `ebench` / `easybench` | dnsperf | `ebench @127.0.0.1 --qps 1000 --duration 30s -c 50 -d queries.txt` (high load needs `--i-own-this-server`) |
| `ediff` / `easydiff` | - | `ediff example.com MX @1.1.1.1 @8.8.8.8 --json` (order-insensitive, TTL shown not compared) |
| `edoh` / `easydoh` | - | `edoh https://1.1.1.1/dns-query example.com --method get`, `--http2` (reports whether h2 was negotiated) |
| `edot` / `easydot` | - | `edot 1.1.1.1 example.com --tls-name cloudflare-dns.com` |
| `ewhois` / `easywhois` | whois | `ewhois example.com` (RDAP via IANA bootstrap), `ewhois --whois 192.0.2.1` |

Options of `ed` added in 0.1.14:

| Option | Meaning |
|---|---|
| `+cookie` | send a DNS Cookie and print the one received; BADCOOKIE is answered by asking again |
| `+tls` | AXFR or IXFR over TLS, port 853 unless `-p` is given (for queries over TLS use `edot`) |
| `+tls-hostname=NAME` | name expected in the certificate; default: the server as written after `@` |
| `+tls-ca=FILE` | private CA or self-signed certificate (PEM) |
| `-y hmac-md5:NAME:SECRET` | signing with HMAC-MD5 works here without a switch, to test old keys |

An Extended DNS Error is always printed as a line `EDE:`; `--json` has `ede` and `cookie`.

Output colours are used only on a TTY (`--no-color`, `NO_COLOR`). The default server is the
first `nameserver` in `/etc/resolv.conf`.

`ed` and `eh` can clash with existing commands (`ed` is the classic editor). The installer
links short names only when they are free; long names are always installed.

Compatibility is tested by *meaning*: `scripts/e2e.sh` compares `ed ... +short` with `dig ... +short`
after sorting (RRset order and TTLs may differ).
