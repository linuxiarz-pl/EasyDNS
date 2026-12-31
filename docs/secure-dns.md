# Encrypted DNS: DoT, DoH, DoQ and DoH3

EasyDNS speaks encrypted DNS in both directions:

| Direction | DNS-over-TLS (RFC 7858) | DNS-over-HTTPS (RFC 8484) |
|---|---|---|
| **Server** - your clients -> EasyDNS | port 853, ALPN `dot`, many queries per connection (RFC 7766) | GET and POST on `/dns-query`, **HTTP/2** (multiplexed) and HTTP/1.1 (keep-alive), ALPN `h2`, `http/1.1` |
| **Client** - EasyDNS -> upstream resolvers | pool of persistent connections per upstream | one persistent **HTTP/2** connection per upstream carrying all concurrent queries; HTTP/1.1 fallback |

DNS over QUIC (RFC 9250, ALPN `doq`, UDP 853) and DNS over HTTP/3 (ALPN `h3`, UDP 443) are
supported in both directions too - see [section 4](#4-dns-over-quic-and-http3).

Zone transfers use the DoT and DoQ listeners too (RFC 9103), see
[zone-transfer-variants.md](zone-transfer-variants.md#variant-11---optional-transfers-over-tls-xot-rfc-9103).

TLS is rustls (TLS 1.2/1.3, no legacy ciphers). Server certificates are reloaded
automatically within 60 s after the files change (Let's Encrypt renewals need no
restart; a broken new pair is rejected and the old certificate stays in use).

## 1. Secure DNS server for your network (DoT + DoH)

```yaml
# /etc/easydns/config.yaml (additions to the default hybrid configuration)
tls:
  cert_file: /etc/letsencrypt/live/dns.example.com/fullchain.pem
  key_file:  /etc/letsencrypt/live/dns.example.com/privkey.pem
  dot_listen: ["0.0.0.0:853", "[::]:853"]
  doh_listen: ["0.0.0.0:443", "[::]:443"]
recursion:
  allowed_clients: ["acl:lan", "::1/128"]    # who may resolve Internet names (also over DoT/DoH)
```

* The certificate must contain the name clients use (`dns.example.com`); IP-only
  certificates work for clients that support them.
* The `easydns` user needs read access to the key:
  `setfacl -m u:easydns:rx /etc/letsencrypt/{live,archive}` and
  `setfacl -m u:easydns:r /etc/letsencrypt/archive/dns.example.com/privkey*.pem`
  (or a certbot deploy hook that copies the pair to `/etc/easydns/tls/` with mode 0640
  root:easydns).
* DoT/DoH clients go through the same policies as UDP/TCP: recursion ACL, rate limiting,
  block lists, views. Authoritative zones are answered for everyone.
* Serving recursion over DoT/DoH to the whole Internet makes an open resolver; keep
  `allowed_clients` to your networks (VPN users included) unless you really run a public
  resolver.
* Behind a reverse proxy that terminates TLS (nginx, HAProxy, Caddy), use
  `doh_plaintext_behind_proxy: true` and `doh_listen: ["127.0.0.1:8053"]`; HTTP/1.1 and
  HTTP/2 cleartext (h2c, prior knowledge) are accepted. Tell EasyDNS which proxies to believe
  about the client's address: [Clients behind a reverse proxy](#clients-behind-a-reverse-proxy).

Limits per connection: 100 concurrent HTTP/2 streams, 64 KiB body, 8 KiB headers,
10 s to receive a request body, `server.tcp_idle_timeout` (minimum 30 s for DoH) for idle
connections, `server.max_tcp_connections` connections in total.

### Clients behind a reverse proxy

The proxy opens the connection, so without more every DoH client has the address of the proxy: the same
permissions, the same view, one common rate limit, and one name in the query log. With

```yaml
tls:
  doh_listen: ["127.0.0.1:8053"]
  doh_plaintext_behind_proxy: true
  doh_trusted_proxies: ["127.0.0.1", "::1"]     # addresses, networks or acl:<name>
  doh_client_header: x-forwarded-for            # default; or x-real-ip
```

EasyDNS takes the address from the header the proxy sets, and uses it for `allowed_clients`, views, policies,
rate limits and logs.

* The header counts only on connections **from** the listed addresses. Anybody else can write what they
  like into it; it is ignored. `any` or `0.0.0.0/0` is refused as a configuration error.
* `x-forwarded-for` is read from the right. Addresses of listed proxies are skipped, and the first other one is the
  client. What a client put there itself stands to the left and has no effect. With two proxies in a row list both.
* `x-real-ip` holds one address, and the proxy must overwrite what the client sent. Use it only if the proxy sets it always.
* If the header is missing or cannot be read, the address of the proxy counts.
* The same works for DoH listeners with their own certificate and for DoH3. DoT and DoQ have no header; the
  PROXY protocol is not supported.
* A change takes effect with `easydns reload`.

nginx:

```
location /dns-query {
    proxy_pass http://127.0.0.1:8053;
    proxy_http_version 1.1;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
}
```

HAProxy: `option forwardfor` in the backend. Caddy: `reverse_proxy /dns-query 127.0.0.1:8053` sets the header by itself.

Check it: `recursion.allowed_clients` without `127.0.0.1` must refuse a client that is not listed and serve one that is;
the query log shows the client's network.

### Client configuration

| Client | Setting |
|---|---|
| Android 9+ | Settings -> Network -> Private DNS -> `dns.example.com` (DoT) |
| Firefox | Settings -> Privacy -> DNS over HTTPS -> Custom: `https://dns.example.com/dns-query` |
| Chrome / Edge | Settings -> Privacy and security -> Use secure DNS -> Custom: `https://dns.example.com/dns-query` |
| Windows 11 | Settings -> Network -> DNS server assignment -> DNS over HTTPS: Manual template `https://dns.example.com/dns-query` |
| systemd-resolved | `DNS=192.0.2.53#dns.example.com` and `DNSOverTLS=yes` in `/etc/systemd/resolved.conf` |
| iOS / macOS | a configuration profile with `DNSSettings` (`DNSProtocol` HTTPS or TLS, `ServerURL` / `ServerName`) |
| Another EasyDNS | `upstreams.servers: ["tls://192.0.2.53#dns.example.com"]` |

### Checking it

```bash
edot 192.0.2.53 example.com --tls-name dns.example.com          # DoT, prints TLS version, ALPN, timings
edoh https://192.0.2.53/dns-query example.com --tls-name dns.example.com --http2   # DoH over HTTP/2
edoh https://192.0.2.53/dns-query example.com --tls-name dns.example.com --method get
```
`--ca file.pem` trusts a private CA, `--insecure` skips verification (diagnostics only).

## 2. Secure forwarder (encrypted upstreams)

Forward everything over DoT (nobody on the path - ISP, hotel Wi-Fi - sees or changes
your queries):

```yaml
resolution: { default: forward }
upstreams:
  strategy: fastest            # or failover / round-robin
  timeout: 2s
  servers:
    - "tls://1.1.1.1:853#cloudflare-dns.com"
    - "tls://9.9.9.9:853#dns.quad9.net"
    - "https://[2606:4700:4700::1111]/dns-query#cloudflare-dns.com"
```

* The part after `#` is the certificate name; it is verified against the built-in
  Mozilla root store. For an internal resolver with a private CA add
  `upstreams.tls_ca_file: /etc/easydns/tls/internal-ca.pem`.
* Connections are kept open: DoT upstreams use a pool (up to 8 idle connections per
  upstream, reused for 20 s), DoH upstreams multiplex all concurrent queries over one
  HTTP/2 connection. A connection closed by the server is replaced transparently.
* `forward_zones` can mix transports, e.g. company zones over plain DNS inside the VPN and
  everything else over DoT.
* Combine with `recursion` for `forwardthenrecursive` (encrypted first, own recursion as
  fallback) - note that the fallback is unencrypted by nature of DNS recursion.
* DNSSEC: forwarded answers are passed through, not validated by EasyDNS itself; the
  public resolvers above validate DNSSEC, and the encrypted channel protects their answers
  on the way to you. (Own validation applies to `recursive` resolution.)

Measured on loopback (2 vCPU container, release build, sequential queries):

| Transport | per query |
|---|---|
| DoT, new connection per query | 0.48 ms |
| DoT, pooled connection | 0.06 ms |
| DoH HTTP/1.1, new connection per query | 0.46 ms |
| DoH HTTP/2, persistent | 0.13 ms |

Over a real network the saving per query is the TCP + TLS handshake, i.e. 2-3 round
trips (e.g. 40-60 ms to a resolver 20 ms away).

## 3. Port overview

| Port | Purpose | Exposure |
|---|---|---|
| 53/udp+tcp | plain DNS | LAN / Internet (authoritative) |
| 853/tcp | DoT | as needed |
| 443/tcp | DoH | as needed |
| 127.0.0.1:9953 | REST API / CLI | loopback only |
| 127.0.0.1:9090 | Prometheus metrics | loopback / monitoring network |

## 4. DNS over QUIC and HTTP/3

```yaml
tls:
  cert_file: /etc/easydns/tls/fullchain.pem
  key_file:  /etc/easydns/tls/privkey.pem
  doq_listen:  ["0.0.0.0:853", "[::]:853"]     # UDP; can share the port number with DoT (TCP)
  doh3_listen: ["0.0.0.0:443", "[::]:443"]     # UDP; DoH on TCP 443 then sends Alt-Svc: h3=":443"
```

* QUIC carries every query on its own stream: one lost packet delays only that query
  (no head-of-line blocking as in DoT/DoH over TCP), and the handshake is one round trip.
* Same policies and limits as DoT/DoH: recursion ACL, rate limits, block lists, views;
  connections count against `server.max_tcp_connections`; 100 concurrent streams per
  connection; a query must arrive within 10 s; idle timeout `server.tcp_idle_timeout`
  (minimum 30 s).
* Security: QUIC address validation and the 3x anti-amplification limit apply, 0-RTT is
  disabled (no replayed queries), a DoQ query with a non-zero message ID closes the
  connection with `DOQ_PROTOCOL_ERROR` (RFC 9250 section 4.2.1). Zone transfers over DoQ are
  allowed for clients permitted by `allow_transfer` (RFC 9103 recommends TLS for XFR).
* Firewall: open **UDP** 853/443 in addition to TCP.

Upstreams:

```yaml
upstreams:
  servers:
    - "quic://94.140.14.14#dns.adguard-dns.com"
    - "h3://1.1.1.1/dns-query#cloudflare-dns.com"
```

Check: `edot 192.0.2.53 example.com --quic --tls-name dns.example.com`,
`edoh https://192.0.2.53/dns-query example.com --http3 --tls-name dns.example.com`.

## 5. Upstream certificate pinning

A pin fixes the upstream's public key in addition to the CA check, so a wrongly issued
certificate for the same name is not accepted:

```yaml
upstreams:
  servers:
    - "tls://192.0.2.53#dns.example.com;pin-sha256=YLh1dUR9y6Kja30RrAn7JKnbQG/uEtLMkBgFF2Fuihg="
```

* Format: RFC 7469 (`pin-sha256=`, or `sha256/...`), the SHA-256 of the DER
  SubjectPublicKeyInfo; repeat it for a backup key. Works for `tls://`, `https://`,
  `quic://`, `h3://`.
* Any certificate of the presented chain may match: pinning your intermediate CA survives
  leaf key changes; pinning the leaf key survives renewals that keep the key
  (certbot `--reuse-key`).
* Compute a pin:
  `openssl x509 -in cert.pem -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64`
* Test before deploying: `edot 192.0.2.53 example.com --tls-name dns.example.com --pin sha256/...`.
