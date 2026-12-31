# DNS Cookies (RFC 7873, RFC 9018)

UDP lets anybody put a false sender address on a query. Attackers use that to make DNS servers send
large answers to a victim, and to slip forged answers to resolvers. DNS Cookies make both hard: client
and server give each other a short value, and a query or answer that shows the right one was not sent
by somebody who only guesses.

Cookies are **on by default and need no configuration**. Clients without cookies are served as before.

## As a server

* A client that sends a cookie gets a server cookie, computed from its address, the time and a secret.
  The server stores nothing per client.
* A query with a **valid** cookie does not count against response rate limiting
  (`rate_limit.responses`): its address is real, so the answer cannot be used against a third party.
  The limit of queries per client (`rate_limit.per_client_qps`) stays.
* A server cookie is accepted for one hour and renewed after half an hour.
* A malformed cookie gets FORMERR, as the RFC requires.

```yaml
server:
  cookies:
    enabled: true
    secret: null            # reference (env:, file:, base64:) to a 16-byte secret; null = random at each start
    previous_secrets: []    # still accepted while a secret is replaced
    require: false          # true: UDP clients that use cookies must show a valid one first
    upstream: true          # send cookies to upstream and authoritative servers
```

### Several servers behind one address

With anycast or a load balancer the next query of a client may reach another server. Give all of them
one secret, then each accepts the cookies of the others:

```bash
openssl rand -hex 16 > /etc/easydns/keys/cookie.secret
chown root:easydns /etc/easydns/keys/cookie.secret && chmod 0640 /etc/easydns/keys/cookie.secret
```
```yaml
server: { cookies: { secret: "file:/etc/easydns/keys/cookie.secret" } }
```

The format is the common one of RFC 9018 (SipHash-2-4), so BIND can be in the same group:
`cookie-algorithm siphash24; cookie-secret "<the 32 hex digits>";`. Tested with BIND 9.20.

**Replacing the secret** without a gap: first put the *new* secret into `previous_secrets` on every
server and reload; then make it `secret` and move the old one to `previous_secrets`; after an hour
remove the old one.

### `require: true`

A UDP client that sends a cookie option without a valid server cookie gets BADCOOKIE and the cookie to
use, and asks again. This costs new clients one more round trip and is useful during an attack. TCP and
the encrypted transports are not affected, and neither are clients that send no cookie at all.

## As a client

With `upstream: true` queries of the resolver and of the forwarder over UDP carry a cookie, a different
one for each server and new at each start. An answer with a wrong cookie is ignored. Once a server has
given a cookie, an answer without one is not believed either and the question is asked again over TCP.
This stops blind forgery even when the port and the ID were guessed. BADCOOKIE is answered by asking
again. A server that answers FORMERR to a cookie, or not at all, gets none any more until the restart.
Upstreams over TCP, TLS, HTTPS or QUIC get no cookies; they do not need them.

## Checking

```bash
ed @192.0.2.10 example.com +cookie      # prints "COOKIE: ... "
dig @192.0.2.10 example.com +cookie     # "(good)" means that the server returned the client's part
```

Metrics: `dns_cookies_valid_total`, `dns_cookies_unverified_total` (first query of a client, or a
cookie of an unknown server), `dns_cookies_malformed_total`; the same in `cookies` of
`GET /api/v1/stats`. Many unverified and few valid ones on servers behind one address mean that they do
not share a secret.
