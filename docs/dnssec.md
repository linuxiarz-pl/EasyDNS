# DNSSEC

Everything below is done in files and on the command line. For a zone without a `dnssec:` block the
same can be done through the REST API and in EasyDNS Web, see
[Signing through the API](#signing-through-the-api-and-the-panel).

## Step by step: signing your domain and registering it with the registrar

Example: zone `example.com` served by EasyDNS as primary (`ns1.example.com`) with one
secondary (`ns2.example.net`). The domain is registered through a registrar (the
"operator" whose panel you use to manage name servers); the registry of the TLD
(e.g. `.com`, `.pl`) accepts the DS record only from the registrar.

### 0. Before you start

- [ ] Every authoritative server of the domain gets the zone from this EasyDNS primary
      (EasyDNS or BIND secondaries transfer the *signed* zone unchanged). A secondary that
      is not fed from this primary would serve unsigned data - fix that first.
- [ ] The registrar supports DNSSEC (look for "DNSSEC" / "DS records" in the domain panel,
      or ask support). Most panels accept algorithm **13 (ECDSA P-256)**; algorithm 15
      (Ed25519) is accepted by fewer registrars and TLDs - use 13 unless you know 15 works.
- [ ] The server clock is synchronised (NTP): signatures carry validity dates.
- [ ] You can wait: the whole procedure takes about a day because of TTLs.

### 1. Generate the key

```bash
sudo easydns dnssec keygen --zone example.com --dir /etc/easydns/data/keys/example.com --algorithm ecdsap256
# created /etc/easydns/data/keys/example.com/example.com.56013.csk.key (key tag 56013, csk)
# DS for the parent zone:
# example.com. 3600 IN DS 56013 13 2 7170CB4FD554C23F491F62C8DE2D518BFD24EB1766A05D70C5AB2FE5D1A7E6FE
```
One combined signing key (CSK) is created: simple and fully sufficient for most domains.
The directory is created with mode 0700 and the file with 0600, owned by the `easydns`
user. Keep the keys under `/etc/easydns/data/` - the systemd unit allows the service to
write only there (needed when `auto_generate` creates keys itself).

**Back up the key directory** (encrypted). Losing the key of a signed domain means an
emergency rollover; a leaked key lets others sign data for your domain.

### 2. Enable signing for the zone

`/etc/easydns/zones.d/example.com.yaml`:
```yaml
- name: example.com
  type: primary
  file: zones/primary/example.com.zone            # stays unsigned - keep editing it as before
  transfer_acl: ["198.51.100.20"]
  notify: ["198.51.100.20:53"]
  dnssec:
    keys_dir: /etc/easydns/data/keys/example.com
    algorithm: ecdsap256
```
```bash
sudo easydns check-config && sudo easydns reload
```
EasyDNS adds DNSKEY, NSEC and RRSIG records, bumps the serial, stores the signed copy in
`/etc/easydns/data/zones/signed/` and sends NOTIFY, so the secondaries transfer the signed zone.
(If the key directory is empty, `auto_generate: true` creates the key at this point -
step 1 is then optional; get the DS with step 4.)

### 3. Check the signed zone on every name server

```bash
easydig @ns1.example.com example.com DNSKEY +dnssec +short      # 257 3 13 ... + RRSIG DNSKEY ...
easydig @ns1.example.com www.example.com A +dnssec              # answer + RRSIG
easydig @ns1.example.com nothing.example.com A +dnssec          # NXDOMAIN + NSEC + RRSIG
ediff example.com DNSKEY @ns1.example.com @ns2.example.net      # same keys everywhere
ediff example.com SOA @ns1.example.com @ns2.example.net         # same serial everywhere
```
Do not go on until **all** name servers return the DNSKEY and signatures. Until the DS
exists at the parent, resolvers treat the domain as unsigned (*insecure*), so nothing
can break yet.

### 4. Get the DS (or DNSKEY) for the registrar

```bash
sudo easydns dnssec ds --zone example.com --dir /etc/easydns/data/keys/example.com
# example.com. 3600 IN DNSKEY 257 3 13 ZsxUqxgMi2LA...EMTVLw==
# example.com. 3600 IN DS 56013 13 2 7170CB4FD554C23F491F62C8DE2D518BFD24EB1766A05D70C5AB2FE5D1A7E6FE
```

| Registrar form field | Value from the DS line |
|---|---|
| Key tag | `56013` |
| Algorithm | `13` (ECDSAP256SHA256) - `15` for Ed25519, `14` for ECDSA P-384 |
| Digest type | `2` (SHA-256) |
| Digest | `7170CB4F...E6FE` (64 hex characters, without spaces) |

Some panels ask for the **DNSKEY** instead: flags `257`, protocol `3`, algorithm `13`,
public key = the base64 string from the DNSKEY line.

### 5. Submit it at the registrar

In the registrar's panel: domain -> DNSSEC (sometimes "Security" or "DS records") -> add a
DS record with the four values above -> save. Some registrars do it through a support
ticket - send them the DS line. The registry usually publishes it within minutes to a few
hours.

EasyDNS does not publish CDS/CDNSKEY records, so automatic DS updates by the registry
(RFC 8078) are not available - DS changes always go through the registrar.

### 6. Verify the chain of trust from the outside

```bash
easydig @1.1.1.1 example.com DS +short          # the DS you submitted (via a public resolver)
ednssec example.com SOA                          # walks root -> TLD -> example.com: should end "secure"
easydig @1.1.1.1 www.example.com A +dnssec       # flags must contain "ad"
easydig @9.9.9.9 www.example.com A               # validating resolver: NOERROR, not SERVFAIL
```
A graphical check: https://dnsviz.net/ (enter the domain). If validating resolvers
return **SERVFAIL**, the DS does not match the published key: compare
`easydns dnssec ds ...` with `easydig DS example.com +short`, fix the DS at the registrar,
and in an emergency remove the DS there (the domain then becomes *insecure*, i.e. works
unsigned).

### 7. Running a signed zone

* Edit the zone file, raise the serial and `easydns reload` as before; API and RFC 2136
  changes work too - every change is re-signed automatically.
* Signatures are valid for 14 days (`signature_validity`) and renewed when they would
  expire within 7 days (`resign_before`, checked hourly).
* **Keep the primary running.** Secondaries serve the signatures they received; if the
  primary is down for longer than the remaining validity (7-14 days), the signatures on
  the secondaries expire and validating resolvers return SERVFAIL. Monitor that the
  primary is up (`easydns status`, `dns_zone_serial` - the serial grows with every
  re-signing) and watch the log for signing errors.
* Check from time to time: `ednssec example.com SOA`, or dnsviz.

### 8. Key rollover (e.g. once a year, or immediately if the key leaked)

**Automatic** (recommended): set lifetimes and the server rolls keys itself - see
[Automated key rollover](#automated-key-rollover-zsk-ksk-cds) below. The manual procedure:

1. `easydns dnssec keygen --zone example.com --dir /etc/easydns/data/keys/example.com --algorithm ecdsap256`
   (a second key file appears), `easydns reload` - both keys are published and sign.
2. Wait for the DNSKEY TTL (default 3600 s) so resolvers know the new key.
3. `easydns dnssec ds ...` now prints two DS lines: **add** the new DS at the registrar,
   keep the old one.
4. Wait until the new DS is visible (`easydig @1.1.1.1 example.com DS`) plus the parent's
   DS TTL (the TTL shown in that answer; often 1 hour to 1 day).
5. Remove the **old** DS at the registrar; wait the DS TTL again.
6. Delete the old key file from the key directory, `easydns reload`.

**Another algorithm** (e.g. 15 -> 13) is not done this way: a new key may not appear in the DNSKEY RRset
before all signatures made with it are known everywhere. Let the server do it, see
[Changing the algorithm](#changing-the-algorithm).

### 9. Turning DNSSEC off safely

Order matters - the other way round makes the domain fail for validating resolvers:
1. Remove **all** DS records at the registrar.
2. Wait until the DS is gone from the parent (`easydig @1.1.1.1 example.com DS +short`
   returns nothing) **and** its TTL has passed.
3. Remove the `dnssec:` block from the zone definition, `easydns reload`.

### Moving a signed domain from BIND

BIND's private keys cannot be imported. Generate a new key in EasyDNS and use the
rollover above with BIND still signing (add the new DS, switch the name servers or the
primary, remove the old DS) - see [migration-from-bind.md](migration-from-bind.md#5-dnssec-signed-zones).

---

## Reference: signing primary zones

```yaml
zones:
  - name: example.com
    type: primary
    file: zones/primary/example.com.zone        # stays unsigned
    dnssec:
      keys_dir: /etc/easydns/data/keys/example.com
      algorithm: ed25519                # ed25519 | ecdsap256 | ecdsap384 | ed448 (13 = ecdsap256 is the most widely accepted by registrars; check that your registrar accepts 16 = ed448)
      auto_generate: true               # create a CSK if the directory is empty
      signature_validity: 14d
      resign_before: 7d
      denial: nsec3                     # nsec (default) | nsec3 (RFC 5155)
      nsec3_iterations: 0               # RFC 9276: 0 extra iterations,
      nsec3_salt: ""                    #           and no salt
      nsec3_opt_out: false              # true: unsigned delegations get no NSEC3 (large TLD-like zones)
      split_keys: false                 # true: generate KSK + ZSK instead of one CSK
      algorithm_rollover: false         # true: bring existing keys to `algorithm` when it is changed
      zsk_lifetime: 90d                 # automatic rollovers; 0 = manual
      ksk_lifetime: 365d
      propagation_delay: 1h             # time to reach every secondary
      parent_ds_ttl: 1d                 # TTL of your DS at the parent
      publish_cds: true                 # CDS/CDNSKEY (RFC 7344) for parents that scan them
      parental_agents: ["192.0.2.53:53"]   # parent servers asked for the new DS (optional)
```

* Keys: `easydns dnssec keygen --zone example.com --dir /etc/easydns/data/keys/example.com [--role ksk|zsk|csk]`;
  `easydns dnssec ds --zone example.com --dir ...` prints the DNSKEY and the DS to submit to the parent.
* The signer adds DNSKEY, an NSEC chain (authoritative names and delegation points, no glue)
  and RRSIGs (KSK/CSK sign DNSKEY; ZSK/CSK sign everything else; delegation NS and glue are
  not signed; DS is). With DO=1 the server returns RRSIGs and NSEC proofs for NXDOMAIN,
  NODATA, wildcard expansions and unsigned delegations.
* Every change (file reload, API, DDNS) re-signs and bumps the serial; an hourly task
  re-signs when signatures expire within `resign_before`. The signed zone is persisted in
  `<data_dir>/zones/signed/` so a restart does not produce new signatures under the same serial.
* **NSEC3** (`denial: nsec3`): hashed chain over all authoritative names, empty
  non-terminals and delegation points, NSEC3PARAM at the apex; answers carry closest-encloser
  proofs (NXDOMAIN), matching NSEC3 (NODATA, empty non-terminals, insecure delegations) and
  next-closer proofs (wildcards). Use iterations 0 and no salt (RFC 9276); validators treat
  more than 150 iterations as insecure. Switching between NSEC and NSEC3 just needs a reload.
* Manual rollover: add the new key file, reload (both keys published and used), wait DNSKEY
  TTL (+ parent DS TTL for KSKs, after updating the DS), remove the old key file, reload.

### Automated key rollover (ZSK, KSK, CDS)

With `zsk_lifetime`/`ksk_lifetime` the hourly signing task rolls keys by itself. Each key
gets a state file next to it (`<zone>.<tag>.<role>.state`, JSON timeline); keys without
one are adopted as "active since the file was written".

* **ZSK - pre-publication.** `Ipub` (DNSKEY TTL + `propagation_delay`) before the lifetime
  ends a new ZSK is published; when it becomes active the old one stops signing, stays in
  the DNSKEY RRset for the largest TTL in the zone + `propagation_delay`, and is then moved
  to `<keys_dir>/removed/`. Nothing to do at the registrar.
* **KSK/CSK - double-KSK.** A new KSK is published; after `Ipub` both KSKs sign the DNSKEY
  RRset and **CDS/CDNSKEY switch to the new key**. Parents that scan CDS (RFC 7344/8078,
  e.g. .ch, .cz, .se, many registrars) replace the DS by themselves; otherwise submit the DS
  shown by `GET /api/v1/zones/<zone>` (`dnssec.ds`) or `easydns dnssec ds`. The old key is
  kept until the new DS is seen at the parent - checked hourly at `parental_agents`, or
  confirmed with `easydns dnssec ds-seen --zone example.com --dir <keys_dir> --tag <new tag>` -
  and then for `parent_ds_ttl` + `propagation_delay`. Without that confirmation the old KSK
  stays forever: a rollover never breaks the chain of trust on its own.
* A CSK successor also takes over signing the zone data when it becomes active.
* State: `GET /api/v1/zones/<zone>` -> `dnssec` (keys with state `pending`, `signing`,
  `published`, `active`, `retired`, their timeline, `pending_ds`, `next_key_event`). Rollover steps are
  logged at WARN level.
* A successor has the algorithm of the key it replaces, whatever `algorithm` says; only
  `algorithm_rollover` changes it.
* Secondaries simply transfer the signed zone (signing on secondaries is rejected).

### Changing the algorithm

```yaml
    dnssec:
      algorithm: ecdsap256              # was ed25519
      algorithm_rollover: true          # without it `algorithm` counts only for the first key
```

Then `easydns reload`. The server replaces the keys by itself in the conservative order of RFC 6781
section 4.1.4, which every validator accepts. Each step begins when nothing older can be in a
cache any more:

| Step | What happens | Lasts at least |
|---|---|---|
| 1 | new keys are made and sign everything, but are not in the DNSKEY RRset (state `signing`) | largest TTL in the zone + `propagation_delay` |
| 2 | they enter the DNSKEY RRset | DNSKEY TTL + `propagation_delay` |
| 3 | CDS/CDNSKEY point to the new key; **the DS at the parent is replaced** by the parent itself or by you | until the new DS is seen |
| 4 | the old DS runs out | `parent_ds_ttl` + `propagation_delay` |
| 5 | the old keys leave the DNSKEY RRset but go on signing (state `signing`) | DNSKEY TTL + `propagation_delay` |
| 6 | the old signatures go; the old key files move to `<keys_dir>/removed/` | |

* Step 3 is the only one that may need you: submit the DS from `easydns dnssec ds`, the API or the panel
  at the registrar. The server looks for it hourly if `parental_agents` is set; otherwise confirm
  it with `easydns dnssec ds-seen` or `POST /zones/{zone}/dnssec/ds-seen`. Without it everything stays
  at step 3, with both algorithms valid.
* KSK and ZSK, or a CSK, are changed together. No other rollover begins meanwhile.
* The zone has about twice as many signatures until step 6: answers with DO are larger, and the zone needs more memory.
* `algorithm` can be changed again only when the change under way is over; until then the new wish waits.
* A zone signed by keys of an algorithm other than `algorithm` keeps them while `algorithm_rollover` is off.

### Signing through the API and the panel

A primary zone whose definition has no `dnssec:` block, also one defined in a file, can be signed
through the API. The setting is stored in `<data_dir>/api-overlay.yaml` and the keys in
`<data_dir>/dnssec-keys/<zone>/`; include that directory in backups (`easydns backup create` does).

```bash
S="sudo curl -s --unix-socket /etc/easydns/data/control.sock -H Content-Type:application/json"
$S -X PUT  -d '{}' http://localhost/api/v1/zones/example.com/dnssec            # on: ECDSA P-256, one key, NSEC
$S         http://localhost/api/v1/zones/example.com/dnssec                    # `parent`: what the registrar asks for
$S -X PUT  -d '{"algorithm":"ed25519"}' http://localhost/api/v1/zones/example.com/dnssec     # change of the algorithm
$S -X POST -d '{"tag":56013}' http://localhost/api/v1/zones/example.com/dnssec/ds-seen
$S -X DELETE "http://localhost/api/v1/zones/example.com/dnssec?ds_removed=true"              # off
```

* `PUT` takes `algorithm`, `denial` (`nsec`, `nsec3`), `split_keys` (only when switching on), `zsk_lifetime_days`,
  `ksk_lifetime_days` (0, or 7 to 3650) and `parental_agents`. What is missing stays as it is. Changes
  of the algorithm are always done as described above.
* `ds-seen` asks the parent zone first and refuses if the DS is not there; `checked_at_parent: false` in the
  answer means that it could not be asked and your word was taken.
* Switching off is refused while the parent zone has a DS, and needs `ds_removed=true` as a confirmation
  that it has been gone for at least a day. Otherwise the domain fails for everybody who validates.
  The keys stay on disk: switching on again uses them.
* The serial goes on when signing is switched on or off, so secondaries follow, by IXFR.
* `dnssec:` in a file wins: the API shows it and does not change it.

## Reference: validation

```yaml
recursion: { enabled: true, dnssec_validation: true, trust_anchors: null, rfc5011: true,  # null = IANA root KSK-2017 + KSK-2024
             aggressive_nsec: true }
```

**RFC 5011 trust anchor updates** (`rfc5011: true`, default): the DNSKEY anchors (built-in
or from `trust_anchors`) are tracked in `<data_dir>/managed-keys.json`. The anchored zone's
DNSKEY RRset is fetched every half TTL (1 h ... 15 days) and accepted only when signed by a
trusted key. A new KSK is trusted after it has been published for 30 days (add hold-down);
a key with the REVOKE bit that signs the set itself stops being trusted; a trusted key that
disappears stays trusted (Missing) in case it comes back. Changes are logged at WARN level.
DS anchors from a `trust_anchors` file are static. Delete `managed-keys.json` to start
again from the configured anchors.

* Chain of trust from the anchors: DNSKEY(anchor) verified against the anchor ->
  DS(child) verified with the parent's keys -> DNSKEY(child) matching a DS and self-signed ->
  RRSIG over every answer RRset (inception/expiration, signer must enclose the owner).
* Missing DS proven by signed NSEC/NSEC3 (incl. opt-out) -> **insecure** (answer without AD).
* Negative answers need a signed SOA and an NSEC/NSEC3 proof (NXDOMAIN: covering NSEC +
  wildcard denial; NSEC3: closest-encloser proof) -> **secure**.
* Wildcard answers need a proof that no closer name exists.
* Anything that fails -> **bogus** -> SERVFAIL; with CD=1 the data is returned without AD.
  Reasons are logged (`DNSSEC validation failed (bogus)`) and counted (`dns_dnssec_bogus_total`).
* Supported algorithms: 8, 10 (RSA), 13, 14 (ECDSA), 15 (Ed25519), 16 (Ed448). Others, or NSEC3
  iterations > 150 (RFC 9276) -> insecure.
* Responses to clients set AD only for secure data and only when the client sent DO or AD.

**Aggressive use of the DNSSEC-validated cache** (RFC 8198, `aggressive_nsec: true`,
default): NSEC and NSEC3 records from *secure* negative answers are kept per zone (at most
10 000 zones x 2 000 records, TTL = min(NSEC TTL, SOA minimum)). A later question for a
name inside a proven gap is answered from them - NXDOMAIN (covering record + wildcard
denial) or NODATA (matching record without the type) - with AD set and the proof in the
authority section, without asking the authoritative servers. This cuts random-subdomain
floods against signed zones to one upstream query per gap. Not used for: insecure or
unvalidated data, NSEC3 opt-out spans, DS questions, zones whose proof would need a
wildcard expansion. `aggressive_nsec: false` turns it off (`ednssec`/`etrace` never use it).
Counter: `dns_resolver_aggressive_answers_total`.

Diagnostics: `ednssec example.com A` shows each zone cut's state, key tags and the result.

### Negative trust anchors: domains that are not checked

Now and then the owner of a domain breaks its DNSSEC: signatures have expired, or the DS does not fit
the keys. A validating resolver then answers SERVFAIL, as it must. When you know that it is a mistake
and not an attack, an exception (RFC 7646) makes the domain reachable without switching validation off
for all others:

```bash
easydns dnssec nta add broken.example --minutes 1440 --reason "expired signatures, owner informed"
easydns dnssec nta list
easydns dnssec nta remove broken.example
```

The same is `PUT`, `GET` and `DELETE /api/v1/dnssec/negative-trust-anchors[/{domain}]`, and the page for
exceptions in EasyDNS Web. Lasting ones, for example for an internal domain that is unsigned but
exists signed on the Internet, can stand in the file:

```yaml
recursion:
  negative_trust_anchors: [corp.example.com]
```

* It covers the domain and everything below it. Answers count as unsigned: no AD, no SERVFAIL.
* `--minutes 0` means until it is removed; the default of the command is a day, the maximum a year. An exception ends by
  itself, also while nobody is looking, and survives a restart until then.
* When one begins or ends, what the cache holds for the domain is dropped, so it takes effect at once.
* A trust anchor of your own (`trust_anchors`) below the domain is stronger and is still checked.
* Names that are forwarded: the upstream is asked with CD=1 not to check them either. Whether it obeys
  is up to the upstream.
* The root cannot be excepted; that would be `dnssec_validation: false`.
* Look at the reason first: `ednssec broken.example A -v`. If other resolvers can validate the domain and yours cannot, do not
  make an exception; somebody may be forging answers to you.
