# Performance: EasyDNS and other DNS servers (measurements and estimates)

## Measured: EasyDNS 0.1.17 vs eight other DNS servers on a server with Debian 13

`scripts/bench-typical.py`, 2027-01-01, in a virtual machine (KVM) with six cores of an AMD processor (reported as EPYC Rome), 10 GB of
memory and Debian 13. The other servers are the packages of Debian 13: BIND 9.20.30, NSD 4.12.0, Knot DNS 3.4.6,
PowerDNS Authoritative 4.9.18, PowerDNS Recursor 5.2.13, Unbound 1.26.2 and dnsmasq 2.91; AdGuard Home 1.0.3 comes from its
project. EasyDNS was built with profile-guided optimization (PGO), as the packages are, and also without it. Every server got
the same cores for itself, the upstream and the query generators ran on others, all over loopback.
Medians of three runs of 3 seconds, servers taking turns. The cores of the server were full, and the response
codes were the same for all servers. The CPU time per query of the three runs differed by about 2 % for most servers.

Thousands of queries per second, more is better. The best result of a line, and those within 3 % of it, are bold.

### Own zones (authoritative), one core

| Work | EasyDNS | without PGO | NSD | Knot DNS | PowerDNS | BIND |
|---|---:|---:|---:|---:|---:|---:|
| 10 000 names: 80 % A, 10 % MX, 10 % NXDOMAIN | **299** | **292** | 283 | 263 | 197 | 144 |
| The same zone signed (ECDSA, NSEC3), DO bit set | **281** | **276** | 239 | 237 | 173 | 120 |
| 1 000 000 names, 10 % NXDOMAIN | **284** | **279** | 239 | 228 | 86 | 133 |
| 300 000 names signed (1.8 million records), DO bit set | **266** | **259** | 202 | 206 | 37 | 115 |
| 1000 small zones: A, MX, TXT, NS | **290** | **284** | 276 | 268 | 203 | 134 |
| Names that do not exist, each only once | **306** | **301** | 292 | 274 | 66 | 145 |

### Resolver (forwarding to an upstream on the same machine), one core

| Work | EasyDNS | without PGO | Unbound | PowerDNS Recursor | dnsmasq | BIND | AdGuard Home |
|---|---:|---:|---:|---:|---:|---:|---:|
| Warm cache, 100 000 names by popularity | **274** | 265 | 239 | 100 | 180 | 120 | 22 |
| The same with a block list of 100 000 domains, 20 % blocked | **267** | 255 | 224 | 108 | 178 | 104 | 18 |
| Every name new (cache miss) | 43 | 38 | 39 | 18 | **50** | 29 | 12 |

### Two cores

| Work | EasyDNS | without PGO | NSD | Knot DNS | PowerDNS | BIND |
|---|---:|---:|---:|---:|---:|---:|
| 10 000 names: 80 % A, 10 % MX, 10 % NXDOMAIN | **619** | **610** | 575 | 553 | 395 | 288 |
| The same zone signed (ECDSA, NSEC3), DO bit set | **587** | **573** | 502 | 499 | 389 | 246 |
| 1 000 000 names, 10 % NXDOMAIN | **576** | **563** | 483 | 474 | 158 | 270 |
| 300 000 names signed (1.8 million records), DO bit set | **535** | **527** | 403 | 429 | 76 | 235 |

| Work | EasyDNS | without PGO | Unbound | PowerDNS Recursor | dnsmasq | BIND | AdGuard Home |
|---|---:|---:|---:|---:|---:|---:|---:|
| Warm cache, 100 000 names by popularity | **582** | **579** | 479 | 427 | 177 | 288 | 51 |
| The same with a block list of 100 000 domains, 20 % blocked | **557** | **541** | 448 | 419 | 180 | 238 | 36 |

dnsmasq has one thread and cannot use the second core. Three generators were enough to fill two cores, but not more, so
three and more cores were not measured.

### CPU time per query, one core (microseconds, less is better)

| Work | EasyDNS | without PGO | NSD | Knot DNS | PowerDNS | BIND |
|---|---:|---:|---:|---:|---:|---:|
| 10 000 names: 80 % A, 10 % MX, 10 % NXDOMAIN | **3.3** | **3.4** | 3.6 | 3.8 | 5.1 | 6.9 |
| The same zone signed (ECDSA, NSEC3), DO bit set | **3.6** | **3.6** | 4.2 | 4.2 | 5.8 | 8.3 |
| 1 000 000 names, 10 % NXDOMAIN | **3.6** | **3.6** | 4.2 | 4.4 | 11.7 | 7.6 |
| 300 000 names signed (1.8 million records), DO bit set | **3.8** | **3.9** | 5.0 | 4.9 | 27.3 | 8.7 |
| 1000 small zones: A, MX, TXT, NS | **3.5** | **3.5** | 3.6 | 3.7 | 4.9 | 7.5 |
| Names that do not exist, each only once | **3.3** | **3.3** | 3.4 | 3.7 | 15.3 | 6.9 |

| Work | EasyDNS | without PGO | Unbound | PowerDNS Recursor | dnsmasq | BIND | AdGuard Home |
|---|---:|---:|---:|---:|---:|---:|---:|
| Warm cache, 100 000 names by popularity | **3.6** | 3.8 | 4.2 | 9.7 | 5.6 | 8.3 | 44.8 |
| The same with a block list of 100 000 domains, 20 % blocked | **3.7** | 3.9 | 4.5 | 9.2 | 5.6 | 9.6 | 56.3 |
| Every name new (cache miss) | 22.1 | 25.3 | 25.0 | 54.7 | **19.2** | 32.6 | 82.0 |

### Memory (MB, less is better)

| Work | EasyDNS | without PGO | NSD | Knot DNS | PowerDNS | BIND |
|---|---:|---:|---:|---:|---:|---:|
| 10 000 names: 80 % A, 10 % MX, 10 % NXDOMAIN | **5** | **5** | 44 | 9 | 76 | 23 |
| The same zone signed (ECDSA, NSEC3), DO bit set | **10** | **10** | 60 | 20 | 105 | 30 |
| 1 000 000 names, 10 % NXDOMAIN | **84** | **84** | 288 | 287 | 470 | 330 |
| 300 000 names signed (1.8 million records), DO bit set | **142** | **143** | 605 | 352 | 633 | 380 |
| 1000 small zones: A, MX, TXT, NS | 11 | **10** | 46 | 12 | 66 | 32 |

| Work | EasyDNS | without PGO | Unbound | PowerDNS Recursor | dnsmasq | BIND | AdGuard Home |
|---|---:|---:|---:|---:|---:|---:|---:|
| Warm cache, 100 000 names by popularity | 44 | 44 | 53 | 84 | **20** | 45 | 72 |
| The same with a block list of 100 000 domains, 20 % blocked | 60 | 59 | 80 | 120 | **27** | 137 | 347 |

### Response time at 5000 queries/s (median in microseconds, less is better)

| Work | EasyDNS | without PGO | NSD | Knot DNS | PowerDNS | BIND |
|---|---:|---:|---:|---:|---:|---:|
| 10 000 names: 80 % A, 10 % MX, 10 % NXDOMAIN | **26** | **26** | **26** | **27** | **26** | 41 |
| The same zone signed (ECDSA, NSEC3), DO bit set | **27** | **27** | **26** | **27** | **26** | 41 |

| Work | EasyDNS | without PGO | Unbound | PowerDNS Recursor | dnsmasq | BIND | AdGuard Home |
|---|---:|---:|---:|---:|---:|---:|---:|
| Warm cache, 100 000 names by popularity | **27** | **26** | **27** | **26** | **26** | 41 | 57 |
| Every name new (cache miss) | 79 | 87 | 81 | 109 | **65** | 129 | 136 |

### How to read it

* **Own zones**: EasyDNS was the fastest in all six kinds of work. Before NSD, the next best in most of them, it is 5 to 6 % with
  small zones and names that do not exist, 17 % with a small signed zone, 19 % with a million names and 29 % before Knot DNS with a
  large signed zone. BIND answers about half as many queries.
* **Resolver**: 15 % before Unbound with a warm cache, 19 % with a block list, 11 % at cache misses; more than twice as fast as BIND
  from the cache, and 12 to 15 times as fast as AdGuard Home.
* **Memory**: EasyDNS needs the least for every kind of zone. A million names take less than a third of what NSD, Knot DNS and BIND
  need, a large signed zone 40 % of what Knot DNS, the next best, needs. As a resolver it needs less than Unbound.
* **Where EasyDNS loses**: dnsmasq answers 17 % more cache misses per core, with 13 % less CPU time each, and drops about 1 % of them.
  EasyDNS opens a new socket with a random port for every question to an upstream, as protection against forged answers.
  dnsmasq also needs less than half the memory as a resolver.
* **At a usual load** nobody notices a difference: all but BIND and AdGuard Home take 26-27 us from zones and from the cache.
* **PGO** saves 1 to 5 % of the CPU time per query, and 13 % at cache misses.
* PowerDNS Recursor runs several threads, which get in each other's way on a single core; look at its result with two.
* **Settings**: one thread per core, minimal answers, no query log, no rate limit and no DNSSEC validation; caches large enough
  for all names. The block list was a local zone list in Unbound, an RPZ zone in BIND and PowerDNS Recursor, `address=` lines in
  dnsmasq and user rules in AdGuard Home. The complete configurations are in the script. The profile for PGO came
  from shorter runs of the same kinds of work, which favours this build a little.
* **Limits**: loopback without a network card and a virtual machine. Recursion from the root servers, DNSSEC validation and encrypted
  transports were not measured.

## Measured: EasyDNS 0.1.16 vs eight other DNS servers on a desktop

The same work on other hardware and with newer versions of the other servers.

`scripts/bench-typical.py`, 2026-12-31. EasyDNS is `cargo build --release`, with and
without profile-guided optimization (PGO). The others are the packages of Arch Linux / CachyOS: BIND 9.20.31, NSD 4.15.4, Knot DNS 3.6.3,
PowerDNS Authoritative 5.1.8, PowerDNS Recursor 5.4.9, Unbound 1.26.3, dnsmasq 2.93 and AdGuard Home 1.0.3.
Desktop with an Intel Core Ultra 5 225U; every server had the same single performance core, five query
generators ran on other cores, all over loopback. The servers took turns.
The response codes were the same for all servers; the sizes of the answers differ by a few bytes.

### Build with PGO

The packages are built with profile-guided optimization. This is a local build of the same source with it (rustc 1.100.1),
measured together with the closest servers. Medians of six runs of 3 seconds, thousands of queries per
second; the CPU time per query is in brackets. The best result of a line, and those within 3 % of it, are bold.

| Work | EasyDNS, PGO | EasyDNS, no PGO | NSD | Knot DNS | BIND |
|---|---:|---:|---:|---:|---:|
| 10 000 names | **555** (1.29 us) | **555** (1.35 us) | 537 (1.36 us) | 488 (1.58 us) | 289 (2.97 us) |
| The same signed | **505** (1.52 us) | 488 (1.58 us) | **494** (1.51 us) | 420 (1.87 us) | 222 (3.97 us) |
| 1 000 000 names | **480** (1.64 us) | **479** (1.64 us) | 428 (1.89 us) | 369 (2.21 us) | 229 (3.83 us) |
| 300 000 names signed | **417** (1.89 us) | **422** (1.94 us) | 368 (2.22 us) | 322 (2.56 us) | 194 (4.71 us) |
| 1000 small zones | **566** (1.32 us) | 526 (1.37 us) | **561** (1.32 us) | 451 (1.59 us) | 239 (3.30 us) |
| Names that do not exist | **535** (1.34 us) | **529** (1.43 us) | 507 (1.47 us) | 462 (1.69 us) | 271 (3.23 us) |

| Work | EasyDNS, PGO | EasyDNS, no PGO | Unbound | BIND | PowerDNS Recursor | dnsmasq |
|---|---:|---:|---:|---:|---:|---:|
| Warm cache | **524** (1.44 us) | 487 (1.48 us) | 439 (1.77 us) | 270 (3.21 us) | 341 (2.03 us) | 248 (2.97 us) |
| Block list, 20 % blocked | **506** (1.53 us) | 485 (1.60 us) | 393 (2.03 us) | 230 (3.85 us) | 371 (2.17 us) | 257 (3.31 us) |
| Cache miss | **66** (12.6 us) | 63 (13.3 us) | **65** (12.5 us) | 59 (15.4 us) | 31 (29.8 us) | 50 (16.9 us) |

* With PGO no server was ahead of EasyDNS by more than the spread of the runs in any of the nine kinds of work. Equal
  within that spread: NSD with small zones, signed or not, and with names that do not exist, and Unbound at cache misses.
* PGO saves up to 7 % of the CPU time per query and nothing that can be measured with a million names.
* The profile came from the same kinds of work as the measurement, only shorter, which favours this build a little.
  The profile of the packages is made elsewhere, so their results can differ.
* PowerDNS Recursor and dnsmasq had three runs. Other programs on the desktop disturbed several of the first three rounds
  for all servers; no run was left out.

The tables below are an earlier session of three runs with all nine servers and EasyDNS without PGO. Compare
results only within one session.

### Own zones (authoritative)

Thousands of queries per second; the best result of a line, and those within 3 % of it, are bold.

| Work | EasyDNS | NSD | Knot DNS | PowerDNS | BIND |
|---|---:|---:|---:|---:|---:|
| 10 000 names: 80 % A, 10 % MX, 10 % NXDOMAIN | **558** | **564** | 471 | 361 | 289 |
| The same zone signed (ECDSA, NSEC3), DO bit set | 462 | **508** | 424 | 345 | 236 |
| 1 000 000 names, 10 % NXDOMAIN | **460** | 436 | 369 | 140 | 239 |
| 300 000 names signed (1.8 million records), DO bit set | **415** | 357 | 304 | 82 | 189 |
| 1000 small zones: A, MX, TXT, NS | **554** | **558** | 502 | 363 | 266 |
| Names that do not exist, each only once | **575** | **567** | 470 | 110 | 275 |

CPU time per query in microseconds, less is better:

| Work | EasyDNS | NSD | Knot DNS | PowerDNS | BIND |
|---|---:|---:|---:|---:|---:|
| 10 000 names | 1.34 | 1.29 | 1.63 | 2.27 | 2.97 |
| The same signed | 1.68 | 1.49 | 1.85 | 2.38 | 3.74 |
| 1 000 000 names | 1.71 | 1.87 | 2.23 | 6.58 | 3.70 |
| 300 000 names signed | 1.94 | 2.33 | 2.72 | 11.72 | 4.86 |
| 1000 small zones | 1.36 | 1.32 | 1.52 | 2.23 | 3.25 |
| Names that do not exist | 1.31 | 1.32 | 1.66 | 8.72 | 3.17 |

Memory in MB:

| Zone | EasyDNS | NSD | Knot DNS | PowerDNS | BIND |
|---|---:|---:|---:|---:|---:|
| 10 000 names | **9** | 46 | 12 | 75 | 30 |
| The same signed | **21** | 59 | **21** | 103 | 40 |
| 1 000 000 names | 422 | **285** | 289 | 563 | 371 |
| 300 000 names signed | **336** | 510 | 363 | 718 | 523 |
| 1000 small zones | **11** | 49 | 12 | 65 | 40 |

### Resolver (forwarding to an upstream on the same machine)

| Work | EasyDNS | Unbound | PowerDNS Recursor | dnsmasq | BIND | AdGuard Home |
|---|---:|---:|---:|---:|---:|---:|
| Warm cache, 100 000 names by popularity | **498** | 443 | 408 | 299 | 269 | 44 |
| The same with a block list of 100 000 domains, 20 % blocked | **492** | 394 | 389 | 272 | 225 | 34 |
| Every name new (cache miss) | 65 | **73** | 31 | 50 | 55 | 26 |
| CPU per query, warm cache | 1.54 us | 1.75 us | 1.96 us | 2.86 us | 3.19 us | 21.5 us |
| CPU per query, block list | 1.58 us | 2.02 us | 2.08 us | 3.15 us | 3.97 us | 28.0 us |
| CPU per query, cache miss | 13.3 us | **11.9 us** | 29.8 us | 18.1 us | 16.1 us | 36.5 us |
| Memory, warm cache | 70 MB | 53 MB | 82 MB | **26 MB** | 56 MB | 101 MB |
| Memory, block list | 81 MB | 80 MB | 116 MB | **33 MB** | 149 MB | 588 MB |

### Response time

At 5000 queries/s, a usual load, all servers but AdGuard Home answer equally fast: the median is 9 to 11 us from zones and
from the cache (AdGuard Home 21 us). A cache miss takes 22 us with dnsmasq, 23 us with Unbound, 27 us with EasyDNS, 30 us with
BIND and PowerDNS and 41 us with AdGuard Home. EasyDNS then uses more CPU time per query than NSD, Knot DNS, PowerDNS and Unbound
(5.3 to 6.0 us against 3.3 to 4.7 us); that is less than 3 % of the core.

Except at cache misses, the median wait on a full core is 0.55-0.75 ms with EasyDNS and 0.3-0.5 ms with NSD, Knot DNS and Unbound. EasyDNS and
PowerDNS Recursor lost no query; the others dropped 0.1-0.9 % (AdGuard Home up to 1.6 %, dnsmasq 2.1 % at cache misses) and so
kept a shorter queue.

### How to read it

These points are about the session with all nine servers, without PGO.

* **Against BIND**, EasyDNS answers 1.8 to 2.2 times as many queries from own zones and from the cache, and 1.2 times as
  many at cache misses.
* **Against NSD**, the fastest of the others for own zones: equal for small zones and names that do not exist, 6 % faster with a
  million names and 16 % faster with a large signed zone. NSD is 10 % faster with the small signed zone.
* **Against Knot DNS and PowerDNS**: faster in every kind of work.
* **Against other resolvers**: the fastest with a warm cache (12 % before Unbound) and with a block list (25 %).
* **Where EasyDNS loses**: cache misses (Unbound needs 10 % less CPU time), the small signed zone (NSD), memory of a very large
  unsigned zone (NSD and Knot DNS need a third less, BIND 12 % less) and memory of the resolver (dnsmasq, Unbound and BIND).
  EasyDNS opens a new socket with a random port for every question to an upstream, as protection against forged answers.
* Differences below about 10 % are within the spread of the runs.
* **Settings**: one thread each, minimal answers, no query log, no rate limit and no DNSSEC validation. Caches were
  large enough for all names. The block list was a local zone list in Unbound, an RPZ zone in BIND and PowerDNS Recursor,
  `address=` lines in dnsmasq and user rules in AdGuard Home. PowerDNS Authoritative used its `bind` backend.
  The complete configurations are in the script.
* **Limits**: loopback without a network card, one core, a notebook processor. Recursion from the root servers, DNSSEC
  validation, encrypted transports and many cores were not measured.

## Measured: EasyDNS 0.1.15 (package with PGO) vs BIND 9.20

`scripts/bench-typical.py`, 2026-12-31. "Package" is `easydns_0.1.15-1_amd64.deb` from
repo.linuxiarz.pl, which is built with profile-guided optimization (PGO). "Own build" is
`cargo build --release` of the same source without it. BIND is 9.20.31 from Arch Linux.
Desktop with an Intel Core Ultra 5 225U; the server ran on one performance core (4.8 GHz), five query generators
on other cores, all over loopback. Medians of three runs of 3 seconds, servers taking turns.
Both servers gave the same answers (response codes compared; sizes differ by a few bytes).

### One core, kept full

| Work | Package | Own build | BIND | CPU per query: package / own build / BIND |
|---|---:|---:|---:|---:|
| Own zone, 10 000 names: 80 % A, 10 % MX, 10 % NXDOMAIN | **505 k/s** | 462 k/s | 291 k/s | 1.55 / 1.71 / 2.94 us |
| The same zone signed (ECDSA, NSEC3), DO bit set | **271 k/s** | 296 k/s | 238 k/s | 3.24 / 2.92 / 3.72 us |
| 1000 small zones: A, MX, TXT, NS | **537 k/s** | 541 k/s | 256 k/s | 1.41 / 1.42 / 3.40 us |
| Names that do not exist, each only once | **305 k/s** | 288 k/s | 262 k/s | 2.86 / 3.07 / 3.32 us |
| Forwarder, warm cache, 100 000 names by popularity | 275 k/s | 238 k/s | 277 k/s | 2.99 / 3.56 / 3.13 us |
| The same with a block list of 100 000 domains, 20 % blocked | 223 k/s | 190 k/s | 232 k/s | 3.84 / 4.59 / 3.82 us |
| Forwarder, every name new (cache miss) | 41 k/s | 37 k/s | **54 k/s** | 22.2 / 24.8 / 16.9 us |

### Two cores

| Work | Package | Own build | BIND |
|---|---:|---:|---:|
| Own zone, 10 000 names | **661 k/s** | 554 k/s | 406 k/s |
| Forwarder, warm cache | 423 k/s | 352 k/s | 394 k/s |
| Forwarder with the block list | 332 k/s | 268 k/s | 314 k/s |

Medians of two runs. Seven generators do not fill two cores completely, so these are lower bounds.

### Response time and memory

| | Package | BIND |
|---|---:|---:|
| 5000 queries/s, own zone, median | 10 us | 12 us |
| 5000 queries/s, warm cache, median | 12 us | 12 us |
| 5000 queries/s, cache miss (upstream on the same machine), median | 30 us | 35 us |
| Full core, own zone, p99 | 0.7 ms | 0.8 ms |
| Full core, warm cache, p99 | **23 ms** | 0.7 ms |
| Memory: zone of 10 000 names | 16 MB | 30 MB |
| Memory: 1000 small zones | 15 MB | 40 MB |
| Memory: signed zone | 40 MB | 40 MB |
| Memory: warm cache | 64 MB | 57 MB |
| Memory: block list of 100 000 domains | 74 MB | 149 MB |

How to read it:

* **Own zones**: EasyDNS answers 1.1 to 2.1 times as many queries per core as BIND.
* **Resolver with a warm cache, also with a block list**: equal within the spread of the runs. With
  far fewer different names (they all fit into `cache.answer_entries`) EasyDNS is ahead, see
  the table for 0.1.15 and 0.1.10 below.
* **Cache misses are the weak point**: a forwarded question costs EasyDNS about 30 % more CPU time than
  BIND. This only matters far above usual loads; the wait for the upstream is much longer.
* **Overload**: when a core is full, answers from the encoded-answer cache go first and the others wait, up
  to 23 ms in the slowest 1 %. BIND keeps a shorter queue and loses about 0.3 % of the queries instead;
  EasyDNS lost none. At 5000 queries/s there is no such difference.
* **PGO** saves up to 16 % of the CPU time per query, most in the resolver. It makes no difference with many small zones.
  With the signed zone the own build was even 10 % faster. The two builds also used different compiler versions
  (1.101 and 1.100), so not all of the difference is due to PGO.
* Differences below about 10 % are within the spread of the runs. The p99 at 5000 queries/s is not given, because
  other programs on the desktop disturbed it for all three servers.
* **Limits**: loopback without a network card, one or two cores, a notebook processor. The upstream was another
  EasyDNS on the same machine. Recursion from the root servers and DNSSEC validation were not measured.

### 0.1.15 compared with 0.1.10 and 0.1.14

0.1.10 is the last version before zone history, zone checks, ANAME, DNS cookies, extended
errors, DNS64 and the other functions added since. Each server ran alone on **one** core,
kept full by three load generators on other cores, so CPU time per query is the cost of
the server itself. Medians of four interleaved runs of 3 seconds; one core of a desktop
with 14 threads, all three versions built the same way, new functions at their defaults.

| Work | 0.1.10 | 0.1.14 | 0.1.15 |
|---|---:|---:|---:|
| Own zone, repeated names | 3.07 us | 3.03 us | 3.03 us |
| Own zone, every name different (NXDOMAIN) | 4.18 us | 4.09 us | 4.19 us |
| Forwarded, from the cache | 2.96 us | 3.12 us | 2.97 us |
| Memory of the process under load (anonymous) | 6.2 MB | 6.3 MB | 5.2 MB |

Runs of the same version differ by up to 8 % (and the first round, on a cool processor,
was faster for all), so the differences in the table are noise: the functions added since
0.1.10 cost nothing that can be measured while they are off. `RSS` in `top` can show a
few MB more for 0.1.15: these are pages of the program file, which the system can drop.

### 0.1.9 query-log overhead

#### Before the second optimization (user benchmark, 2026-12-02)

Linux / Intel Core Ultra 5 225U, `easybench` on loopback (server and generator shared CPU), authoritative records, 50 concurrent clients, 3 runs, 15 seconds per run, median QPS. The results below refer to **the previous 0.1.9 logger, not the optimized code from this patch**. These are end-to-end loopback QPS, not outgoing recursion throughput.

| Variant | Median QPS | Cost vs same version, log OFF |
|---|---:|---:|
| 0.1.8 OFF | 138,035 | baseline |
| 0.1.8 all logs | 88,548 | -35.9% |
| 0.1.9 OFF | 150,401 | baseline |
| 0.1.9 blocked/errors | 141,334 | -6.0% |
| 0.1.9 all logs | 103,213 | -31.4% |
| 0.1.9 sampled 1/100 | 137,343 | -8.7% |

**Expected direction, not a measured improvement:** this follow-up change removes redundant QName heap allocations and redundant packet parsing on the logged UDP fast path, moves QName formatting to background workers, and shards the queue counters. The new QPS, p99, CPU, and dropped-event counts are **not yet measured**; compile with Rust >=1.88 and run the same benchmark with and without logging to quantify them. Check `dropped_total` to avoid mistaking lost logs for a speed-up.


The query logger adds event creation and one bounded `try_send` to the DNS hot path. DNS threads never write files or wait for log rotation; under saturation events are dropped (counter exposed) rather than blocking queries. The logger preserves the UDP authoritative fast path and packet-cache handling. File reads for the API query tail run on a blocking worker, scan at most 4 MiB and return at most 200 matching events per call. Enabling logging still has CPU, memory, storage and privacy costs. Use `easydns logging resolver-query stats` to monitor pressure. See [query-logging.md](query-logging.md).


> The sections above and the two below have **measurements of both servers on the same machine**
> (0.1.4 and 0.1.3, one server core). Everything after it is older material: single EasyDNS measurements
> and estimates derived from ISC's published Perflab results. Measure on your own hardware
> before sizing production (see "How to measure").

## Measured: EasyDNS 0.1.4 vs BIND 9.18 - compact zone storage

Same machine and method as the 0.1.3 measurements below (`scripts/bench-scenarios.sh
--cores 1 --duration 15`, one run, plus the 100 000-name signed zone measured by hand).
0.1.4 keeps RRsets in wire format and builds zones record by record.

| Scenario | BIND 9.18 | EasyDNS 0.1.3 | EasyDNS 0.1.4 |
|---|---|---|---|
| Authoritative mix, 10 000 records (saturation) | 213 k QPS | 270-302 k QPS | 324 k QPS |
| Unique non-existent names | 183 k QPS | 173-190 k QPS | 189 k QPS |
| Signed zone, DO=1 | 108 k QPS | 124-143 k QPS | 152 k QPS |
| Forwarder, cache hits | 227 k QPS | 296-349 k QPS | 349 k QPS |
| Round trip, one query in flight | 33 us | 33-36 us | 32 us |
| Memory: two 10 000-record zones (one signed) | 52-53 MB | 141-153 MB | **65-77 MB** |
| 1 M-record zone: load until first answer | 2.6 s (1.1-2.6 s over all runs) | 10 s | **1.6 s** |
| 1 M-record zone: memory | 311 MB | 1.35-1.6 GB | **350 MB** |
| 100 000 names, NSEC3-signed: start with the signed copy | 2.0 s (pre-signed file) | 4.9 s | **2.4 s** |
| same: memory | 172 MB | 545 MB | **220 MB** |
| same: first start, signing 100 000 names | - (signed offline) | 7.3 s / 268 MB | 7.0 s / 263 MB |

What changed:

* **Storage.** An RRset is kept as `[ttl][rdlength][rdata]...` with uncompressed names, plus
  its RRSIGs in the same form; the owner name is the node key. An A record takes 10 bytes
  instead of ~300 (`Record` with its own owner name and an enum of all RDATA types).
  Records are rebuilt only for the RRsets an answer needs - the measurements show no cost
  for query throughput.
* **Loading.** The zone file is tokenised lazily, common types are read directly (the
  generic parser kept every record in a map sorted by name - 25 % of the load time), records
  go to the zone one by one, and `easydns run` no longer parses every zone twice.
* **Signed zones.** Signing works from one copy of the zone, a restart compares the
  persisted signed zone with the source RRset by RRset in wire form, and periodic checks scan
  the zone without copying it.

Remaining gap in 0.1.4: 10-30 % more memory than BIND for large zones (one allocation per RRset,
hash map per name; gone in 0.1.17), and signing a large zone needs ~20 % more memory than serving it.

## Measured: EasyDNS 0.1.3 vs BIND 9.18 on the same machine

Setup: 2-vCPU VM (Intel Xeon @ 2.30 GHz, kernel 6.18), BIND 9.18.39 (Ubuntu 24.04 package),
EasyDNS 0.1.3 release build. Each server pinned to **one core** (`taskset`, BIND `-n 1`,
EasyDNS `udp_sockets: 1`), `dnsperf` pinned to the other core, 100 clients, up to 1 000
queries in flight, 15-20 s per run, UDP over loopback. Same zone files; BIND with
`minimal-responses yes`. Ranges are from three runs (`scripts/bench-vs-bind.sh` once,
`scripts/bench-scenarios.sh` twice).

| Scenario | BIND 9.18 | EasyDNS 0.1.3 | EasyDNS / BIND |
|---|---|---|---|
| Authoritative, 10 000 records, 80 % A / 10 % MX / 10 % NXDOMAIN | 173-194 k QPS | 270-302 k QPS | **~ 1.5x** |
| same, answer cache off (`answer_entries: 0`) | - | 247 k QPS | ~ 1.3x |
| Unique non-existent names (1 M random names, no answer reuse) | 160-169 k QPS | 173-190 k QPS | ~ 1.1x |
| Signed zone (NSEC3, ECDSA P-256), DO=1, 80 % A / 20 % NXDOMAIN | 108-121 k QPS | 124-143 k QPS | ~ 1.15x |
| Forwarder answering from its cache (1 000 names) | 180-212 k QPS | 296-349 k QPS | **~ 1.6x** |
| Round trip with one query in flight (no queueing) | 38-40 us | 33-36 us | similar |
| Lost queries at saturation | 0.08-0.15 % | 0 % | - |
| Average latency **at saturation** | 0.9-1.7 ms | 1.8-8 ms | BIND lower |
| Memory, two 10 000-record zones (one signed) | 53 MB | 141-153 MB | **BIND ~ 3x less** |
| Memory, forwarder | 38-39 MB | 23-24 MB | EasyDNS less |
| Zone of 1 000 000 records (500 000 names, A + TXT): load until first answer | 1.1-2.5 s | 10 s | **BIND ~ 4-9x faster** |
| same: resident memory | 311 MB | 1.35-1.6 GB | **BIND ~ 4-5x less** |

How to read it:

* **Throughput per core**: EasyDNS answers more queries per second than BIND 9.18 in every
  query workload measured here - most for repeated questions (encoded-answer cache) and
  forwarding from the cache, least for unique names and signed answers, where both do
  the full lookup.
* **Latency at saturation is a queueing effect**, not slower answers: with 1 000 queries in
  flight EasyDNS keeps every query (0 % lost) in its socket buffers and in-flight queue,
  BIND drops a few and keeps shorter queues. Below saturation (one query in flight) both
  answer in ~35-40 us including the generator. If you prefer dropping to queueing, lower
  `server.max_inflight`.
* **Memory and loading of large or signed zones are EasyDNS's weak point.** A signed zone
  takes about 17x the size of its zone file in memory (10 000 records signed with NSEC3:
  ~90 MB); a million-record zone needs ~1.6 kB per record and 10 s to load. **Fixed in
  0.1.4** (compact zone storage, section above).
* **Limits of this test**: one server core, a VM, loopback (no NIC, no interrupts on
  other cores), BIND **9.18** (9.20 is 4-7 % faster for authoritative traffic according to
  ISC), dnsperf sharing the host. Scaling to 8+ cores was not measured - run
  `scripts/bench-vs-bind.sh --cores 8` on real hardware before relying on the ratios.

## Reference points

| Source | Figure |
|---|---|
| EasyDNS 0.1.0, **measured** (docs/testing.md) | 54 600 QPS, authoritative A answers from a small zone over UDP, 2 vCPU container, load generator on the same 2 vCPUs; p50/p95/p99 = 0.87/1.43/1.89 ms; RSS 13 MB |
| ISC Perflab, BIND 9.20, 96-core servers ([ISC: BIND Authoritative Performance on Multi-core Systems](https://victor.isc.org/blogs/2026-09-03-new-perflab/)) | about 1 million QPS at about 30 cores (read from a chart); scaling flattens above ~16 cores. |
| ISC Perflab, BIND 9.20 vs 9.18 ([ISC, Dec 2025](https://www.isc.org/blogs/bind-auth-performance-december-2025/)) | 9.20 is 4-7 % faster than 9.18 for most authoritative profiles |

Averaged over 30 cores that is roughly 33 000 QPS per core for BIND 9.20. Per-core
throughput at low core counts is typically higher than this average.

## Estimated throughput - authoritative, small zone, UDP

| Cores | BIND 9.20 (estimate) | EasyDNS 0.1.0 (estimate) | EasyDNS / BIND |
|---|---|---|---|
| 1 | 40-70 k QPS | 30-45 k QPS | ~65-75 % |
| 2 | 80-130 k | 60-90 k (55 k measured with the load generator sharing the CPUs) | ~70 % |
| 4 | 150-250 k | 100-150 k | ~60 % |
| 8 | 300-450 k | 130-200 k | ~40-45 % |
| 16+ | 500 k - 1 M | 150-250 k (plateau) | ~25-30 % |

Why EasyDNS keeps up on small machines but falls behind on large ones:
* a Tokio task per packet and allocation-heavy decode/encode (hickory `Message`);
* answers are built per query (no pre-rendered wire answers);
* no `recvmmsg`/`sendmmsg` batching (one system call per packet).

The table above describes 0.1.0. See "Changes in 0.1.1" for what has been removed
from this list and what was measured.

## Changes in 0.1.1

| Change | Effect |
|---|---|
| **UDP socket group with SO_REUSEPORT** (`server.udp_sockets`, default one per CPU, max 16) | the kernel spreads queries over N sockets, each with its own receive loop: receiving is no longer serialised on one task. This was the main plateau above ~4 cores. |
| **Sharded cache** (16 locks instead of one; records copied after the lock is released) | cache hits from many cores no longer queue on one lock; boxed slices drop spare `Vec` capacity per entry |
| **Rate limiter**: client buckets in 16 shards, server-wide limit as a lock-free atomic (GCRA) | rate limiting (on by default) no longer takes two global locks per UDP query |
| `rate_limit.global_qps` default changed from 100 000 to **0 = no server-wide cap** | the old default capped every server at 100 k QPS regardless of hardware; per-client limits still apply |
| **Query coalescing** (forwarder and recursion) | N identical concurrent cache misses cost one upstream resolution; the others wait for its answer |
| No `String` allocation per query for metrics | small per-query saving |

Measured on the same 2-vCPU container as before (load generator sharing the CPUs,
`ebench -c 50`, 3 x 8 s runs):

| Build | QPS | p99 | RSS |
|---|---|---|---|
| 0.1.0 | 55 800 - 56 800 | 1.76 - 1.86 ms | 12.0 MB |
| 0.1.1, `udp_sockets: 1` | 56 000 - 57 200 | 1.70 - 1.82 ms | 12.7 MB |
| 0.1.1, `udp_sockets: 0` (2 sockets) | 59 400 - 60 100 | 1.74 - 1.76 ms | 12.3 MB |

That is about +6 % on 2 vCPUs. The changes target many-core machines, which this
container cannot show; the multi-core gain is **expected, not measured**. Revised
estimates for authoritative UDP (to be confirmed with dnsperf on real hardware):

| Cores | EasyDNS 0.1.0 (estimate) | 0.1.1 (estimate) | vs BIND 9.20 |
|---|---|---|---|
| 1-2 | 30-90 k | 30-95 k | ~70 % |
| 4 | 100-150 k | 120-180 k | ~70 % |
| 8 | 130-200 k | 220-320 k | ~65-70 % |
| 16+ | 150-250 k (plateau) | 350-550 k | ~50-60 % |

Memory: the socket group adds about 4 KiB of user-space buffer per socket; the kernel
receive/send buffers (1 MiB requested, capped by `net.core.rmem_max`/`wmem_max`) are only
filled while packets are queued. The cache and rate limiter keep the same entry limits as
before (cache `max_entries` is split across the shards; the limiter tracks at most 100 000
client prefixes in total). Coalescing holds one small waiter per waiting query, at most
1 024 per name.

At typical real-world loads (a few thousand QPS per server) both are far below their
limits; latency at low load is similar (sub-millisecond on a LAN).

## Round 2 (0.1.1): encoded-answer cache, batched UDP, prefetch

| Change | What it does |
|---|---|
| **Encoded-answer cache** (`cache.answer_entries`, default 100 000; 20 000 before 0.1.16) | identical queries are answered by copying stored response bytes and patching ID, question case and (for resolved data) TTLs - no parsing, policy, lookup or encoding. Invalidated at once by any zone change, reload or cache flush; client profile (view, ACL, block-list exemption, forward rules, transport) is part of the key. See [configuration.md](configuration.md#encoded-answer-cache-cacheanswer_entries). |
| **UDP fast path** | cache hits are answered inside the receive loop - no task spawned per packet |
| **Batched UDP on Linux** (`recvmmsg`/`sendmmsg`, 32 packets per call) | fewer system calls when packets queue up under heavy load |
| **Resolver prefetch** (`cache.prefetch`, default on) | popular entries (>= 2 hits, TTL >= 20 s) are refreshed in the background in the last 10 % of their TTL, so clients do not wait for re-resolution of popular names; for recursion and forwarding |
| Zone path normalisation | `file: ../x.zone` works before the data directory exists |

### Measured (2-vCPU container, release build, load generator on the same CPUs)

The load generator takes about half of the two CPUs, so QPS understates the server's
gain. The meaningful number is the **server CPU time per answered query** (from
`/proc/<pid>/stat` over 10 s of `ebench -c 50`):

| Workload | Answer cache off | Answer cache on | Change |
|---|---|---|---|
| One name repeated (best case) | 14.4-14.8 us/query ~ 68 k QPS per core | 6.3-6.7 us/query ~ **150 k QPS per core** | **2.2x** |
| Realistic mix: 10 000 names, 80 % A / 10 % MX / 10 % random NXDOMAIN | 14.4-16.0 us ~ 65 k QPS per core | 8.7-9.3 us ~ **110 k QPS per core** | **1.65x** |
| Forwarder answering from its cache (resolver/forwarder hot path) | 14.5-14.9 us ~ 68 k QPS per core | 6.4-6.8 us ~ **150 k QPS per core** | **2.2x** |
| QPS seen by the generator (single name) | ~57 k | ~70 k | +22 % |
| p99 latency (single name) | 1.8-2.0 ms | 1.4-1.5 ms | -25 % |
| RSS | 12.9 MB | 11.4 MB | - |

Batched `recvmmsg`/`sendmmsg` showed **no measurable gain in this setup**: the generator
waits for each answer, so batches hold 1-2 packets (confirmed with `strace -c`: one
`recvmmsg` and one `sendmmsg` per ~1.3 queries). It pays off only when packets queue in
the socket under real load; it does not cost anything measurable at low batch sizes.

### Updated estimate vs BIND 9.20 (authoritative UDP) - not measured on multi-core yet

Per core, EasyDNS now spends about 6-9 us per answered query on cacheable traffic.
BIND's published figure of roughly 1 M QPS on ~30 cores is ~33 k QPS per core on that
hardware (more per core at low core counts). The two numbers come from different
machines and methods, so they are **not directly comparable**; the realistic reading:

| Traffic | Before round 2 | Now (estimate) |
|---|---|---|
| Repeated queries (typical authoritative traffic, popular names) | ~70 % of BIND per core | **about BIND's level, possibly above** on few cores |
| Unique names / random-subdomain floods (cache misses) | ~65-70 % | 0.1.3: fast path, see below |
| Scaling to 8-16 cores | estimated 65-70 % (SO_REUSEPORT, round 1) | similar or better; shared structures are sharded, but contention was not measured |

To replace these estimates with facts run `scripts/bench-vs-bind.sh` on a machine with
8+ cores: it starts BIND and EasyDNS with the same 10 000-record zone on the same pinned
cores and drives both with `dnsperf` (80 % existing names, 10 % MX, 10 % random
NXDOMAIN), reporting QPS, latency, loss and RSS for BIND, EasyDNS and EasyDNS with the
answer cache off.

## Round 3 (0.1.3): cache-miss fast path, large zones, RFC 8198

Same 2-vCPU container and method (server CPU time per answered query from
`/proc/<pid>/stat`, `ebench -c 50`, release build, answer cache **off** so that every query
is a miss):

| Path | us per query | ~ QPS per core |
|---|---|---|
| 0.1.2 full path (decode `Message` -> lookup -> build `Message` -> encode) | ~17 | ~60 k |
| 0.1.3 fast path (question read from the wire, answer written into the buffer, inline in the receive loop) | **~9-10** | **~100-110 k** |
| encoded-answer cache hit (for comparison) | ~8 | ~125 k |

So unique names and random-subdomain floods against authoritative zones now cost about the
same as cache hits; the estimate vs BIND for that traffic moves from ~65-70 % to roughly
BIND's level per core (still not measured on multi-core hardware). The fast path takes
plain questions only; everything else, and every answer it cannot produce exactly, goes the
full path (`fast_path_matches_full_path` compares both byte for byte).

**Large zones** (1 000 000 records: 500 000 names with A + TXT; `crates/dns-authoritative/tests/bigzone.rs`, ignored by default):

| | 0.1.2 | 0.1.3 |
|---|---|---|
| start-up (parse + validate + index) | ~20 s | **~14 s** |
| peak memory while parsing | 1.15 GB | **0.61 GB** |
| resident memory when serving | ~1.6 GB | ~1.6 GB |

Resident memory per record is unchanged (~1.6 kB); bringing it to the 300-500 B range
needs wire-format or trie storage and is on the roadmap. An allocator swap (mimalloc) was
tried: faster lookups but higher RSS, so it was not adopted.

**Resolver, cache misses against signed zones**: with `aggressive_nsec` (RFC 8198) a
random-subdomain flood against a DNSSEC-signed zone costs one upstream query per NSEC/NSEC3
gap instead of one per name; the rest is answered from validated proofs at cache speed.

## Other workloads (estimates)

| Workload | Comparison | Reason |
|---|---|---|
| Recursive, **cache hit** | **measured** for 0.1.15 (above): equal to BIND 9.20. 0.1.0: ~50-70 % of BIND on 1-4 cores, falling behind on more cores. 0.1.1: sharded cache, expected to scale with cores | 0.1 had a single-lock cache |
| Recursive, **cache miss** | latency similar (dominated by network RTT); EasyDNS sends more upstream queries (0.1.0: ~10-30 %; coalescing removes duplicates for identical concurrent questions, RFC 8198 removes most queries for non-existent names in signed zones) | simpler server selection; coalescing covers whole client questions, not the resolver's internal NS-address lookups |
| DNSSEC validation | similar per-signature cost (ring); EasyDNS caches zone key states 300 s | key cache with fixed TTL |
| Zone transfers (AXFR/IXFR) | comparable for small and medium zones | 16 KiB messages, journal-based IXFR on both sides |
| Large zones (>= 1 M records): load time | **measured** (above): BIND 9.18 1.1-2.5 s, EasyDNS 10 s | text parser + per-record allocation |
| Large zones: memory | **measured** (above): BIND 311 MB, EasyDNS 1.35-1.6 GB for 1 M records | `Record` objects with owned names in hash maps (BIND: RBT / qp-trie in 9.20) |
| Idle memory | EasyDNS ~10-20 MB, BIND ~30-80 MB | small runtime, no preallocated pools |
| DoT | comparable per connection | rustls; TCP_NODELAY fixed (0.1.1: new connection 44 ms -> 0.5 ms on loopback) |
| DoH | comparable (0.1.1) | HTTP/2 multiplexing like BIND; 0.1.0 had HTTP/1.1 only |
| Encrypted forwarding (DoT/DoH upstreams) | 0.1.1: persistent connections - 0.06 ms (DoT) / 0.13 ms (DoH h2) per query on loopback vs ~0.5 ms with a handshake per query | see [secure-dns.md](secure-dns.md) |
| Reload of one changed zone | faster in EasyDNS | only changed zones are re-published (atomic pointer swap); BIND `rndc reload` re-reads all zones |

## Planned improvements (by expected impact)

Done: SO_REUSEPORT socket group, sharded cache and rate limiter, query coalescing
(round 1); encoded-answer cache with UDP fast path, batched UDP on Linux, resolver
prefetch (round 2); cache-miss fast path, chunked zone loading, RFC 8198 (round 3).

1. Measure on 8-32 cores with `scripts/bench-vs-bind.sh` and update the tables above.
2. Fuzz the fast path (`fuzz/`) as part of the 0.1.4 campaign.
3. Resolver: coalescing of internal lookups (NS addresses, DNSKEY/DS).

## How to measure

Automated comparison on one machine. `bench-typical.py` needs `gcc` and `bind9`; the other two need `dnsperf` too:
```bash
scripts/bench-typical.py --easydns package=/usr/bin/easydns --easydns own=target/release/easydns
# nine kinds of work (own zones, also large and signed ones, and a forwarder), table at the end; --light: response time at 5000 queries/s,
# --cores 0,2 --upstream 10 --generators 4,5,6,7,8,9,11: two cores, --only mix,popular: some of them
scripts/bench-typical.py --other nsd=/usr/bin/nsd --other knot=/usr/bin/knotd --other unbound=/usr/bin/unbound
# other servers: also dnsmasq, recursor, pdns, adguardhome; each runs the work that is made for its kind of server.
# The configuration that each one gets is written out in the script.
scripts/bench-vs-bind.sh --cores 8 --duration 30 --clients 200
# -> bench-results/bench-<date>.md: BIND / EasyDNS / EasyDNS without answer cache
scripts/bench-scenarios.sh --cores 1 --duration 15
# -> bench-results/scenarios-<date>.md: mix, latency, unique names, signed zone (DO=1),
#   forwarder cache hits, 1 M-record zone load time and memory
```
Server CPU time per query (works on small machines, where the generator competes for
CPUs): compare `utime+stime` from `/proc/<pid>/stat` before and after a run.

Manual: run both servers on the **same machine** with the same zone, and the load generator on
another machine:

```bash
easybench @SERVER -d queries.txt --qps 0 --duration 60s -c 200 --i-own-this-server --json
dnsperf -s SERVER -d queries.txt -l 60 -c 200 -Q 1000000     # BIND's tool, for cross-checks
resperf -s SERVER -d queries.txt -m 200000                    # resolver capacity ramp
```

Record cores, CPU model, kernel, QPS, p50/p95/p99, lost queries, CPU and RSS
(`process_resident_memory_bytes`), and the cache hit ratio for resolvers.

**Measurement note (2026-12-02, user benchmark, 3×15 s, localhost):**
The split-logger build measured 150,304 QPS in `v019_off` and 153,971 in
`v019_enabled_idle` for authoritative traffic (compared with 153,098 in
`v018_off`), and 151,165/152,187 QPS for forwarding cache versus 148,790 in
`v018_off`. Full logging measured 119,636 QPS authoritative and 118,178 QPS
forward-cache (roughly 20–22% below the same-version OFF baseline). These are
prior measurements, not a benchmark of the rename. Generator and server shared
CPU, and runtime variability is visible in the results. The schema rename and
strict separation require a fresh A/B run before a QPS impact can be claimed.
