#!/usr/bin/env python3
"""EasyDNS and other DNS servers under typical work, one after the other on the same CPU cores.

  scripts/bench-typical.py [--easydns NAME=PATH ...] [--named PATH] [--other KIND=PATH ...] [--rounds 3] [--seconds 3]
                           [--cores 0] [--generators 4,5,6,7,8] [--upstream 2] [--only mix,...]

Several --easydns compare builds (e.g. the package with PGO and your own). KIND is
unbound, dnsmasq, recursor (PowerDNS Recursor), adguardhome, nsd, knot or pdns (PowerDNS
Authoritative); each takes part in the scenarios made for its kind of server. Scenarios:
  mix       zone of 10 000 names: 80 % A, 10 % MX, 10 % names that do not exist
  signed    the same signed with ECDSA P-256 and NSEC3, queries with the DO bit
  big       zone of 1 000 000 names, 90 % of the queries for random ones, 10 % do not exist
  bigsigned the same with 300 000 names, signed with ECDSA and NSEC3 (1.8 million records,
            the same file for all servers), DO bit set
  zones     1000 small zones, A, MX, TXT and NS of random ones
  popular   forwarder with a warm cache, 100 000 names asked by popularity (Zipf)
  miss      forwarder, every name is new and has to be fetched
  random    names that do not exist in an own zone, each only once (an attack)
  filter    like popular, and 20 % of the queries hit a block list of 100 000 domains
            (BIND: the same list as an RPZ zone)
Each server is started anew for every run and kept full. CPU time per query is that of the
server process, from /proc. "light" runs send 5000 queries/s for the response time.
Needs: gcc, named, dnssec-keygen, dnssec-signzone, dig, taskset. Changes nothing on the system.
"""
import argparse, collections, json, os, pathlib, random, shutil, signal, statistics, subprocess, sys, tempfile, time

root = pathlib.Path(__file__).resolve().parent.parent
ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
ap.add_argument("--easydns", action="append"); ap.add_argument("--named", default=shutil.which("named"))
ap.add_argument("--other", action="append", default=[], metavar="KIND=PATH")
ap.add_argument("--pdns-modules", help="directory with libbindbackend.so")
ap.add_argument("--answer-entries", type=int, help="cache.answer_entries of EasyDNS; a NAME that ends in + has 200 000")
ap.add_argument("--no-bind", action="store_true")
ap.add_argument("--rounds", type=int, default=3); ap.add_argument("--seconds", type=float, default=3)
ap.add_argument("--cores", default="0"); ap.add_argument("--generators", default="4,5,6,7,8"); ap.add_argument("--upstream", default="2")
ap.add_argument("--only", default="mix,signed,big,bigsigned,zones,popular,miss,random,filter"); ap.add_argument("--light", action="store_true")
ap.add_argument("--window", type=int, default=64, help="queries in flight per generator")
o = ap.parse_args()
servers = [s.split("=", 1) for s in (o.easydns or [f"EasyDNS={root}/target/release/easydns"])] + ([] if o.no_bind else [["BIND", o.named]]) + [s.split("=", 1) for s in o.other]
ncores = len(o.cores.split(",")); gens = o.generators.split(",")
W = pathlib.Path(tempfile.mkdtemp(prefix="easydns-typical.")); P, U = 15501, 15502
subprocess.run(["gcc", "-O2", "-w", "-o", W / "loadgen", root / "scripts/loadgen.c"], check=True)
rnd = random.Random(7); only = o.only.split(",")

HEAD = "$TTL 3600\n@ IN SOA ns1 hostmaster 1 3600 600 1209600 300\n@ IN NS ns1\nns1 IN A 127.0.0.1\n@ IN MX 10 mail\nmail IN A 192.0.2.25\n"
def zone(name, n, extra=""):
    (W / f"{name}.zone").write_text(HEAD + extra + "".join(f"h{i} IN A 198.51.{i >> 8 & 255}.{i & 255}\n" for i in range(n)))
def queries(name, lines): (W / f"{name}.txt").write_text("\n".join(lines) + "\n")
def mix(z, n=200000):
    for _ in range(n):
        r = rnd.random()
        yield f"h{rnd.randrange(10000)}.{z} A" if r < .8 else f"{z} MX" if r < .9 else f"nx{rnd.randrange(10**6)}.{z} A"
def big(z, n):
    for _ in range(3000000): yield f"h{rnd.randrange(n)}.{z} A" if rnd.random() < .9 else f"nx{rnd.randrange(10**9)}.{z} A"
def signzone(z):
    keys = [subprocess.run(["dnssec-keygen", "-q", "-a", "ECDSAP256SHA256", *f, z], cwd=W, check=True, capture_output=True, text=True).stdout.strip() for f in (["-f", "KSK"], [])]
    (W / f"{z}.s").write_text((W / f"{z}.zone").read_text() + "".join((W / f"{k}.key").read_text() for k in keys))
    subprocess.run(["dnssec-signzone", "-q", "-o", z, "-3", "-", "-H", "0", "-f", f"{z}.signed", f"{z}.s"], cwd=W, check=True, capture_output=True)
if "big" in only: zone("big.test", 1000000); queries("big", big("big.test", 1000000))
if "bigsigned" in only: zone("bigsigned.test", 300000); queries("bigsigned", big("bigsigned.test", 300000)); signzone("bigsigned.test")
zone("example.test", 10000); zone("signed.test", 10000); zone("up.bench", 100000, "*.w IN A 192.0.2.1\n")
queries("mix", mix("example.test")); queries("signed", mix("signed.test"))
queries("random", (f"u{i}.example.test A" for i in rnd.sample(range(10**9), 4000000)))
queries("miss", (f"u{i}.w.up.bench A" for i in rnd.sample(range(10**9), 2000000)))
popular = rnd.choices(range(100000), weights=[1 / (i + 1) for i in range(100000)], k=400000)
queries("popular", (f"h{i}.up.bench {'A' if rnd.random() < .7 else 'AAAA'}" for i in popular))
queries("filter", (f"ads{rnd.randrange(100000)}.blocked.bench A" if rnd.random() < .2 else f"h{i}.up.bench A" for i in popular))
(W / "many").mkdir()
for i in range(1000): (W / "many" / f"z{i}").write_text(HEAD + 'www IN A 192.0.2.1\n@ IN A 192.0.2.1\n@ IN TXT "v=spf1 mx -all"\n')
queries("zones", (f"{rnd.choice(['', '', 'www.', 'mail.'])}z{rnd.randrange(1000)}.test {rnd.choice(['A'] * 6 + ['MX', 'MX', 'TXT', 'NS'])}" for _ in range(200000)))
(W / "block.txt").write_text("".join(f"ads{i}.blocked.bench\n" for i in range(100000)))
(W / "block.dnsmasq").write_text("".join(f"address=/ads{i}.blocked.bench/\n" for i in range(100000)))
(W / "rpz.zone").write_text("$TTL 60\n@ IN SOA l l 1 3600 600 86400 60\n@ IN NS l.\n" + "".join(f"ads{i}.blocked.bench IN CNAME .\n*.ads{i}.blocked.bench IN CNAME .\n" for i in range(100000)))
if "signed" in only: signzone("signed.test")

OWN = {"mix", "signed", "big", "bigsigned", "zones", "random"}
def easy(kind, port=P, entries=o.answer_entries):
    z = {"mix": ["example.test"], "random": ["example.test"], "signed": ["signed.test"], "big": ["big.test"], "bigsigned": ["bigsigned.test"], "up": ["up.bench"]}.get(kind, [])
    if kind == "zones": zs = [f"{{ name: z{i}.test, type: primary, file: {W}/many/z{i} }}" for i in range(1000)]
    else: zs = [f"{{ name: {n}, type: primary, file: {W}/{n}.{'signed' if kind == 'bigsigned' else 'zone'}" + (f", dnssec: {{ keys_dir: {W}/k, algorithm: ecdsap256, denial: nsec3 }}" if kind == "signed" else "") + " }" for n in z]
    c = f"server: {{ listen: ['127.0.0.1:{port}'], data_dir: {W}/data-{kind}, udp_sockets: {ncores if port == P else 1} }}\nlogging: {{ level: warn }}\nrate_limit: {{ enabled: false }}\napi: {{ enabled: false }}\nmetrics: {{ enabled: false }}\n"
    if zs: c += "zones:\n" + "".join(f"  - {x}\n" for x in zs)
    else: c += f"recursion: {{ allowed_clients: ['127.0.0.1/32'] }}\nresolution: {{ default: forward }}\nupstreams: {{ servers: ['127.0.0.1:{U}'] }}\n"
    if kind == "filter": c += f"policy: {{ blocklists: [ {{ name: ads, file: {W}/block.txt }} ], block_action: nxdomain }}\n"
    if entries: c += f"cache: {{ answer_entries: {entries} }}\n"
    f = W / f"{kind}.yaml"; f.write_text(c); return ["run", "-c", str(f)]
def bind(kind):
    z = {"mix": [("example.test", "example.test.zone")], "random": [("example.test", "example.test.zone")], "signed": [("signed.test", "signed.test.signed")], "big": [("big.test", "big.test.zone")], "bigsigned": [("bigsigned.test", "bigsigned.test.signed")],
         "zones": [(f"z{i}.test", f"many/z{i}") for i in range(1000)], "filter": [("rpz", "rpz.zone")]}.get(kind, [])
    rec = "recursion no;" if kind in OWN else f"recursion yes; forward only; forwarders {{ 127.0.0.1 port {U}; }};"
    if kind == "filter": rec += ' response-policy { zone "rpz"; } qname-wait-recurse no;'
    f = W / f"{kind}.conf"
    f.write_text(f'options {{ directory "{W}"; listen-on port {P} {{ 127.0.0.1; }}; listen-on-v6 {{ none; }}; pid-file none; session-keyfile "{W}/sk"; dnssec-validation no; notify no; minimal-responses yes; {rec} }};\ncontrols {{ }}; logging {{ category default {{ null; }}; }};\n'
                 + "".join(f'zone "{n}" {{ type primary; file "{W}/{p}"; }};\n' for n, p in z))
    return ["-f", "-n", str(ncores), "-c", str(f)]
def conf(name, text): f = W / name; f.write_text(text); return str(f)
def zone_files(kind): return [(f"z{i}.test", f"{W}/many/z{i}") for i in range(1000)] if kind == "zones" else [(z, f"{W}/{z}.{e}") for z, e in [{"signed": ("signed.test", "signed"), "bigsigned": ("bigsigned.test", "signed"), "big": ("big.test", "zone")}.get(kind, ("example.test", "zone"))]]
def dnsmasq(kind):
    return ["-k", "-C", conf("dnsmasq.conf", f"port={P}\nlisten-address=127.0.0.1\nbind-interfaces\nno-resolv\nno-hosts\nno-poll\nserver=127.0.0.1#{U}\ncache-size=150000\ndns-forward-max=2000\nuser=\npid-file={W}/dnsmasq.pid\n"
            + (f"conf-file={W}/block.dnsmasq\n" if kind == "filter" else ""))]
def unbound(kind):
    return ["-d", "-c", conf("unbound.conf", f"""server:
  interface: 127.0.0.1@{P}
  access-control: 127.0.0.0/8 allow
  num-threads: {ncores}
  so-reuseport: yes
  outgoing-range: 4096
  num-queries-per-thread: 2048
  msg-cache-size: 64m
  rrset-cache-size: 128m
  module-config: "iterator"
  minimal-responses: yes
  do-not-query-localhost: no
  use-syslog: no
  verbosity: 0
  chroot: ""
  username: ""
  directory: "{W}"
  pidfile: ""
""" + ("".join(f'  local-zone: "ads{i}.blocked.bench." always_nxdomain\n' for i in range(100000)) if kind == "filter" else "")
        + f'remote-control:\n  control-enable: no\nforward-zone:\n  name: "."\n  forward-addr: 127.0.0.1@{U}\n')]
def recursor(kind):
    d = W / "recursor"; d.mkdir(exist_ok=True)
    (d / "recursor.yml").write_text(f"""incoming: {{ listen: ['127.0.0.1:{P}'], allow_from: ['127.0.0.0/8'], max_concurrent_requests_per_tcp_connection: 10 }}
outgoing: {{ dont_query: [], source_address: ['127.0.0.1'] }}
dnssec: {{ validation: off }}
logging: {{ loglevel: 3, disable_syslog: true }}
recursor:
  threads: {ncores}
  socket_dir: {d}
  daemon: false
  security_poll_suffix: ''
  forward_zones_recurse: [ {{ zone: ., forwarders: ['127.0.0.1:{U}'] }} ]
""" + (f"  rpzs: [ {{ name: {W}/rpz.zone, policyName: rpz }} ]\n" if kind == "filter" else ""))
    return [f"--config-dir={d}"]
def adguardhome(kind):
    rules = "user_rules:\n" + "".join(f"  - '||ads{i}.blocked.bench^'\n" for i in range(100000)) if kind == "filter" else "user_rules: []\n"
    f = conf("adguardhome.yaml", f"""http: {{ address: '127.0.0.1:15503' }}
users: []
dns:
  bind_hosts: [127.0.0.1]
  port: {P}
  ratelimit: 0
  upstream_dns: ['127.0.0.1:{U}']
  bootstrap_dns: ['127.0.0.1:{U}']
  cache_enabled: true
  cache_size: 67108864
  max_goroutines: 0
  aaaa_disabled: false
querylog: {{ enabled: false }}
statistics: {{ enabled: false }}
filters: []
filtering: {{ protection_enabled: true, filtering_enabled: true, blocking_mode: nxdomain, filters_update_interval: 0 }}
schema_version: 29
""" + rules)
    return ["--no-check-update", "-w", str(W), "-c", f]
def nsd(kind):
    return ["-d", "-c", conf("nsd.conf", f"""server:
  ip-address: 127.0.0.1@{P}
  server-count: {ncores}
  reuseport: yes
  username: ""
  zonesdir: "{W}"
  pidfile: ""
  xfrdfile: ""
  zonelistfile: "{W}/nsd.list"
  xfrdir: "{W}"
  minimal-responses: yes
  rrl-ratelimit: 0
  rrl-whitelist-ratelimit: 0
remote-control:
  control-enable: no
""" + "".join(f'zone:\n  name: "{n}"\n  zonefile: "{f}"\n' for n, f in zone_files(kind)))]
def knot(kind):
    (W / "knot").mkdir(exist_ok=True)
    return ["-c", conf("knot.conf", f"""server:
  listen: 127.0.0.1@{P}
  rundir: {W}/knot
  udp-workers: {ncores}
  tcp-workers: 1
  background-workers: 1
log:
  - target: stderr
    any: warning
database:
  storage: {W}/knot
template:
  - id: default
    zonefile-sync: -1
    journal-content: none
zone:
""" + "".join(f"  - domain: {n}\n    file: {f}\n" for n, f in zone_files(kind)))]
def pdns(kind):
    d = W / "pdns"; shutil.rmtree(d, ignore_errors=True); d.mkdir()
    (d / "named.conf").write_text("".join(f'zone "{n}" {{ type master; file "{f}"; }};\n' for n, f in zone_files(kind)))
    (d / "pdns.conf").write_text(f"""launch=bind
bind-config={d}/named.conf
bind-dnssec-db={d}/keys.db
local-address=127.0.0.1
local-port={P}
receiver-threads={ncores}
distributor-threads={ncores}
reuseport=yes
socket-dir={d}
guardian=no
daemon=no
loglevel=3
security-poll-suffix=
cache-ttl=60
query-cache-ttl=60
negquery-cache-ttl=60
""" + (f"module-dir={o.pdns_modules}\n" if o.pdns_modules else ""))
    util = [pathlib.Path(dict(servers)["pdns"]).with_name("pdnsutil"), f"--config-dir={d}"]
    for c in [["create-bind-db", d / "keys.db"]] + ([["set-presigned", f"{kind}.test"], ["set-nsec3", f"{kind}.test", "1 0 0 -"]] if kind.endswith("signed") else []):
        x = subprocess.run([*util, *c], capture_output=True, text=True)
        if x.returncode: sys.exit(f"pdnsutil {c}: {x.stdout}{x.stderr}")
    return [f"--config-dir={d}"]
CONFIG = {"BIND": bind, "dnsmasq": dnsmasq, "unbound": unbound, "recursor": recursor, "adguardhome": adguardhome, "nsd": nsd, "knot": knot, "pdns": pdns}
CACHES, ZONES = {"dnsmasq", "unbound", "recursor", "adguardhome"}, {"nsd", "knot", "pdns"}
def tree(pid):
    """The process and its children: NSD answers in a child process."""
    out = [pid]
    for q in out:
        for t in pathlib.Path(f"/proc/{q}/task").glob("*/children"): out += map(int, t.read_text().split())
    return out
def cpu1(pid): s = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split(); return (int(s[11]) + int(s[12])) / os.sysconf("SC_CLK_TCK")
def cpu(pid): return sum(map(cpu1, tree(pid)))
def mem(pid):
    if len(tree(pid)) > 1: return sum(int(l.split()[1]) for q in tree(pid) for l in open(f"/proc/{q}/smaps_rollup") if l.startswith("Pss:")) / 1024
    return sum(int(l.split()[1]) for l in open(f"/proc/{pid}/status") if l.startswith(("RssAnon", "RssFile"))) / 1024
def start(cmd, cores, name, port):
    log = open(W / "log", "w"); p = subprocess.Popen(["taskset", "-c", cores, *map(str, cmd)], stdout=log, stderr=log)
    for _ in range(2000):
        r = subprocess.run(["dig", f"@127.0.0.1", "-p", str(port), name, "A", "+short", "+time=1", "+tries=1"], capture_output=True, text=True)
        if r.stdout[:1].isdigit(): return p
        if p.poll() is not None: break
        time.sleep(.05)
    p.kill(); sys.exit("server did not start:\n" + (W / "log").read_text()[-2000:])
def load(kind, seconds, qps=0, skip=0):
    g = gens if not qps else gens[:1]
    ps = [subprocess.Popen(["taskset", "-c", c, W / "loadgen", str(P), W / f"{kind}.txt", str(seconds), str(o.window), str(qps), "1" if kind.endswith("signed") else "0", str((i + skip) / len(g))], stdout=subprocess.PIPE, text=True) for i, c in enumerate(g)]
    return [list(map(int, p.communicate()[0].split())) for p in ps]

up = start([servers[0][1], *easy("up", U)], o.upstream, "ns1.up.bench", U)
res = collections.defaultdict(list)
try:
    for r in range(o.rounds):
        for kind in only:
            order = servers[r % len(servers):] + servers[:r % len(servers)]
            for name, path in order:
                if name in (CACHES if kind in OWN else ZONES): continue
                probe = {"mix": "ns1.example.test", "random": "ns1.example.test", "signed": "ns1.signed.test", "big": "ns1.big.test", "bigsigned": "ns1.bigsigned.test", "zones": "www.z999.test"}.get(kind, "ns1.up.bench")
                p = start([path, *(CONFIG[name](kind) if name in CONFIG else easy(kind, P, 200000 if name.endswith("+") else o.answer_entries))], o.cores, probe, P)
                try:
                    if kind != "miss": load(kind, 4 if kind in ('popular', 'filter') else 1.5)
                    c0, t0 = cpu(p.pid), time.time()
                    g = load(kind, o.seconds, 5000 if o.light else 0, .4); dt = time.time() - t0; used = cpu(p.pid) - c0
                    n = sum(x[0] for x in g)
                    row = dict(kind=kind, server=name, qps=round(n / o.seconds), us=round(used / n * 1e6, 3), busy=round(used / o.seconds / ncores * 100), lost=round(sum(x[1] for x in g) / n * 100, 3),
                               nx=round(sum(x[3] for x in g) / n * 100, 1), other=sum(x[4] for x in g), size=round(sum(x[5] for x in g) / n), p50=round(statistics.mean(x[6] for x in g)), p99=max(x[7] for x in g), mb=round(mem(p.pid), 1))
                    res[kind, name].append(row); print(json.dumps(row), flush=True)
                finally: p.send_signal(signal.SIGTERM); p.wait()
finally: up.terminate(); up.wait(); shutil.rmtree(W)
print("\n| Scenario | Server | Queries/s | CPU per query | p50 / p99 | Memory |\n|---|---|---:|---:|---:|---:|")
for (kind, name), rows in res.items():
    m = lambda k: statistics.median(x[k] for x in rows)
    print(f"| {kind} | {name} | {m('qps'):,.0f} | {m('us'):.2f} us | {m('p50'):.0f} / {m('p99'):.0f} us | {m('mb'):.0f} MB |")
