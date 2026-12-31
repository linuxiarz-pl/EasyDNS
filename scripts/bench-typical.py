#!/usr/bin/env python3
"""EasyDNS and BIND 9 under typical work, one after the other on the same CPU cores.

  scripts/bench-typical.py [--easydns NAME=PATH ...] [--named PATH] [--rounds 3] [--seconds 3]
                           [--cores 0] [--generators 4,5,6,7,8] [--upstream 2] [--only mix,...]

Several --easydns compare builds (e.g. the package with PGO and your own). Scenarios:
  mix       zone of 10 000 names: 80 % A, 10 % MX, 10 % names that do not exist
  signed    the same signed with ECDSA P-256 and NSEC3, queries with the DO bit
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
ap.add_argument("--rounds", type=int, default=3); ap.add_argument("--seconds", type=float, default=3)
ap.add_argument("--cores", default="0"); ap.add_argument("--generators", default="4,5,6,7,8"); ap.add_argument("--upstream", default="2")
ap.add_argument("--only", default="mix,signed,zones,popular,miss,random,filter"); ap.add_argument("--light", action="store_true")
ap.add_argument("--window", type=int, default=64, help="queries in flight per generator")
o = ap.parse_args()
servers = [s.split("=", 1) for s in (o.easydns or [f"EasyDNS={root}/target/release/easydns"])] + [["BIND", o.named]]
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
zone("example.test", 10000); zone("signed.test", 10000); zone("up.bench", 100000, "*.w IN A 192.0.2.1\n")
queries("mix", mix("example.test")); queries("signed", mix("signed.test"))
queries("random", (f"u{i}.example.test A" for i in rnd.sample(range(10**9), 2000000)))
queries("miss", (f"u{i}.w.up.bench A" for i in rnd.sample(range(10**9), 2000000)))
popular = rnd.choices(range(100000), weights=[1 / (i + 1) for i in range(100000)], k=400000)
queries("popular", (f"h{i}.up.bench {'A' if rnd.random() < .7 else 'AAAA'}" for i in popular))
queries("filter", (f"ads{rnd.randrange(100000)}.blocked.bench A" if rnd.random() < .2 else f"h{i}.up.bench A" for i in popular))
(W / "many").mkdir()
for i in range(1000): (W / "many" / f"z{i}").write_text(HEAD + 'www IN A 192.0.2.1\n@ IN A 192.0.2.1\n@ IN TXT "v=spf1 mx -all"\n')
queries("zones", (f"{rnd.choice(['', '', 'www.', 'mail.'])}z{rnd.randrange(1000)}.test {rnd.choice(['A'] * 6 + ['MX', 'MX', 'TXT', 'NS'])}" for _ in range(200000)))
(W / "block.txt").write_text("".join(f"ads{i}.blocked.bench\n" for i in range(100000)))
(W / "rpz.zone").write_text("$TTL 60\n@ IN SOA l l 1 3600 600 86400 60\n@ IN NS l.\n" + "".join(f"ads{i}.blocked.bench IN CNAME .\n*.ads{i}.blocked.bench IN CNAME .\n" for i in range(100000)))
if "signed" in only:
    keys = [subprocess.run(["dnssec-keygen", "-q", "-a", "ECDSAP256SHA256", *f, "signed.test"], cwd=W, check=True, capture_output=True, text=True).stdout.strip() for f in (["-f", "KSK"], [])]
    (W / "s.zone").write_text((W / "signed.test.zone").read_text() + "".join((W / f"{k}.key").read_text() for k in keys))
    subprocess.run(["dnssec-signzone", "-q", "-o", "signed.test", "-3", "-", "-H", "0", "-f", "s.signed", "s.zone"], cwd=W, check=True, capture_output=True)

OWN = {"mix", "signed", "zones", "random"}
def easy(kind, port=P):
    z = {"mix": ["example.test"], "random": ["example.test"], "signed": ["signed.test"], "up": ["up.bench"]}.get(kind, [])
    if kind == "zones": zs = [f"{{ name: z{i}.test, type: primary, file: {W}/many/z{i} }}" for i in range(1000)]
    else: zs = [f"{{ name: {n}, type: primary, file: {W}/{n}.zone" + (f", dnssec: {{ keys_dir: {W}/k, algorithm: ecdsap256, denial: nsec3 }}" if kind == "signed" else "") + " }" for n in z]
    c = f"server: {{ listen: ['127.0.0.1:{port}'], data_dir: {W}/data-{kind}, udp_sockets: {ncores if port == P else 1} }}\nlogging: {{ level: warn }}\nrate_limit: {{ enabled: false }}\napi: {{ enabled: false }}\nmetrics: {{ enabled: false }}\n"
    if zs: c += "zones:\n" + "".join(f"  - {x}\n" for x in zs)
    else: c += f"recursion: {{ allowed_clients: ['127.0.0.1/32'] }}\nresolution: {{ default: forward }}\nupstreams: {{ servers: ['127.0.0.1:{U}'] }}\n"
    if kind == "filter": c += f"policy: {{ blocklists: [ {{ name: ads, file: {W}/block.txt }} ], block_action: nxdomain }}\n"
    f = W / f"{kind}.yaml"; f.write_text(c); return ["run", "-c", str(f)]
def bind(kind):
    z = {"mix": [("example.test", "example.test.zone")], "random": [("example.test", "example.test.zone")], "signed": [("signed.test", "s.signed")],
         "zones": [(f"z{i}.test", f"many/z{i}") for i in range(1000)], "filter": [("rpz", "rpz.zone")]}.get(kind, [])
    rec = "recursion no;" if kind in OWN else f"recursion yes; forward only; forwarders {{ 127.0.0.1 port {U}; }};"
    if kind == "filter": rec += ' response-policy { zone "rpz"; } qname-wait-recurse no;'
    f = W / f"{kind}.conf"
    f.write_text(f'options {{ directory "{W}"; listen-on port {P} {{ 127.0.0.1; }}; listen-on-v6 {{ none; }}; pid-file none; session-keyfile "{W}/sk"; dnssec-validation no; notify no; minimal-responses yes; {rec} }};\ncontrols {{ }}; logging {{ category default {{ null; }}; }};\n'
                 + "".join(f'zone "{n}" {{ type primary; file "{W}/{p}"; }};\n' for n, p in z))
    return ["-f", "-n", str(ncores), "-c", str(f)]
def cpu(pid): s = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split(); return (int(s[11]) + int(s[12])) / os.sysconf("SC_CLK_TCK")
def mem(pid): return sum(int(l.split()[1]) for l in open(f"/proc/{pid}/status") if l.startswith(("RssAnon", "RssFile"))) / 1024
def start(cmd, cores, name, port):
    log = open(W / "log", "w"); p = subprocess.Popen(["taskset", "-c", cores, *map(str, cmd)], stdout=log, stderr=log)
    for _ in range(300):
        r = subprocess.run(["dig", f"@127.0.0.1", "-p", str(port), name, "A", "+short", "+time=1", "+tries=1"], capture_output=True, text=True)
        if r.stdout[:1].isdigit(): return p
        if p.poll() is not None: break
        time.sleep(.05)
    p.kill(); sys.exit("server did not start:\n" + (W / "log").read_text()[-2000:])
def load(kind, seconds, qps=0):
    g = gens if not qps else gens[:1]
    ps = [subprocess.Popen(["taskset", "-c", c, W / "loadgen", str(P), W / f"{kind}.txt", str(seconds), str(o.window), str(qps), "1" if kind == "signed" else "0", str(i / len(g))], stdout=subprocess.PIPE, text=True) for i, c in enumerate(g)]
    return [list(map(int, p.communicate()[0].split())) for p in ps]

up = start([servers[0][1], *easy("up", U)], o.upstream, "ns1.up.bench", U)
res = collections.defaultdict(list)
try:
    for r in range(o.rounds):
        for kind in only:
            order = servers[r % len(servers):] + servers[:r % len(servers)]
            for name, path in order:
                probe = {"mix": "ns1.example.test", "random": "ns1.example.test", "signed": "ns1.signed.test", "zones": "www.z999.test"}.get(kind, "ns1.up.bench")
                p = start([path, *(bind(kind) if name == "BIND" else easy(kind))], o.cores, probe, P)
                try:
                    if kind != "miss": load(kind, 4 if kind in ('popular', 'filter') else 1.5)
                    c0, t0 = cpu(p.pid), time.time()
                    g = load(kind, o.seconds, 5000 if o.light else 0); dt = time.time() - t0; used = cpu(p.pid) - c0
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
