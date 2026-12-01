#!/usr/bin/env bash
# Extended EasyDNS vs BIND comparison (complements bench-vs-bind.sh).
#
#   scripts/bench-scenarios.sh [--cores N] [--duration S] [--out DIR]
#
# Scenarios, each run against BIND and EasyDNS with the same data, servers pinned to the
# first N cores and dnsperf to the rest:
#   mix        10 000-record zone, 80 % A / 10 % MX / 10 % NXDOMAIN - saturation
#   latency    the same with one query in flight (round trip incl. dnsperf, no queueing)
#   unique     1 000 000 random non-existent names (no answer reuse: cache-miss path)
#   dnssec     signed zone (NSEC3, ECDSA P-256), DO=1, 80 % A / 20 % NXDOMAIN
#   forward    forwarder with cache, 1 000 names answered from the cache
#   bigzone    1 000 000-record zone: load time and resident memory
# Needs: named, dnssec-keygen, dnssec-signzone, dnsperf, taskset, python3, a release build.
set -euo pipefail

CORES=1; DURATION=15; OUT="bench-results"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
EASYDNS="${EASYDNS:-$ROOT/target/release/easydns}"; NAMED="${NAMED:-$(command -v named)}"
while [ $# -gt 0 ]; do
  case "$1" in
    --cores) CORES=$2; shift 2;; --duration) DURATION=$2; shift 2;; --out) OUT=$2; shift 2;;
    -h|--help) sed -n '2,15p' "$0"; exit 0;;
    *) echo "unknown option $1" >&2; exit 2;;
  esac
done
TOTAL=$(nproc); [ "$CORES" -lt "$TOTAL" ] || { echo "--cores must be < $TOTAL" >&2; exit 2; }
SRV="0-$((CORES-1))"; GEN="$CORES-$((TOTAL-1))"; GT=$((TOTAL-CORES))
W="$(mktemp -d /tmp/easydns-scen.XXXXXX)"; trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$W"' EXIT
chmod 755 "$W"
PB=15401; PE=15402; PU=15403   # BIND, EasyDNS, upstream (for the forwarder scenario)

python3 - "$W" <<'PY'
import sys, random
w = sys.argv[1]; random.seed(7)
def zone(path, origin, n, txt=False):
    with open(path, "w") as z:
        z.write(f"$TTL 3600\n$ORIGIN {origin}.\n@ IN SOA ns1 hostmaster 1 3600 600 1209600 300\n@ IN NS ns1\nns1 IN A 127.0.0.1\n@ IN MX 10 mail\nmail IN A 192.0.2.25\n")
        for i in range(n):
            z.write(f"h{i} IN A 198.51.{(i>>8)&255}.{i&255}\n")
            if txt: z.write(f'h{i} IN TXT "host {i}"\n')
zone(f"{w}/example.com.zone", "example.com", 10000)
zone(f"{w}/signed.test.zone", "signed.test", 10000)
zone(f"{w}/big.test.zone", "big.test", 500000, txt=True)
with open(f"{w}/mix.txt", "w") as q:
    for _ in range(200000):
        r = random.random()
        q.write(f"h{random.randrange(10000)}.example.com A\n" if r < .8 else "example.com MX\n" if r < .9 else f"nx{random.randrange(10**6)}.example.com A\n")
with open(f"{w}/unique.txt", "w") as q:
    for i in random.sample(range(10**8), 1000000): q.write(f"u{i}.example.com A\n")
with open(f"{w}/dnssec.txt", "w") as q:
    for _ in range(200000):
        q.write(f"h{random.randrange(10000)}.signed.test A\n" if random.random() < .8 else f"nx{random.randrange(10**6)}.signed.test A\n")
with open(f"{w}/forward.txt", "w") as q:
    for _ in range(200000): q.write(f"h{random.randrange(1000)}.example.com A\n")
PY

# signed copy for BIND (offline, NSEC3 iterations 0, no salt); EasyDNS signs online
( cd "$W" && k=$(dnssec-keygen -q -a ECDSAP256SHA256 -f KSK signed.test) && z=$(dnssec-keygen -q -a ECDSAP256SHA256 signed.test) \
  && cat "$k.key" "$z.key" >> signed.test.zone && dnssec-signzone -q -o signed.test -3 - -H 0 -f signed.test.zone.signed signed.test.zone >/dev/null \
  && sed -i '/DNSKEY/d' signed.test.zone )
mkdir -p "$W/keys"

bind_conf() { # $1 = extra options, $2 = zone statements
  mkdir -p "$W/bind"; cat > "$W/bind/named.conf" <<EOF
options { directory "$W/bind"; pid-file "$W/bind/named.pid"; listen-on port $PB { 127.0.0.1; }; listen-on-v6 { none; };
  minimal-responses yes; querylog no; dnssec-validation no; $1 };
${2:-}
EOF
}
easy_conf() { # $1 = zones / resolution yaml
  cat > "$W/easy.yaml" <<EOF
server: { listen: ["127.0.0.1:$PE"], data_dir: $W/easy-data, udp_sockets: $CORES, max_inflight: 20000 }
logging: { level: warn }
rate_limit: { enabled: false }
api: { enabled: false }
metrics: { enabled: false }
$1
EOF
}
start_bind() { taskset -c "$SRV" "$NAMED" -g -n "$CORES" -c "$W/bind/named.conf" >"$W/named.log" 2>&1 & echo $!; }
start_easy() { taskset -c "$SRV" "$EASYDNS" run --config "$W/easy.yaml" >"$W/easy.log" 2>&1 & echo $!; }
wait_port() { for _ in $(seq 1 600); do dig +short +time=1 +tries=1 @127.0.0.1 -p "$1" ns1.example.com 2>/dev/null | grep -q '^127\.' && return; sleep 0.2; done; }
perf() { # $1 port, $2 queries, $3 extra dnsperf args -> "qps avg_ms sd_ms lost%"
  taskset -c "$GEN" dnsperf -s 127.0.0.1 -p "$1" -d "$2" -c 100 -T "$GT" -q 1000 $3 > "$W/p.txt" 2>&1 || true
  python3 - "$W/p.txt" <<'PY'
import re, sys
t = open(sys.argv[1]).read()
g = lambda p, d="0": (re.search(p, t) or [None, d])[1]
print(f"{float(g(r'Queries per second:\s+([\d.]+)')):.0f} {float(g(r'Average Latency \(s\):\s+([\d.]+)'))*1000:.3f} "
      f"{float(g(r'Latency StdDev \(s\):\s+([\d.]+)'))*1000:.3f} {g(r'Queries lost:\s+\d+ \(([\d.]+)%\)', '?')}")
PY
}
rss() { echo $(( $(awk '/VmRSS/{print $2}' "/proc/$1/status") / 1024 )); }
ROWS=()
row() { ROWS+=("| $1 | $2 | $3 | ${4:-} |"); echo "$1 | $2 | $3 | ${4:-}"; }
stop() { # the servers are not children of this shell: poll until the process and port are gone
  kill "$1" 2>/dev/null || true
  for _ in $(seq 1 300); do [ -d "/proc/$1" ] || break; sleep 0.1; done
  kill -9 "$1" 2>/dev/null || true
  for _ in $(seq 1 100); do ss -lun | grep -q ":$2 " || break; sleep 0.1; done
}

BV="BIND $("$NAMED" -v | awk '{print $2}' | cut -d- -f1)"; EV="EasyDNS $("$EASYDNS" --version | awk '{print $2}')"
ZONES_E="zones:
  - { name: example.com, type: primary, file: $W/example.com.zone }
  - { name: signed.test, type: primary, file: $W/signed.test.zone, dnssec: { keys_dir: $W/keys, auto_generate: true, algorithm: ecdsap256, denial: nsec3 } }"
bind_conf "recursion no;" "zone \"example.com\" { type primary; file \"$W/example.com.zone\"; };
zone \"signed.test\" { type primary; file \"$W/signed.test.zone.signed\"; };"
easy_conf "$ZONES_E"

for srv in bind easy; do
  if [ $srv = bind ]; then pid=$(start_bind); port=$PB; name=$BV; else pid=$(start_easy); port=$PE; name=$EV; fi
  wait_port $port; sleep 1
  taskset -c "$GEN" dnsperf -s 127.0.0.1 -p $port -d "$W/mix.txt" -l 3 -c 20 >/dev/null 2>&1 || true
  read -r q a s l < <(perf $port "$W/mix.txt" "-l $DURATION");            row "mix (saturation)" "$name" "$q QPS, avg $a ms, lost $l %" "RSS $(rss $pid) MB"
  taskset -c "$GEN" dnsperf -s 127.0.0.1 -p $port -d "$W/mix.txt" -l "$DURATION" -c 1 -q 1 > "$W/lat.txt" 2>&1 || true
  a=$(awk '/Average Latency/{printf "%.1f", $4*1e6}' "$W/lat.txt"); s=$(awk '/Latency StdDev/{printf "%.1f", $4*1e6}' "$W/lat.txt")
  row "latency, 1 query in flight" "$name" "avg $a us, stddev $s us" ""
  read -r q a s l < <(perf $port "$W/unique.txt" "-l $DURATION");          row "unique NXDOMAIN names" "$name" "$q QPS, avg $a ms, lost $l %" ""
  read -r q a s l < <(perf $port "$W/dnssec.txt" "-l $DURATION -D");       row "signed zone, DO=1" "$name" "$q QPS, avg $a ms, lost $l %" "RSS $(rss $pid) MB"
  stop $pid $port
done

# forwarder with cache: upstream is a BIND instance on another port (not measured)
mkdir -p "$W/up"; cat > "$W/up/named.conf" <<EOF
options { directory "$W/up"; pid-file "$W/up/named.pid"; listen-on port $PU { 127.0.0.1; }; listen-on-v6 { none; }; recursion no; dnssec-validation no; };
zone "example.com" { type primary; file "$W/example.com.zone"; };
EOF
taskset -c "$GEN" "$NAMED" -g -n 1 -c "$W/up/named.conf" >"$W/up.log" 2>&1 & UP=$!
bind_conf "recursion yes; allow-recursion { 127.0.0.1; }; forward only; forwarders { 127.0.0.1 port $PU; };"
easy_conf "recursion: { allowed_clients: [\"127.0.0.1/32\"] }
resolution: { default: forward }
upstreams: { servers: [\"127.0.0.1:$PU\"] }"
for srv in bind easy; do
  if [ $srv = bind ]; then pid=$(start_bind); port=$PB; name=$BV; else pid=$(start_easy); port=$PE; name=$EV; fi
  sleep 2; taskset -c "$GEN" dnsperf -s 127.0.0.1 -p $port -d "$W/forward.txt" -l 3 -c 20 >/dev/null 2>&1 || true
  read -r q a s l < <(perf $port "$W/forward.txt" "-l $DURATION");  row "forwarder, cache hits" "$name" "$q QPS, avg $a ms, lost $l %" "RSS $(rss $pid) MB"
  stop $pid $port
done
stop $UP $PU

# large zone: time until the first answer, resident memory after load
bind_conf "recursion no;" "zone \"big.test\" { type primary; file \"$W/big.test.zone\"; };"
easy_conf "zones: [ { name: big.test, type: primary, file: $W/big.test.zone } ]"
for srv in bind easy; do
  t0=$(date +%s.%N)
  if [ $srv = bind ]; then pid=$(start_bind); port=$PB; name=$BV; else pid=$(start_easy); port=$PE; name=$EV; fi
  for _ in $(seq 1 1200); do dig +short +time=1 +tries=1 @127.0.0.1 -p $port h499999.big.test A 2>/dev/null | grep -q '^198\.' && break; sleep 0.1; done
  t=$(python3 -c "import time;print(f'{time.time()-$t0:.1f}')"); sleep 2
  row "1 M-record zone" "$name" "loaded in $t s" "RSS $(rss $pid) MB"
  stop $pid $port
done

mkdir -p "$OUT"; F="$OUT/scenarios-$(date +%Y%m%d-%H%M%S).md"
{ echo "# EasyDNS vs BIND - scenarios, $(date -Iseconds)"; echo
  echo "CPU: $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2- | xargs) - $(nproc) CPUs - server on $CORES core(s), dnsperf on the rest - $DURATION s per run"; echo
  echo "| Scenario | Server | Result | Memory |"; echo "|---|---|---|---|"; printf '%s\n' "${ROWS[@]}"; } > "$F"
echo ">> $F"; cat "$F"
