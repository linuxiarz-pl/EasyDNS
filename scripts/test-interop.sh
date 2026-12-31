#!/usr/bin/env bash
# Exchange zones with other name servers in both directions: AXFR, IXFR, NOTIFY, transfers
# over TLS (RFC 9103), signed zones, ANAME, DNS Cookies, dynamic updates (HMAC-MD5 too).
# Uses BIND (named, dig, nsupdate) and Knot DNS (knotd); what is not installed is skipped.
#   BIN=target/release ./scripts/test-interop.sh
set -uo pipefail
BIN="$(cd "${BIN:-target/release}" && pwd)" || exit 1
W="$(mktemp -d)"; trap 'kill $(jobs -p) 2>/dev/null; wait 2>/dev/null; [ -n "${KEEP:-}" ] && echo "kept $W" || rm -rf "$W"' EXIT
E=25311; ET=25853; S=25312; B=25321; BT=25854; K=25331; KT=25855
MD5KEY="$(head -c 16 /dev/urandom | base64)"; COOKIE=000102030405060708090a0b0c0d0e0f
pass=0; fail=0; skip=0
ok()  { echo "PASS  $*"; pass=$((pass+1)); }
bad() { echo "FAIL  $*"; fail=$((fail+1)); }
has() { command -v "$1" >/dev/null; }
q()   { dig @127.0.0.1 -p "$1" "${@:2}" +short +time=1 +tries=1 2>/dev/null | sort | tr '\n' ' ' | sed 's/ $//'; }
# is NAME PORT WANT QUERY...: wait up to 15 s for the answer
is()  { local what="$1" port="$2" want="$3" got i; shift 3
        for i in $(seq 1 60); do got="$(q "$port" "$@")"; [ "$got" == "$want" ] && { ok "$what"; return; }; sleep 0.2; done
        bad "$what"; echo "   expected: $want"; echo "   got:      $got"; }
yes() { local what="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$what"; else bad "$what"; fi; }

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 -subj /CN=ns.interop.test \
  -addext "subjectAltName=DNS:ns.interop.test" -addext "basicConstraints=critical,CA:FALSE" -keyout "$W/key.pem" -out "$W/cert.pem" 2>/dev/null || exit 1

zone() { printf '$TTL 5\n@ IN SOA ns hm 1 3600 600 86400 5\n@ IN NS ns\nns IN A 127.0.0.1\nwww IN A 192.0.2.%s\ntxt IN TXT "a \\"quoted\\" text" "second"\nsvc IN HTTPS 1 . alpn="h2,h3"\ncaa IN CAA 0 issue "ca.example"\n*.wild IN MX 10 ns\n%s\n' "$1" "${2:-}"; }
mkdir -p "$W"/{e,s,b,k}/zones
zone 10 > "$W/e/plain.zone"; zone 11 > "$W/e/tls.zone"; zone 12 > "$W/e/signed.zone"
zone 13 $'@ 5 IN ALIAS target.plain.test.\nlocal IN ANAME www' > "$W/e/aname.zone"
sed -i '$a target IN A 198.51.100.1' "$W/e/plain.zone"
cat > "$W/e/config.yaml" <<C
server: { listen: ["127.0.0.1:$E"], data_dir: data, cookies: { secret: "base64:$(echo $COOKIE | xxd -r -p | base64)" } }
api: { enabled: false }
metrics: { enabled: false }
rate_limit: { enabled: false }
recursion: { enabled: false }
alias: { min_interval: 5s }
tls: { cert_file: ../cert.pem, key_file: ../key.pem, dot_listen: ["127.0.0.1:$ET"] }
keys: [ { name: old-router, algorithm: hmac-md5, secret: "base64:$MD5KEY", allow_md5: true } ]
zones:
  - { name: plain.test, type: primary, file: plain.zone, transfer_acl: [any], notify: ["127.0.0.1:$B", "127.0.0.1:$K"], update_policy: ["grant old-router zonesub ANY"] }
  - { name: tls.test, type: primary, file: tls.zone, transfer_acl: [any], transfer_require_tls: true, notify: ["127.0.0.1:$B", "127.0.0.1:$K"], update_policy: ["grant old-router zonesub ANY"] }
  - { name: signed.test, type: primary, file: signed.zone, transfer_acl: [any], notify: ["127.0.0.1:$B", "127.0.0.1:$K"], dnssec: { keys_dir: keys }, update_policy: ["grant old-router zonesub ANY"] }
  - { name: aname.test, type: primary, file: aname.zone, transfer_acl: [any], notify: ["127.0.0.1:$B", "127.0.0.1:$K"] }
C
yes "easydns check-config" "$BIN/easydns" check-config -c "$W/e/config.yaml"
"$BIN/easydns" run -c "$W/e/config.yaml" > "$W/e.log" 2>&1 &
is "ANAME at the apex answers with the target's address" $E 198.51.100.1 aname.test A
# upd ZONE LINE...: a change signed with HMAC-MD5, the way RouterOS sends it
upd() { local z="$1"; shift; { echo "server 127.0.0.1 $E"; echo "zone $z"; printf '%s\n' "$@" send; } | nsupdate -y "hmac-md5:old-router:$MD5KEY"; }

# checks NAME PORT: a server that is a secondary of EasyDNS
as_secondary() {
  is "$1 has the zone"                     $2 192.0.2.10 www.plain.test A
  is "$1: TXT and HTTPS arrive unchanged"  $2 "$(q $E txt.plain.test TXT svc.plain.test HTTPS)" txt.plain.test TXT svc.plain.test HTTPS
  is "$1 has the zone sent only over TLS"  $2 192.0.2.11 www.tls.test A
  is "$1 has addresses in place of ANAME"  $2 198.51.100.1 aname.test A
  is "$1 has no ANAME record"              $2 "" aname.test TYPE65305
  [ "$(dig @127.0.0.1 -p $2 www.signed.test A +dnssec +short | grep -c 'A 13\|A 15\|A 8')" == 1 ] && ok "$1 serves signatures" || bad "$1 serves signatures"
}
changes_reach() {
  is "$1 gets a change (NOTIFY, IXFR)"      $2 "$3" new.plain.test A
  is "$1 gets a change over TLS"            $2 "$3" new.tls.test A
  is "$1 gets a change of a signed zone"    $2 "$3" new.signed.test A
  is "$1 gets a new address of the target"  $2 "$4" aname.test A
}

if has named && has nsupdate; then
  echo "== BIND: $(named -v)"
  for z in bind bindtls; do zone 20 > "$W/b/$z.zone"; done
  tsec="$(head -c 32 /dev/urandom | base64)"
  cat > "$W/b/named.conf" <<C
tls local { cert-file "$W/cert.pem"; key-file "$W/key.pem"; protocols { TLSv1.3; }; };
tls easydns { ca-file "$W/cert.pem"; remote-hostname "ns.interop.test"; protocols { TLSv1.3; }; };
key upd { algorithm hmac-sha256; secret "$tsec"; };
options { directory "$W/b"; pid-file "$W/b/pid"; session-keyfile "$W/b/session"; managed-keys-directory "$W/b";
  listen-on port $B { 127.0.0.1; }; listen-on port $BT tls local { 127.0.0.1; }; listen-on-v6 { none; };
  recursion no; dnssec-validation no; notify explicit; allow-transfer { any; };
  cookie-algorithm siphash24; cookie-secret "$COOKIE"; require-server-cookie yes; };
controls { };
zone "plain.test"  { type secondary; primaries port $E { 127.0.0.1; }; file "s-plain"; masterfile-format text; };
zone "signed.test" { type secondary; primaries port $E { 127.0.0.1; }; file "s-signed"; };
zone "aname.test"  { type secondary; primaries port $E { 127.0.0.1; }; file "s-aname"; };
zone "tls.test"    { type secondary; primaries { 127.0.0.1 port $ET tls easydns; }; file "s-tls"; };
zone "bind.test"   { type primary; file "bind.zone"; allow-update { key upd; }; also-notify port $S { 127.0.0.1; }; };
zone "bindtls.test" { type primary; file "bindtls.zone"; allow-update { key upd; }; also-notify port $S { 127.0.0.1; }; allow-transfer port $BT transport tls { any; }; };
C
  yes "named-checkconf" named-checkconf "$W/b/named.conf"
  named -g -c "$W/b/named.conf" > "$W/b.log" 2>&1 &
  sleep 1; dig @127.0.0.1 -p $B bind.test SOA +time=1 +tries=3 >/dev/null 2>&1 || { bad "BIND does not start"; tail -5 "$W/b.log"; exit 1; }
fi
if has knotd; then
  echo "== Knot DNS: $(knotd -V)"
  zone 30 > "$W/k/zones/knot.test.zone"
  cat > "$W/k/knot.conf" <<C
server:
  rundir: "$W/k"
  listen: "127.0.0.1@$K"
  listen-tls: "127.0.0.1@$KT"
  key-file: "$W/key.pem"
  cert-file: "$W/cert.pem"
  ca-file: "$W/cert.pem"
database:
  storage: "$W/k"
log:
  - target: stderr
    any: info
remote:
  - id: easydns
    address: "127.0.0.1@$E"
  - id: easydns-tls
    address: "127.0.0.1@$ET"
    tls: on
    cert-hostname: [ns.interop.test]
  - id: easydns-secondary
    address: "127.0.0.1@$S"
acl:
  - id: notify
    address: 127.0.0.1
    action: notify
  - id: out
    address: 127.0.0.1
    action: [transfer, update]
template:
  - id: default
    storage: "$W/k/zones"
    file: "%s.zone"
    semantic-checks: on
zone:
  - domain: plain.test
    master: easydns
    acl: notify
  - domain: signed.test
    master: easydns
    acl: notify
  - domain: aname.test
    master: easydns
    acl: notify
  - domain: tls.test
    master: easydns-tls
    acl: notify
  - domain: knot.test
    notify: easydns-secondary
    acl: out
C
  knotd -c "$W/k/knot.conf" > "$W/k.log" 2>&1 &
  sleep 1; dig @127.0.0.1 -p $K knot.test SOA +time=1 +tries=3 >/dev/null 2>&1 || { bad "Knot does not start"; tail -5 "$W/k.log"; exit 1; }
fi

if has named || has knotd; then
  { echo "server: { listen: [\"127.0.0.1:$S\"], data_dir: data }"
    echo "api: { enabled: false }"; echo "metrics: { enabled: false }"; echo "rate_limit: { enabled: false }"; echo "zones:"
    tls="{ name: ns.interop.test, ca_file: ../cert.pem }"
    has named && { echo "  - { name: bind.test, type: secondary, primaries: [\"127.0.0.1:$B\"] }"
      echo "  - { name: bindtls.test, type: secondary, primaries: [\"127.0.0.1:$BT\"], allow_notify: [\"127.0.0.1/32\"], transfer: { tls: $tls } }"; }
    has knotd && echo "  - { name: knot.test, type: secondary, primaries: [\"127.0.0.1:$KT\"], allow_notify: [\"127.0.0.1/32\"], transfer: { tls: $tls } }"
  } > "$W/s/config.yaml"
  sleep 1
  "$BIN/easydns" run -c "$W/s/config.yaml" > "$W/s.log" 2>&1 &
fi

has named && as_secondary BIND $B
has knotd && as_secondary Knot $K
for z in plain tls signed; do yes "update of $z.test signed with HMAC-MD5" upd $z.test "update add new.$z.test 5 A 203.0.113.5"; done
yes "new address of the ANAME target" upd plain.test "update delete target.plain.test A" "update add target.plain.test 5 A 198.51.100.2"
has named && changes_reach BIND $B 203.0.113.5 198.51.100.2
has knotd && changes_reach Knot $K 203.0.113.5 198.51.100.2
dig @127.0.0.1 -p $E tls.test AXFR +time=2 +tries=1 | grep -q 'Transfer failed' && ok "zone marked for TLS is refused over TCP" || bad "zone marked for TLS is refused over TCP"

if has named && has nsupdate; then
  grep -q "IXFR.*started\|transfer of 'plain.test/IN' from 127.0.0.1#$E: Transfer status: success" "$W/b.log" && ok "BIND log: transfers succeed" || bad "BIND log: transfers succeed"
  is "EasyDNS has a zone from BIND" $S 192.0.2.20 www.bind.test A
  is "EasyDNS has a zone from BIND over TLS" $S 192.0.2.20 www.bindtls.test A
  for z in bind bindtls; do printf 'server 127.0.0.1 %s\nzone %s.test\nupdate add new.%s.test 5 A 203.0.113.6\nsend\n' $B $z $z | nsupdate -y "hmac-sha256:upd:$tsec"; done
  is "EasyDNS gets a change from BIND" $S 203.0.113.6 new.bind.test A
  is "EasyDNS gets a change from BIND over TLS" $S 203.0.113.6 new.bindtls.test A
  grep -q 'kind=\?"\?IXFR\|IXFR' "$W/s.log" && ok "EasyDNS uses IXFR with BIND" || bad "EasyDNS uses IXFR with BIND"
  # cookies: both have the same secret, so a cookie from one is good at the other
  c="$(dig @127.0.0.1 -p $E www.plain.test +cookie +nobadcookie | sed -n 's/^; COOKIE: \([0-9a-f]*\).*/\1/p')"
  dig @127.0.0.1 -p $E www.plain.test +cookie | grep -q '^; COOKIE: .*(good)' && ok "dig accepts EasyDNS cookies" || bad "dig accepts EasyDNS cookies"
  dig @127.0.0.1 -p $B www.plain.test +cookie=$c +nobadcookie | grep -q 'status: NOERROR' && ok "BIND accepts a cookie made by EasyDNS (common secret)" || bad "BIND accepts a cookie made by EasyDNS (common secret)"
  "$BIN/ed" @127.0.0.1 -p $B www.plain.test +cookie +short | grep -q 192.0.2.10 && ok "ed answers BADCOOKIE of BIND" || bad "ed answers BADCOOKIE of BIND"
  dig @127.0.0.1 -p $E other.example +edns | grep -q 'EDE: 20\|EDE: 18' && ok "dig shows the Extended DNS Error" || bad "dig shows the Extended DNS Error"
  yes "ed: AXFR over TLS from BIND" "$BIN/ed" @127.0.0.1 -p $BT bindtls.test AXFR +tls +tls-hostname=ns.interop.test +tls-ca="$W/cert.pem"
else echo "SKIP  BIND (named, nsupdate not installed)"; skip=1; fi

if has knotd; then
  is "EasyDNS has a zone from Knot over TLS" $S 192.0.2.30 www.knot.test A
  printf 'server 127.0.0.1 %s\nzone knot.test\nupdate add new.knot.test 5 A 203.0.113.7\nsend\n' $K | nsupdate
  is "EasyDNS gets a change from Knot over TLS" $S 203.0.113.7 new.knot.test A
else echo "SKIP  Knot DNS (knotd not installed)"; skip=1; fi

echo; echo "passed $pass, failed $fail$([ $skip == 1 ] && echo ', some servers skipped')"
[ $fail == 0 ] || { [ -n "${LOGS:-}" ] && cp "$W"/*.log "$LOGS"; exit 1; }
