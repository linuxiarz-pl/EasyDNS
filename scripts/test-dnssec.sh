#!/usr/bin/env bash
# Independent DNSSEC 0.1.5 regression: EasyDNS signs, BIND verifies full zone,
# and delv validates DNS replies using a fresh, isolated trust anchor.
# Usage: BIN=target/release/easydns PORT=15363 ./scripts/test-dnssec-015.sh
# Requirements: easydns 0.1.5, dig, dnssec-verify, delv, awk, coreutils.
set -euo pipefail

BIN="${BIN:-target/release/easydns}"
PORT="${PORT:-15363}"
for cmd in dig dnssec-verify delv awk grep; do
  command -v "$cmd" >/dev/null || { echo "SKIP: $cmd not installed; no independent validation performed" >&2; exit 77; }
done
[[ -x "$BIN" ]] || { echo "ERROR: executable missing: $BIN" >&2; exit 2; }
TMP="$(mktemp -d)"
cleanup() {
  if [[ -n "${PID:-}" ]]; then kill "$PID" 2>/dev/null || true; wait "$PID" 2>/dev/null || true; fi
  rm -rf "$TMP"
}
trap cleanup EXIT
mkdir -p "$TMP/data" "$TMP/keys"

cat > "$TMP/example.test.zone" <<'ZONE'
$ORIGIN example.test.
$TTL 300
@ IN SOA ns.example.test. admin.example.test. 1 3600 600 86400 300
@ IN NS ns.example.test.
ns IN A 192.0.2.1
target IN A 192.0.2.10
*.example.test. IN CNAME target.example.test.
h IN A 192.0.2.20
*.h IN CNAME target.example.test.
*.apps IN A 192.0.2.30
txt IN TXT "only-txt"
a.deep.h IN TXT "nested"
cut IN NS ns.cut.example.test.
ns.cut IN A 192.0.2.53
secure IN NS ns.secure.example.test.
secure IN DS 12345 13 2 49FD46E6C4B45C55D4AC69CBD3CD34AC1AFE51DE1A6D5C4C9F2A4DFA2D5E7F3A
ns.secure IN A 192.0.2.54
ZONE

cat > "$TMP/config.yaml" <<YAML
server:
  mode: primary
  listen: ["127.0.0.1:${PORT}"]
  data_dir: "${TMP}/data"
api: { enabled: false }
metrics: { enabled: false }
recursion: { enabled: false }
zones:
  - name: example.test
    type: primary
    file: "${TMP}/example.test.zone"
    dnssec:
      keys_dir: "${TMP}/keys"
      algorithm: ecdsap256
      auto_generate: true
      denial: nsec
      publish_cds: false
YAML

"$BIN" check-config -c "$TMP/config.yaml" >"$TMP/check.log" 2>&1 || { cat "$TMP/check.log" >&2; exit 1; }
"$BIN" run -c "$TMP/config.yaml" >"$TMP/server.log" 2>&1 &
PID="$!"
SIGNED="$TMP/data/zones/signed/example.test.zone"
for i in {1..100}; do
  if [[ -s "$SIGNED" ]] && dig @127.0.0.1 -p "$PORT" example.test. SOA +time=1 +tries=1 +short 2>/dev/null | grep -q ns.example.test.; then
    break
  fi
  if ! kill -0 "$PID" 2>/dev/null; then cat "$TMP/server.log" >&2; exit 1; fi
  sleep 0.2
done
[[ -s "$SIGNED" ]] || { cat "$TMP/server.log" >&2; echo 'ERROR: no signed zone was produced' >&2; exit 1; }

echo '== Independent full-zone signature and NSEC chain validation (BIND9) =='
dnssec-verify -z -o example.test. "$SIGNED"

echo '== Build a *local test-only* trust anchor (never reuse the production key) =='
awk '$1 == "example.test." && $4 == "DNSKEY" && $5 == "257" && $7 == "13" {
    printf "trusted-keys { example.test. %s %s %s \"%s\"; };\n", $5, $6, $7, $8
}' "$SIGNED" > "$TMP/anchor.conf"
[[ -s "$TMP/anchor.conf" ]] || { echo 'ERROR: could not extract test CSK/DNSKEY' >&2; exit 1; }

positive() {
  local name="$1" typ="$2" expected="$3" result
  result="$(dig @127.0.0.1 -p "$PORT" "$name" "$typ" +dnssec +noall +answer +authority +time=2 +tries=1)"
  grep -q "$expected" <<<"$result" || { printf 'NO positive answer for %s/%s:\n%s\n' "$name" "$typ" "$result" >&2; exit 1; }
  grep -q 'RRSIG' <<<"$result" || { echo "NO RRSIG in $name/$typ" >&2; exit 1; }
  echo "PASS dig $name/$typ"
}
negative() {
  local name="$1" typ="$2" rcode="$3" result
  result="$(dig @127.0.0.1 -p "$PORT" "$name" "$typ" +dnssec +comments +authority +time=2 +tries=1)"
  grep -q "status: $rcode" <<<"$result" || { printf 'Wrong RCODE for %s/%s:\n%s\n' "$name" "$typ" "$result" >&2; exit 1; }
  grep -q '[[:space:]]NSEC[[:space:]]' <<<"$result" || { echo "NO NSEC in $name/$typ" >&2; exit 1; }
  grep -q '[[:space:]]RRSIG[[:space:]]' <<<"$result" || { echo "NO RRSIG in $name/$typ" >&2; exit 1; }
  echo "PASS dig $name/$typ ($rcode with proof)"
}

positive rp.h.example.test. A CNAME
positive rp.h.example.test. CNAME CNAME
positive test.h.example.test. A CNAME
positive unknown.example.test. A CNAME
positive h.example.test. A '192.0.2.20'
positive www.apps.example.test. A '192.0.2.30'
negative example.test. A NOERROR
negative txt.example.test. A NOERROR
negative deep.h.example.test. A NOERROR
negative missing.deep.h.example.test. A NXDOMAIN

# This checks NSEC signatures and their correspondence with DNS replies,
# separately from dnssec-verify's entire-zone check.
echo '== Independent wire-response validation (BIND delv) =='
for pair in \
  'rp.h.example.test. A' \
  'rp.h.example.test. CNAME' \
  'test.h.example.test. A' \
  'unknown.example.test. A' \
  'h.example.test. A' \
  'example.test. A' \
  'txt.example.test. A' \
  'deep.h.example.test. A' \
  'missing.deep.h.example.test. A' \
  'www.apps.example.test. A'; do
  read -r name typ <<< "$pair"
  if ! delv @127.0.0.1 -p "$PORT" -a "$TMP/anchor.conf" +root=example.test. "$name" "$typ" >"$TMP/delv.log" 2>&1; then
    echo "FAIL delv $pair" >&2; cat "$TMP/delv.log" >&2; exit 1
  fi
  if grep -Eiq 'broken trust chain|no valid RRSIG|validation failure' "$TMP/delv.log" || ! grep -q 'fully validated' "$TMP/delv.log"; then
    echo "FAIL delv $pair" >&2; cat "$TMP/delv.log" >&2; exit 1
  fi
  echo "PASS delv $pair"
done

echo 'PASS: BIND dnssec-verify and delv validated the independently generated zone and responses.'
