#!/usr/bin/env bash
# Check every example under config/examples/ with the real tools, so the documented
# configurations keep working:
#   * each zone file with `ezone check` (origin taken from the file name)
#   * each configuration (*.yaml) with `easydns check-config`, in a temporary copy where
#     /etc/easydns is replaced by a scratch directory (zone files, keys, hosts files and
#     block lists copied there, a throw-away TLS certificate created when needed)
#
#   scripts/check-examples.sh            # uses target/release (cargo build --release)
#   EASYDNS=/usr/bin/easydns EZONE=/usr/bin/ezone scripts/check-examples.sh
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
EASYDNS="${EASYDNS:-$ROOT/target/release/easydns}"
EZONE="${EZONE:-$ROOT/target/release/ezone}"
[ -x "$EASYDNS" ] && [ -x "$EZONE" ] || { echo "build first: cargo build --release -p dns-cli -p dns-tools" >&2; exit 2; }
fail=0
ok() { printf '  ok    %s\n' "$1"; }
bad() { printf '  FAIL  %s\n' "$1"; sed 's/^/        /' "$2"; fail=1; }

for ex in "$ROOT"/config/examples/*/; do
  name=$(basename "$ex")
  echo "== $name"
  # zone files: example.com.zone, example.com.internal.zone, 64-26.113.0.203.in-addr.arpa.zone
  for z in "$ex"zones/*.zone; do
    [ -e "$z" ] || continue
    f=$(basename "$z" .zone)
    origin=${f%.internal}; origin=${origin%.external}
    origin=$(printf '%s' "$origin" | sed -E 's/^([0-9]+)-([0-9]+)\./\1\/\2./')
    out=$(mktemp)
    if "$EZONE" check --origin "$origin" "$z" >"$out" 2>&1; then ok "zone $f ($origin)"; else bad "zone $f ($origin)" "$out"; fi
    rm -f "$out"
  done
  for cfg in "$ex"*.yaml; do
    T=$(mktemp -d)
    mkdir -p "$T/etc/data/zones/primary" "$T/etc/tls"
    cp -r "$ex". "$T/cfg"
    for d in keys.d hosts.d; do [ -d "$ex$d" ] && cp -r "$ex$d" "$T/etc/"; done
    [ -d "$ex/lists" ] && cp -r "$ex/lists" "$T/etc/data/"
    cp "$ex"zones/*.zone "$T/etc/data/zones/primary/" 2>/dev/null || true
    find "$T/cfg" -type f \( -name '*.yaml' -o -name '*.conf' -o -name '*.local' \) -exec sed -i "s#/etc/easydns#$T/etc#g" {} +
    if grep -q 'cert_file' "$cfg"; then
      openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj "/CN=dns.example.com" \
        -keyout "$T/etc/tls/privkey.pem" -out "$T/etc/tls/fullchain.pem" >/dev/null 2>&1
    fi
    out="$T/out.txt"
    if "$EASYDNS" check-config --config "$T/cfg/$(basename "$cfg")" >"$out" 2>&1 && ! grep -q '^error' "$out"; then
      ok "config $(basename "$cfg") ($(grep -c '^warning' "$out" || true) warnings)"
    else
      bad "config $(basename "$cfg")" "$out"
    fi
    rm -rf "$T"
  done
done
[ $fail = 0 ] && echo "all examples OK" || { echo "some examples FAILED"; exit 1; }
