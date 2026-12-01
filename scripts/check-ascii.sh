#!/usr/bin/env bash
# Report non-ASCII characters in tracked text files, so typographic punctuation
# (en dash, arrows, ellipsis, multiplication sign, micro sign, ...) does not come back:
# Gitea/GitHub flag such characters as "ambiguous Unicode".
# Allowed: the author's name in Cargo.toml and the licence files. Test data that needs
# UTF-8 is written with \u{...} escapes in the Rust sources.
#   scripts/check-ascii.sh        # exit 1 and a list of file:line when something is found
set -euo pipefail
cd "$(dirname "$0")/.."
allowed='^(Cargo\.toml|LICENSE|LICENSE-MIT)$'
found=0
while IFS= read -r f; do
  [[ "$f" =~ $allowed ]] && continue
  case "$f" in *.png|*.ico|*.gz|*.bundle|*.lock) continue ;; esac
  if LC_ALL=C grep -nP '[^\x00-\x7F]' "$f" >/dev/null 2>&1; then
    LC_ALL=C grep -nP '[^\x00-\x7F]' "$f" | head -5 | sed "s|^|$f:|"
    found=1
  fi
done < <(git ls-files)
[ $found = 0 ] && echo "ASCII only - OK" || { echo "non-ASCII characters found (see above)"; exit 1; }
