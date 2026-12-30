#!/usr/bin/env bash
# Fails if a built program needs a newer glibc than the given version.
set -euo pipefail
ceiling="${1:?usage: check-glibc.sh VERSION [TARGET_DIR]}"
cd "$(dirname "${BASH_SOURCE[0]}")/.."
target="${2:-target/release}"

for name in linmin-vpn linmin-supervisor linmin-vpnd; do
  needs="$(objdump -T "$target/$name" | grep -oE 'GLIBC_[0-9.]+' | sed 's/^GLIBC_//' | sort -uV | tail -1)"
  echo "$name needs glibc $needs"
  if [ "$(printf '%s\n%s\n' "$needs" "$ceiling" | sort -V | tail -1)" != "$ceiling" ]; then
    echo "error: $name needs glibc $needs, newer than $ceiling" >&2
    exit 1
  fi
done
