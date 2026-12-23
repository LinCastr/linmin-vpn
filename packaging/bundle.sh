#!/usr/bin/env bash
# Packs a finished build as the archive for people without a package: unpack it
# anywhere and run bin/linmin-vpn. No FUSE, no Python, no root.
#
#   packaging/bundle.sh [--runtime APPIMAGE]
#
# --runtime also packs the pinned Wine runtime, for machines that cannot download
# it. Radmin's own installer is never included: it is Famatech's to distribute.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

name=linmin-vpn-x86_64.tar.gz
runtime=
if [ "${1:-}" = --runtime ]; then
  runtime="${2:?--runtime needs the AppImage}"
  name=linmin-vpn-with-runtime-x86_64.tar.gz
fi
epoch="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}"

stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT
packaging/install-tree.sh "$stage/tree"
root="$stage/linmin-vpn"
mkdir -p "$root/lib" "$root/share"
mv "$stage/tree/usr/bin" "$root/"
mv "$stage/tree/usr/lib/linmin-vpn" "$root/lib/"
# The system files are inside linmin-vpnd, which installs them when asked to.
mv "$stage/tree/usr/share"/{applications,icons,metainfo,licenses} "$root/share/"
if [ -n "$runtime" ]; then
  "$root/lib/linmin-vpn/linmin-supervisor" runtime build "$runtime" "$root/lib/linmin-vpn/runtime"
fi

mkdir -p dist
tar --create --directory "$stage" --sort=name --format=gnu \
  --owner=0 --group=0 --numeric-owner --mode='go-w' --mtime="@$epoch" linmin-vpn |
  gzip --no-name -9 > "dist/$name"
(cd dist && sha256sum "$name" > "$name.sha256")

if [ -z "$runtime" ]; then
  # What versions up to 0.1.5 look for when they update themselves. The new
  # version then fetches the archive above.
  install -m 755 target/release/linmin-vpn dist/linmin-vpn-x86_64-linux
  (cd dist && sha256sum linmin-vpn-x86_64-linux > linmin-vpn-x86_64-linux.sha256)
fi
echo "dist/$name"
