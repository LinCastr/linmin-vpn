#!/usr/bin/env bash
# Packs a GUI-free build made with packaging/build.sh --no-default-features.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

target="${1:-target/headless/release}"
arch=$(uname -m)
name=linmin-vpn-headless-$arch.tar.gz
epoch="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}"
stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT
root="$stage/linmin-vpn-headless"

install -Dm755 "$target/linmin-vpn" "$root/bin/linmin-vpn"
install -Dm755 "$target/linmin-supervisor" "$root/lib/linmin-vpn/linmin-supervisor"
install -Dm755 "$target/linmin-vpnd" "$root/lib/linmin-vpn/linmin-vpnd"
sed "s/@ARCH@/$arch/g" packaging/install-headless.sh > "$root/install.sh"
chmod 755 "$root/install.sh"
install -Dm644 LICENSE "$root/licenses/LICENSE"
install -Dm644 crates/openrad/LICENSE "$root/licenses/LICENSE.openrad"

sed 's|^ExecStart=/usr/lib/|ExecStart=/usr/local/lib/|' data/systemd/linmin-vpn-supervisor.service \
  > "$root/linmin-vpn-headless-supervisor.service"
chmod 644 "$root/linmin-vpn-headless-supervisor.service"

mkdir -p dist
tar --create --directory "$stage" --sort=name --format=gnu \
  --owner=0 --group=0 --numeric-owner --mode='go-w' --mtime="@$epoch" linmin-vpn-headless |
  gzip --no-name -9 > "dist/$name"
(cd dist && sha256sum "$name" > "$name.sha256")
echo "dist/$name"
