#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
case "${1:-}" in
    x86_64|aarch64) arch=$1 ;;
    *) echo "usage: $0 x86_64|aarch64" >&2; exit 2 ;;
esac
target=$arch-unknown-linux-musl
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld
cargo build --release --locked --no-default-features --workspace --target "$target"
src=${CARGO_TARGET_DIR:-target}/$target/release
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
install -Dm755 "$src/linmin-vpn" "$root/usr/bin/linmin-vpn"
for bin in linmin-supervisor linmin-vpnd; do
    install -Dm755 "$src/$bin" "$root/usr/lib/linmin-vpn/$bin"
done
install -Dm755 packaging/openwrt/linmin-vpn.init "$root/etc/init.d/linmin-vpn"
name=io.github.lincastr.LinminVpn1
mkdir -p "$root/etc/dbus-1/system.d" "$root/usr/share/dbus-1/system-services"
sed -e '/Everyone may ask/d' -e 's/context="default"/user="linmin"/' \
    "data/dbus/$name.conf" >"$root/etc/dbus-1/system.d/$name.conf"
sed -e '/SystemdService=/d' -e '/^Exec=/s/$/ openwrt/' \
    "data/dbus/$name.service" >"$root/usr/share/dbus-1/system-services/$name.service"
install -Dm644 LICENSE "$root/usr/share/licenses/linmin-vpn/LICENSE"
install -Dm644 crates/openrad/LICENSE "$root/usr/share/licenses/linmin-vpn/openrad"
mkdir -p dist
archive=linmin-vpn-openwrt-$arch.tar.gz
tar --owner=0 --group=0 -C "$root" -czf "dist/$archive" etc usr
(cd dist && sha256sum "$archive" >"$archive.sha256")
