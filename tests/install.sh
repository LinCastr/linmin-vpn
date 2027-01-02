#!/usr/bin/env bash
# Exercise the streamed installer with a local release and no elevated access.
set -euo pipefail
cd "$(dirname "$0")/.."
sandbox=$(mktemp -d)
trap 'rm -rf "$sandbox"' EXIT
export HOME=$sandbox/home PREFIX=$sandbox/home/.local XDG_DATA_HOME=$sandbox/home/.local/share
export TMPDIR=$sandbox LOG=$sandbox/calls
mkdir -p "$HOME" "$sandbox/linmin-vpn"/{bin,lib/linmin-vpn,share/applications,share/icons/hicolor/256x256/apps}
tree=$sandbox/linmin-vpn
cp data/linmin-vpn.desktop "$tree/share/applications/"
touch "$tree/share/icons/hicolor/256x256/apps/linmin-vpn.png"
touch "$tree/lib/linmin-vpn"/{linmin-supervisor,linmin-vpnd}
cat >"$tree/bin/linmin-vpn" <<'CLIENT'
#!/usr/bin/env bash
echo "client $*" >>"$LOG"
CLIENT
tar -C "$sandbox" -czf "$sandbox/archive" linmin-vpn

# Substitute only host-specific files. Keep the actual checksum and extraction code.
sed -e "s|/etc/os-release|$sandbox/os-release|g" \
    -e "s|/run/ostree-booted|$sandbox/immutable|g" \
    -e "s|/run/systemd/system|$sandbox|g" -e 's|/dev/net/tun|/dev/null|g' \
    -e "s|/usr/lib/linmin-vpn/linmin-vpnd|$sandbox/packaged|g" \
    -e "s|/usr/local/libexec/linmin-vpn/linmin-vpnd|$sandbox/installed|g" \
    install.sh >"$sandbox/installer"

uname() { if [[ $1 == -m ]]; then echo "$ARCH"; else echo Linux; fi; }
id() { echo 1000; }
getconf() { if [[ $1 == LONG_BIT ]]; then echo 64; else echo "glibc ${LIBC:-2.35}"; fi; }
curl() {
  local asset=${!#}
  echo "download ${asset##*/}" >>"$LOG"
  if [[ $asset == *.sha256 ]]; then
    (cd "$TMPDIR" && sha256sum archive) | sed "s/  archive$/  linmin-vpn-$ARCH.tar.gz/" >"$asset"
    if [[ ${BAD_SUM:-0} == 1 ]]; then echo corrupt >>"${asset%.sha256}"; fi
  else
    cp "$TMPDIR/archive" "$asset"
  fi
}
sudo() { echo "admin $*" >>"$LOG"; return "${FAIL_ADMIN:-0}"; }
pkexec() { return 1; }
dpkg-query() { if [[ ${PRESENT:-0} == 1 ]]; then echo installed; else return 1; fi; }
rpm() { [[ ${PRESENT:-0} == 1 ]]; }
pacman() { [[ $1 == -Q && ${PRESENT:-0} == 1 ]]; }
dnf() { return 1; }
apt-get() { return 1; }
export -f uname id getconf curl sudo pkexec dpkg-query rpm pacman dnf apt-get

run() {
  echo "ID=$1" >"$sandbox/os-release"
  : >"$LOG"
  ARCH=$2 XDG_SESSION_TYPE=$3 bash <"$sandbox/installer" >"$sandbox/output" 2>&1
}
expect() { grep -Fq -- "$1" "$LOG" || { cat "$LOG" >&2; exit 1; }; }
no_admin() { if grep -Eq '^(admin|client) ' "$LOG"; then exit 1; fi; }
for distro in ubuntu debian linuxmint pop; do
  run "$distro" x86_64 wayland
  expect 'download linmin-vpn-x86_64.tar.gz'
  expect '/usr/bin/apt-get install'
  expect 'wl-clipboard'
  expect 'client install-service'
done
run fedora aarch64 x11
expect 'download linmin-vpn-aarch64.tar.gz'
expect '/usr/bin/dnf install'
expect 'xclip'
for distro in arch manjaro endeavouros; do
  run "$distro" x86_64 wayland
  expect '/usr/bin/pacman -S --needed'
  expect 'libxkbcommon-x11'
done
cp "$tree/lib/linmin-vpn/linmin-vpnd" "$sandbox/installed"
PRESENT=1 run fedora aarch64 x11
no_admin
echo older >"$sandbox/installed"
touch "$sandbox/packaged"
PRESENT=1 run ubuntu x86_64 x11
no_admin
LINMIN_USER_ONLY=1 run fedora aarch64 wayland
no_admin
run unknown x86_64 x11
no_admin
if BAD_SUM=1 run ubuntu x86_64 x11; then exit 1; fi
no_admin
grep -q "checksum mismatch" "$sandbox/output"
if FAIL_ADMIN=1 run ubuntu x86_64 x11; then exit 1; fi
expect "/usr/bin/apt-get update"
touch "$sandbox/immutable"
run fedora x86_64 x11
no_admin
for distro in nixos openwrt; do
  if run "$distro" aarch64 x11; then exit 1; fi
  test ! -s "$LOG"
done
if run ubuntu armv7l x11; then exit 1; fi
test ! -s "$LOG"
if LIBC=2.34 run ubuntu x86_64 x11; then exit 1; fi
test ! -s "$LOG"
echo 'Installer checks passed'
