#!/usr/bin/env bash
# Installs the programs and service files from the headless archive.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

die() { printf 'linmin-vpn: %s\n' "$*" >&2; exit 1; }
[[ $EUID -eq 0 ]] || die "run this installer with sudo"
[[ $(uname -sm) == 'Linux @ARCH@' ]] || die "this archive requires Linux @ARCH@"
[[ -d /run/systemd/system ]] || die "this installer requires a running systemd system manager"
command -v ip >/dev/null || die "install iproute2 first"
[[ -c /dev/net/tun ]] || die "the VPN requires /dev/net/tun"

root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
lib="$root/lib/linmin-vpn"
unit=linmin-vpn-headless-supervisor.service

# Use the existing root helper installer for D-Bus, the system unit and Polkit.
"$lib/linmin-vpnd" install
groupadd --system --force linmin-vpn
install -Dm755 "$lib/linmin-supervisor" /usr/local/lib/linmin-vpn/linmin-supervisor
install -Dm644 "$root/$unit" "/etc/systemd/user/$unit"
install -Dm644 "$root/licenses/LICENSE" /usr/local/share/licenses/linmin-vpn/LICENSE
install -Dm644 "$root/licenses/LICENSE.openrad" /usr/local/share/licenses/linmin-vpn/LICENSE.openrad
install -Dm755 "$root/bin/linmin-vpn" /usr/local/bin/linmin-vpn

printf '%s\n' 'Linmin VPN headless is installed.' \
  'Grant your VPN account access with sudo usermod -aG linmin-vpn USER.' \
  'Log in again as that account, run systemctl --user daemon-reload, then run linmin-vpn up.'
