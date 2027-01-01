#!/usr/bin/env bash
# Packs a finished build as a .deb. Use --headless [TARGET_DIR] for a CLI build.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

arch=$(dpkg --print-architecture)
package=linmin-vpn
target=target/release
description="Native window and tray icon for Radmin VPN"
# The desktop loads some of its X11 libraries at runtime.
depends="libc6 (>= 2.35), libgcc-s1, libfontconfig1, libxkbcommon0, libxkbcommon-x11-0, libx11-6, libx11-xcb1, libxcursor1, libxi6, dbus, polkitd | policykit-1, pkexec | policykit-1, iproute2"
recommends="iptables | nftables, wl-clipboard | xclip"
if [[ ${1:-} == --headless ]]; then
    package=linmin-vpn-headless
    target="${2:-target/headless/release}"
    description="Headless Linux client for Radmin VPN"
    depends="libc6 (>= 2.35), libgcc-s1, dbus, systemd, polkitd | policykit-1, iproute2, passwd"
    recommends="iptables | nftables"
    bash packaging/check-glibc.sh 2.35 "$target"
fi

version="$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' Cargo.toml)"
version="$version${LINMIN_DEB_VERSION_SUFFIX:-}"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}"
root="$(mktemp -d)"
trap 'rm -rf "$root"' EXIT
chmod 755 "$root"
umask 022

bash packaging/install-tree.sh "$root" "$target"
if [[ $package == linmin-vpn-headless ]]; then
    rm -r "$root/usr/share/"{applications,icons,metainfo}
fi
# polkit 0.105 (Debian 11, Ubuntu 22.04) does not read .rules files.
install -D -m 644 data/polkit/linmin-vpn.pkla "$root/var/lib/polkit-1/localauthority/10-vendor.d/linmin-vpn.pkla"
# Debian keeps licenses here.
mkdir -p "$root/usr/share/doc/linmin-vpn"
rm -r "$root/usr/share/licenses"
cat > "$root/usr/share/doc/linmin-vpn/copyright" <<EOF
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: Linmin VPN
Source: https://github.com/LinCastr/linmin-vpn

Files: *
Copyright: The Linmin VPN contributors
License: GPL-3+
 On Debian systems the full text is in /usr/share/common-licenses/GPL-3.

Files: crates/openrad/*
Copyright: The openrad contributors
Comment: from https://github.com/gringoestrangeiro/openrad, modified
License: Expat

License: Expat
 Permission is hereby granted, free of charge, to any person obtaining a copy
 of this software and associated documentation files (the "Software"), to deal
 in the Software without restriction, including without limitation the rights
 to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 copies of the Software, and to permit persons to whom the Software is
 furnished to do so, subject to the following conditions:
 .
 The above copyright notice and this permission notice shall be included in all
 copies or substantial portions of the Software.
 .
 THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 SOFTWARE.
EOF

mkdir "$root/DEBIAN"
cat > "$root/DEBIAN/control" <<EOF
Package: $package
Version: $version
Architecture: $arch
Maintainer: LinCastr <lincastr@users.noreply.github.com>
Installed-Size: $(du -sk --exclude=DEBIAN "$root" | cut -f1)
Depends: $depends
Recommends: $recommends
Section: net
Priority: optional
Homepage: https://github.com/LinCastr/linmin-vpn
Description: $description
 Create and join Radmin VPN networks to play LAN games with friends on Windows.
  It speaks the Radmin VPN protocol itself; no Windows program is needed.
EOF
if [[ $package == linmin-vpn-headless ]]; then
    printf '%s\n' 'Conflicts: linmin-vpn' >> "$root/DEBIAN/control"
fi
cat > "$root/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = configure ]; then
    if [ "${DPKG_MAINTSCRIPT_PACKAGE:-}" = linmin-vpn-headless ]; then
        groupadd --system --force linmin-vpn
    fi
    # A copy installed from inside the app would shadow this one.
    /usr/lib/linmin-vpn/linmin-vpnd uninstall 2>/dev/null || true
    if [ -d /run/systemd/system ]; then
        systemctl daemon-reload || true
    fi
fi
EOF
cat > "$root/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
if [ -d /run/systemd/system ]; then
    systemctl stop linmin-vpnd.service || true
fi
EOF
chmod 755 "$root/DEBIAN/postinst" "$root/DEBIAN/prerm"
(cd "$root" && find usr var -type f -print0 | LC_ALL=C sort -z | xargs -0 md5sum > DEBIAN/md5sums)

mkdir -p dist
dpkg-deb --root-owner-group -Zxz --build "$root" "dist/${package}_${version}_${arch}.deb"
