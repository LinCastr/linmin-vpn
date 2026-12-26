#!/usr/bin/env bash
# Puts a finished build into DESTDIR as a distribution package has it. Every
# package format uses this, so the layout is written down once.
#
#   packaging/install-tree.sh DESTDIR [TARGET_DIR]
set -euo pipefail
dest="${1:?usage: install-tree.sh DESTDIR [TARGET_DIR]}"
cd "$(dirname "${BASH_SOURCE[0]}")/.."
target="${2:-target/release}"

file() { install -D -m "$1" "$2" "$dest/usr/$3"; }

file 755 "$target/linmin-vpn"        bin/linmin-vpn
file 755 "$target/linmin-supervisor" lib/linmin-vpn/linmin-supervisor
file 755 "$target/linmin-vpnd"       lib/linmin-vpn/linmin-vpnd

file 644 data/systemd/linmin-vpnd.service           lib/systemd/system/linmin-vpnd.service
file 644 data/systemd/linmin-vpn-supervisor.service lib/systemd/user/linmin-vpn-supervisor.service
file 644 data/dbus/io.github.lincastr.LinminVpn1.service share/dbus-1/system-services/io.github.lincastr.LinminVpn1.service
file 644 data/dbus/io.github.lincastr.LinminVpn1.conf    share/dbus-1/system.d/io.github.lincastr.LinminVpn1.conf
file 644 data/polkit/io.github.lincastr.linmin-vpn.policy share/polkit-1/actions/io.github.lincastr.linmin-vpn.policy
file 644 data/polkit/50-linmin-vpn.rules                 share/polkit-1/rules.d/50-linmin-vpn.rules
file 644 data/networkmanager/90-linmin-vpn.conf          lib/NetworkManager/conf.d/90-linmin-vpn.conf

file 644 data/linmin-vpn.desktop share/applications/linmin-vpn.desktop
file 644 data/linmin-vpn.png     share/icons/hicolor/256x256/apps/linmin-vpn.png
file 644 data/io.github.lincastr.linmin-vpn.metainfo.xml share/metainfo/io.github.lincastr.linmin-vpn.metainfo.xml
file 644 LICENSE share/licenses/linmin-vpn/LICENSE
file 644 crates/openrad/LICENSE share/licenses/linmin-vpn/LICENSE.openrad
