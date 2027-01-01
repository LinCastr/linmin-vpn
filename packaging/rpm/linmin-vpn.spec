# Built from a source archive with the crates inside, so it needs no network:
#   packaging/rpm/build.sh
Name:           linmin-vpn
Version:        1.2.0
Release:        1%{?dist}
Summary:        Native window and tray icon for Radmin VPN
License:        GPL-3.0-or-later AND MIT
URL:            https://github.com/LinCastr/linmin-vpn
Source0:        %{name}-%{version}.tar.gz
Source1:        %{name}-%{version}-vendor.tar.gz
ExclusiveArch:  x86_64 aarch64

BuildRequires:  cargo
BuildRequires:  gcc
BuildRequires:  pkgconfig(fontconfig)
BuildRequires:  pkgconfig(xkbcommon)
BuildRequires:  systemd-rpm-macros
Requires:       dbus-common
Requires:       iproute
Requires:       polkit
Requires:       hicolor-icon-theme
# Loaded at run time, so rpm does not find them. On X11 the window needs them.
Requires:       libX11-xcb
Requires:       libXcursor
Requires:       libXi
Requires:       libxkbcommon-x11
Recommends:     wl-clipboard

# Cargo strips the release build.
%global debug_package %{nil}
# The programs are built as in every other release file. Fedora's flags for Rust
# would keep all symbols, and take three times as long.
%undefine _auto_set_build_flags

%description
Create and join Radmin VPN networks to play LAN games with friends on Windows.
It speaks the Radmin VPN protocol itself; no Windows program is needed.

%prep
%autosetup -a 1
mkdir -p .cargo
cat > .cargo/config.toml <<EOF
[source.crates-io]
replace-with = "vendored-sources"
[source.vendored-sources]
directory = "vendor"
EOF

%build
packaging/build.sh --offline

%install
packaging/install-tree.sh %{buildroot}
rm -r %{buildroot}%{_datadir}/licenses
cp crates/openrad/LICENSE LICENSE.openrad
# SELinux only lets a system service run ip and nft from a directory labelled
# for programs. /usr/lib is not one: the service goes to libexec, and the path
# every package shares stays as a link.
mkdir -p %{buildroot}%{_libexecdir}/linmin-vpn
mv %{buildroot}%{_prefix}/lib/linmin-vpn/linmin-vpnd %{buildroot}%{_libexecdir}/linmin-vpn/
ln -s ../../libexec/linmin-vpn/linmin-vpnd %{buildroot}%{_prefix}/lib/linmin-vpn/linmin-vpnd

%post
# A copy installed from inside the app would shadow this one.
%{_prefix}/lib/linmin-vpn/linmin-vpnd uninstall 2>/dev/null || :
%systemd_post linmin-vpnd.service

%preun
%systemd_preun linmin-vpnd.service

%postun
%systemd_postun linmin-vpnd.service

%files
%license LICENSE LICENSE.openrad
%doc README.md SECURITY.md
%{_bindir}/linmin-vpn
%{_prefix}/lib/linmin-vpn/
%{_libexecdir}/linmin-vpn/
%{_unitdir}/linmin-vpnd.service
%{_userunitdir}/linmin-vpn-supervisor.service
%{_datadir}/dbus-1/system-services/io.github.lincastr.LinminVpn1.service
%{_datadir}/dbus-1/system.d/io.github.lincastr.LinminVpn1.conf
%{_datadir}/polkit-1/actions/io.github.lincastr.linmin-vpn.policy
%{_datadir}/polkit-1/rules.d/50-linmin-vpn.rules
%{_prefix}/lib/NetworkManager/conf.d/90-linmin-vpn.conf
%{_datadir}/applications/linmin-vpn.desktop
%{_datadir}/icons/hicolor/256x256/apps/linmin-vpn.png
%{_metainfodir}/io.github.lincastr.linmin-vpn.metainfo.xml

%changelog
* Fri Jan 01 2027 LinCastr <lincastr@users.noreply.github.com> - 1.2.0-1
- Optional Full view with peer, network, session and policy controls
- Choose the coordination server and who receives broadcasts
- Optional local names for peers in /etc/hosts
- Check a TCP or UDP port of a peer, and map the local UDP port on the router
- Flatpak, AppImage, ARM64 and OpenWrt builds
- Notice a direct TCP peer that vanished within 35 seconds

* Thu Dec 31 2026 LinCastr <lincastr@users.noreply.github.com> - 1.1.0-1
- Headless server packages (.deb and .tar.gz) with systemd and SSH group access
- Readable default output for `status`, `--json` for scripts, `networks --ids`, and VPN address on `up`
- Clear message when launched without a display instead of retrying Winit
- Experimental macOS support (confirmed on Apple silicon)
- Nix flake and NixOS module

* Tue Dec 29 2026 LinCastr <lincastr@users.noreply.github.com> - 1.0.3-1
- Bring an old installed icon up to date

* Mon Dec 28 2026 LinCastr <lincastr@users.noreply.github.com> - 1.0.2-1
- Let the network service run ip and nft under SELinux

* Sat Dec 26 2026 LinCastr <lincastr@users.noreply.github.com> - 1.0.1-1
- French and German
- Pick the language from a menu in the settings

* Fri Dec 25 2026 LinCastr <lincastr@users.noreply.github.com> - 1.0.0-1
- Speak the Radmin VPN protocol natively: no Wine and no Windows program
- Keep reconnecting after sleep or a long outage
- New icon and a flatter interface

* Wed Dec 23 2026 LinCastr <lincastr@users.noreply.github.com> - 0.4.1-1
- Show the measured delay in the list
- Work with the legacy iptables and strict reverse path checks
- Build the network bridge from source, for distributions with glibc 2.35

* Wed Dec 23 2026 LinCastr <lincastr@users.noreply.github.com> - 0.4.0-1
- Connect again after sleep, another network or a crash of Radmin's service
- Block a person; notifications; networks from the terminal
- Update this package from the app
- Spanish and Russian; keyboard and screen readers

* Wed Dec 23 2026 LinCastr <lincastr@users.noreply.github.com> - 0.3.7-1
- Newer runtime that no longer drops packets sent in bursts

* Wed Dec 23 2026 LinCastr <lincastr@users.noreply.github.com> - 0.3.6-1
- Peers' status changes at once; chat, member management and public networks
- New colours, and the app restarts by itself after an update

* Wed Dec 23 2026 LinCastr <lincastr@users.noreply.github.com> - 0.3.5-1
- Blocked ports, live ping, diagnostic report, Radmin reset and more fixes

* Wed Dec 23 2026 LinCastr <lincastr@users.noreply.github.com> - 0.3.0-1
- LAN searches reach the VPN and the local network
- The connection check names programs that friends cannot reach

* Wed Dec 23 2026 LinCastr <lincastr@users.noreply.github.com> - 0.2.0-1
- First package
