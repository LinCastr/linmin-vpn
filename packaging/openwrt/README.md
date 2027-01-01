# OpenWrt (experimental)

This headless build makes the router itself a VPN endpoint. It does not
bridge or forward LAN traffic, add fw4 accept rules, or provide a LuCI UI.
It targets x86_64 and 64-bit ARM (aarch64) Linux with a writable overlay,
D-Bus system service activation and the TUN/TAP driver. The binaries are
statically linked with musl. No GUI, systemd or Polkit is needed.

## Build or download

Download the matching artifact from the OpenWrt workflow and unpack its ZIP
file, or build from the repository root on Linux with rustup and GNU tar.

```sh
arch=aarch64  # or x86_64
rustup toolchain install
rustup target add "$arch-unknown-linux-musl"
packaging/openwrt/build.sh "$arch"
```

Copy the archive and checksum from `dist/` to the router's `/tmp`. Allow
space for the unpacked binaries and persistent account data.

## Install

Install `dbus`, `ip-full`, `kmod-tun`, `nftables-json`, `shadow-useradd`
and a provider of `su` with the router's package manager. Verify that
`/dev/net/tun` exists and the system D-Bus supports activation from
`/usr/share/dbus-1/system-services`. As root, create a dedicated locked
account once. Never reuse an existing login or shared UID.

```sh
useradd -r -m -d /etc/linmin -s /bin/false linmin
chmod 700 /etc/linmin
su -s /bin/sh -c 'mkdir -p "$HOME/.config/linmin-vpn"' linmin
echo '{"network":{"firewall":false,"port_mapping":false}}' |
    su -s /bin/sh -c 'cat > "$HOME/.config/linmin-vpn/config.json"' linmin
```

Install the files from a trusted build as root. The checksum detects transfer
errors. Stop any previous instance before upgrading. Keep the existing account
and configuration on upgrades.

```sh
cd /tmp
arch=$(uname -m)
sha256sum -c "linmin-vpn-openwrt-$arch.tar.gz.sha256" &&
    tar -xzf "linmin-vpn-openwrt-$arch.tar.gz" -C /
/etc/init.d/dbus enable
/etc/init.d/dbus start
```

Reboot to load the new bus policy. Confirm that the account has read/write
access to `/dev/net/tun` on every boot. If the device is restricted, use
a local device permission rule for the dedicated account. The kernel still
checks TAP ownership.

```sh
su -s /bin/sh -c 'test -r /dev/net/tun && test -w /dev/net/tun' linmin
/etc/init.d/linmin-vpn start
su -s /bin/sh -c 'linmin-vpn join "My VPN"' linmin
su -s /bin/sh -c 'linmin-vpn status' linmin
/etc/init.d/linmin-vpn enable
```

The service uses the same account and persistent identity after reboot.
Protect backups of `/etc/linmin`. Run all CLI commands as `linmin`.
Only the OpenWrt activation command authorizes that account by its system
bus UID. It refuses to open the router firewall to peers. Use fw4 to allow
only the intended services on `radminvpn0`. Verify connectivity and firewall
policy before relying on the router. CI checks the binaries and package
layout on Linux. Physical router and live VPN tests are still needed.

To stop auto-start and disconnect, run `/etc/init.d/linmin-vpn disable`
and `/etc/init.d/linmin-vpn stop`. To uninstall, remove the files listed by
`tar -tzf` for this archive, keeping any shared directories, and reboot.
