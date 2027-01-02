<div align="center">

<img src="assets/linmin-vpn.svg" width="104" alt="Linmin VPN logo">

# Linmin VPN

**A lightweight, native Linux client for [Radmin VPN](https://www.radmin-vpn.com/).**

**English** · [Português](README.pt-BR.md) · [Русский](README.ru.md)

![Linux](https://img.shields.io/badge/platform-Linux-35373b?style=flat-square&logo=linux&logoColor=white)
![Rust](https://img.shields.io/badge/made%20with-Rust-35373b?style=flat-square&logo=rust&logoColor=white)
![Slint](https://img.shields.io/badge/UI-Slint-35373b?style=flat-square)
![License](https://img.shields.io/badge/license-GPL--3.0-4d8eff?style=flat-square)

</div>


<div align="center">

<img src="assets/screenshots/networks.png" width="270" alt="The main window: this computer's name and address, and three networks with their members">
<img src="assets/screenshots/members.png" width="270" alt="The menu of a member: chat, ping, administrator, remove from the network">
<img src="assets/screenshots/chat.png" width="270" alt="The chat of a network">

</div>

Radmin VPN is officially Windows-only. **Linmin VPN** speaks its protocol natively on Linux, built on [openrad](https://github.com/gringoestrangeiro/openrad): no Wine and no Windows program.

It is a clean desktop application in Rust:

- **Native window and tray:** a small Slint window and a tray icon (StatusNotifierItem). No terminal.
- **Works with Windows friends:** create, join and manage networks, approve and remove members, and chat, all from the native window.
- **No password on every start:** a small network service does the few things that need root, and nothing else.
- **Ready to host games:** opens the firewall for the VPN only, has a connection check that says what is wrong and fixes what it can, and closes the ports you choose to friends.
- **Ways out of trouble:** a report for bug reports without names or addresses, and a fresh identity for this machine, which can be undone.
- **Nothing to download:** everything is in the package. A machine that already ran Radmin under Wine keeps its address and networks.
- **Theming:** follows [wallust](https://github.com/huacnlee/wallust) colors when present.
- **Stays connected:** after sleep, a change of network or a dropped connection, it connects again by itself.
- **Tells you who is there:** a notification when a friend comes online or asks to join while the window is closed, and a mark on friends reached through Radmin's servers instead of directly.
- **Block a person:** nothing they send reaches your machine, in any network.
- **English, Brazilian Portuguese, Spanish, Russian, French and German**, and it works with the keyboard alone and with screen readers.

[SECURITY.md](SECURITY.md) says what each may do and what leaves your machine.

---

## Prerequisites

For servers, see [Headless server installation](#headless-server-installation).
For OpenWrt routers, see the [experimental OpenWrt build](packaging/openwrt/README.md).

- **Linux x86_64 and ARM64** (Wayland or X11, glibc 2.35+ — Ubuntu 22.04+, Debian 12+, Linux Mint 21+, Fedora 36+, Arch). The 1.0 build
  was checked to install and start on Ubuntu 22.04 and 24.04, Debian 12, Fedora 43 and Arch.
- **wl-clipboard** (Wayland) or **xclip** (X11), to copy addresses.
- **A graphical Polkit agent**, which most desktops have. On Hyprland, Sway and similar, start one yourself, such as `polkit-kde-authentication-agent-1`.
- **Tray:** any StatusNotifierItem host (KDE, Waybar, Quickshell, most others). None is required: on a desktop without one, such as stock GNOME, closing the window leaves the VPN on, a notification says so, and opening the app again brings it back.

---

## Installation & Usage

### Supported distributions

| Desktop Linux (x86_64 or ARM64) | Installation |
| --- | --- |
| Ubuntu 22.04+, Debian 12+, Linux Mint 21+, Pop!_OS 22.04+ | Automatic dependencies with APT |
| Fedora 36+ (traditional editions) | Automatic dependencies with DNF |
| Arch Linux, Manjaro, EndeavourOS | Automatic dependencies with Pacman |
| NixOS | [NixOS module](#nix-and-nixos) |
| OpenWrt | [Separate experimental headless build](packaging/openwrt/README.md) |

Use a supported OS release with active package repositories. The desktop
archive needs glibc 2.35+, systemd, the system D-Bus and `/dev/net/tun`.
On other glibc distributions and OSTree systems, manage dependencies and
the network service separately.

### Quick install

Run as your regular user with Bash and curl. Review [install.sh](install.sh)
first. It can request administrator access to install missing packages and
set up the network service.

```bash
curl -fsSL https://raw.githubusercontent.com/LinCastr/linmin-vpn/main/install.sh | bash
```

The installer checks SHA-256, selects `wl-clipboard` for Wayland or `xclip`
for X11 and installs the client in `~/.local`. Package installation uses
`sudo` or `pkexec`. Service setup uses Polkit and can interrupt an active VPN.
To install only user files, replace `| bash` with `| LINMIN_USER_ONLY=1 bash`.

The [releases](https://github.com/LinCastr/linmin-vpn/releases/latest) also have a
`.deb` for Debian, Ubuntu and Mint, and an `.rpm` built on Fedora 43. On Arch, use the
installer above or [`packaging/arch/PKGBUILD`](packaging/arch/PKGBUILD).

**Coming from 0.x:** your address and networks are kept. After updating, turn the VPN
off and on again, so that the background service of the old version is replaced.

If service setup was deferred, run `linmin-vpn install-service` once the
prerequisites are available. Distribution packages already include the service.

### Desktop views

The compact **Simple** view is the default. Choose **System → Settings → View → Full**
for a resizable sidebar with peer routes and endpoints, network controls, session
counters and diagnostics. The app remembers the view in `ui_mode` in `config.json`.

Open a peer’s menu for chat, ping, port checks or member actions. **Block** uses the
existing firewall list. **Stealth block** drops incoming, outgoing or both directions
of VPN traffic for that address while the peer channel stays connected. Remove these
rules under **Policies & Diagnostics**. They belong to the current VPN profile.

**Force relay** reconnects an active VPN. Live logs can contain identifying details.
Use **Copy sanitized report** and review the result before sharing it.

See the [technical roadmap](ROADMAP.md) for custom coordination servers, outgoing
broadcast selection, private Linux hostnames and experimental route previews.

### Nix and NixOS

Run `nix build`, `nix run . -- --version` or `nix flake check` on x86_64 or
ARM64 Linux. Apple silicon support is experimental. The Darwin package
installs the three native binaries together in `result/bin`. For the macOS
app bundle use `packaging/macos/build.sh`. The pinned nixpkgs no longer
targets Intel Macs.

The following module is for NixOS only.
For VPN connections, add Linmin VPN to your NixOS flake inputs.

```nix
inputs.linmin-vpn.url = "github:LinCastr/linmin-vpn";
```

With `outputs = inputs@{ nixpkgs, ... }: ...`, add these two entries to the
`modules` list passed to `nixpkgs.lib.nixosSystem`.

```nix
inputs.linmin-vpn.nixosModules.default
{ programs.linmin-vpn.enable = true; }
```

Rebuild NixOS to register the system and user services, D-Bus activation and
Polkit rules. The module handles service installation.

### Headless server installation

The headless archive runs on x86_64 and ARM64 Linux with glibc 2.35+, systemd, the system
D-Bus, Polkit, `iproute2`, and `/dev/net/tun`. It needs no display server or
graphical authentication agent.

On ARM64, replace `x86_64` with `aarch64` and `amd64` with `arm64` in the filenames below.

On Debian-based systems, releases that include `linmin-vpn-headless_*_amd64.deb`
can be installed with `sudo apt install ./linmin-vpn-headless_*_amd64.deb`.
Then grant the VPN account access as shown below.

Download `linmin-vpn-headless-x86_64.tar.gz` and its `.sha256` file from a release
that provides them, or [build the archive from source](#building-from-source).
Run these commands from the directory containing both files.

```bash
sha256sum -c linmin-vpn-headless-x86_64.tar.gz.sha256 &&
tar -xzf linmin-vpn-headless-x86_64.tar.gz &&
sudo ./linmin-vpn-headless/install.sh
```

Replace `YOUR_USER` with the Linux account that will own the VPN identity and
run the CLI. Lingering keeps its VPN session running after SSH logout.

```bash
sudo usermod -aG linmin-vpn YOUR_USER
sudo loginctl enable-linger YOUR_USER
```

Start a new SSH session as that account. Use the same account for all commands
so they share the VPN identity and memberships.

```bash
systemctl --user daemon-reload
linmin-vpn up
linmin-vpn create "My VPN"       # On the device creating the network
linmin-vpn join "My VPN"         # On another device, using the same password
linmin-vpn status
linmin-vpn disconnect "My VPN"  # Keep the membership and disconnect this network
linmin-vpn connect "My VPN"      # Reconnect this network
linmin-vpn down                  # Turn off the VPN on this device
```

Other devices can also join the network from the Radmin VPN desktop app. After
reboot, run `linmin-vpn up` to reconnect. For service logs use
`journalctl --user -u linmin-vpn-headless-supervisor.service` and
`sudo journalctl -u linmin-vpnd.service`. The `.deb` calls the user unit
`linmin-vpn-supervisor.service`.

### AppImage and Flatpak

On x86_64 or ARM64 Linux, download the matching AppImage and verify it against the release's
`SHA256SUMS`. It uses the same system libraries as the desktop archive.

```bash
chmod +x "linmin-vpn-$(uname -m).AppImage"
"./linmin-vpn-$(uname -m).AppImage"
```

Without FUSE, add `--appimage-extract-and-run`. On NixOS, use `appimage-run`.
The [experimental Flatpak](packaging/flatpak/README.md) requires the network
service on the host and grants access to all devices for `/dev/net/tun`.

### Command-Line Interface

Linmin VPN can also be controlled headlessly or through scripts:

```bash
linmin-vpn up             # Connect and print this device's VPN address
linmin-vpn down           # Disconnect / turn off the VPN
linmin-vpn status         # Show connection state, VPN address, networks and members
linmin-vpn status --json  # Include traffic, session and peer connection details
linmin-vpn networks       # List the networks and who is in them
linmin-vpn networks --ids  # Include network IDs for connect and disconnect
linmin-vpn create NAME    # Create a network; asks for the password
linmin-vpn join NAME      # Join a network; asks for the password
linmin-vpn connect NAME   # Reconnect a joined network
linmin-vpn disconnect NAME  # Disconnect one network and keep its membership
linmin-vpn leave NAME     # Leave a network
linmin-vpn block PERSON   # Let nothing of theirs in, by name or address (unblock undoes it)
linmin-vpn check          # Find out what keeps games from connecting
linmin-vpn tune           # Fix what can be fixed, and check again
linmin-vpn report         # Print a report for bug reports, without names or addresses
linmin-vpn reset-radmin --new-identity  # A new address and no networks (undo-reset goes back)
linmin-vpn install-service  # Install the network service (remove-service undoes it)
linmin-vpn --tray         # Start directly minimized in the tray
linmin-vpn --help         # All commands
```

For scripts, use `linmin-vpn status --json` and read `networks[].nodes` to list the members of
each network. `networks` is `null` until membership data is available. Offline
members still appear, and a member shared by multiple networks appears in each
one. The legacy top-level `peers` field is a kernel-observed fallback and is
empty on the native backend.

`create` and `join` also read the password from standard input, for scripts. It is never
an argument, since every user of the machine can see those.

The `network.port_mapping` setting controls automatic UDP port mapping. The
`network.force_relay` setting defaults to `false`.

---

## Building from Source

You need **Rust** (the version in `rust-toolchain.toml`, which rustup picks up by itself), and the headers of fontconfig and xkbcommon.

```bash
git clone https://github.com/LinCastr/linmin-vpn.git
cd linmin-vpn
packaging/build.sh       # target/release/linmin-vpn, linmin-supervisor, linmin-vpnd
packaging/bundle.sh      # dist/linmin-vpn-x86_64.tar.gz
```

`cargo test --workspace` runs the tests.

To build the headless archive, use the same Rust toolchain and a C compiler.
The fontconfig and xkbcommon development headers are only needed for the desktop build.
The release Dockerfile builds on Ubuntu 22.04 for the glibc 2.35 minimum.

```bash
packaging/build.sh --no-default-features --target-dir target/headless
packaging/bundle-headless.sh  # dist/linmin-vpn-headless-x86_64.tar.gz
packaging/deb/build.sh --headless  # dist/linmin-vpn-headless_*_amd64.deb
```

### macOS (experimental)

There is a [beta](https://github.com/LinCastr/linmin-vpn/releases/tag/macos-beta-1) for macOS 11 and newer
(confirmed working on a MacBook Air M5 in [issue #25](https://github.com/LinCastr/linmin-vpn/issues/25)).
`packaging/macos/build.sh` makes `dist/linmin-vpn-macos.zip` on a Mac.
Apple did not sign it, so macOS refuses a downloaded copy until you run
`xattr -dr com.apple.quarantine "Linmin VPN.app"`.

CI builds the universal app on Intel for pull requests and pushes to main.
**Native Apple silicon tests** runs the same checks and the Darwin Nix
build on one ARM Mac daily at 03:37 UTC, on `v*` tags and via **Run workflow**.
Tag checks run independently of Linux release publication. If GitHub cannot
assign a Mac, the workflow can retry twice. Test and build failures stay visible.

Not there yet: a menu bar icon (closing the window leaves the VPN on), sending LAN
searches to the VPN, the list of programs in the connection check, and updates from
within the app. The macOS firewall decides by program, so allow each game when it asks.
If you have a Mac and want to try it, write in [issue #20](https://github.com/LinCastr/linmin-vpn/issues/20).

---

## Acknowledgments & Credits

- **[openrad](https://github.com/gringoestrangeiro/openrad):** the Rust implementation of the protocol (MIT), vendored in `crates/openrad` with changes.
- **[Baptiste Rajaut (radmin-vpn-linux)](https://github.com/baptisterajaut/radmin-vpn-linux):** ran Radmin on Linux through Wine, which earlier versions of this app were built on.
- **[Slint](https://slint.dev/):** The lightweight native GUI toolkit powering the user interface.

---

## Disclaimer & Trademarks

Linmin VPN is an independent, community-driven open-source project by the [LinCastr](https://github.com/LinCastr) organization and is **not** affiliated with, endorsed by, or sponsored by **Famatech Corp.** 

*Radmin* and *Radmin VPN* are registered trademarks of Famatech Corp. Linmin VPN does not include or run any Famatech binary.

---

## License

GPL-3.0-or-later. See [LICENSE](LICENSE) for details.
