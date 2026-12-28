<div align="center">

<img src="assets/linmin-vpn.svg" width="104" alt="Linmin VPN logo">

# Linmin VPN

**A lightweight, native Linux client for [Radmin VPN](https://www.radmin-vpn.com/).**

**English** · [Português](README.pt-BR.md)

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

- **Linux x86_64** (Wayland or X11, glibc 2.35+ — Ubuntu 22.04+, Debian 12+, Linux Mint 21+, Fedora 36+, Arch). The 1.0 build
  was checked to install and start on Ubuntu 22.04 and 24.04, Debian 12, Fedora 43 and Arch.
- **wl-clipboard** (Wayland) or **xclip** (X11), to copy addresses.
- **A graphical Polkit agent**, which most desktops have. On Hyprland, Sway and similar, start one yourself, such as `polkit-kde-authentication-agent-1`.
- **Tray:** any StatusNotifierItem host (KDE, Waybar, Quickshell, most others). None is required: on a desktop without one, such as stock GNOME, closing the window leaves the VPN on, a notification says so, and opening the app again brings it back.

---

## Installation & Usage

```bash
curl -fsSL https://raw.githubusercontent.com/LinCastr/linmin-vpn/main/install.sh | bash
```

Installs to `~/.local` without root, after checking the SHA-256 of the download. It
reports missing dependencies and never installs packages for you. Read it first if
you like: [`install.sh`](install.sh).

The [releases](https://github.com/LinCastr/linmin-vpn/releases/latest) also have a
`.deb` for Debian, Ubuntu and Mint, and an `.rpm` built on Fedora 43. On Arch, use the
installer above or [`packaging/arch/PKGBUILD`](packaging/arch/PKGBUILD).

**Coming from 0.x:** your address and networks are kept. After updating, turn the VPN
off and on again, so that the background service of the old version is replaced.

The first time you turn the VPN on, it asks for your password once to install the
network service. `linmin-vpn install-service` does the same from a terminal; the
distribution packages already include it.

### Command-Line Interface

Linmin VPN can also be controlled headlessly or through scripts:

```bash
linmin-vpn up             # Connect / turn on the VPN
linmin-vpn down           # Disconnect / turn off the VPN
linmin-vpn status         # Output JSON status with IP, phase, and peers
linmin-vpn networks       # List the networks and who is in them
linmin-vpn create NAME    # Create a network; asks for the password
linmin-vpn join NAME      # Join a network; asks for the password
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

`create` and `join` also read the password from standard input, for scripts. It is never
an argument, since every user of the machine can see those.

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

### macOS (experimental)

There is a [beta](https://github.com/LinCastr/linmin-vpn/releases/tag/macos-beta-1) for macOS 11 and newer. It has
only run in automated tests so far. `packaging/macos/build.sh` makes `dist/linmin-vpn-macos.zip` on a Mac.
Apple did not sign it, so macOS refuses a downloaded copy until you run
`xattr -dr com.apple.quarantine "Linmin VPN.app"`.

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
