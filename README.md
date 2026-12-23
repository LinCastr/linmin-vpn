<div align="center">

<img src="assets/linmin-vpn.svg" width="104" alt="Linmin VPN logo">

# Linmin VPN

**A lightweight, native Linux front end for [Radmin VPN](https://www.radmin-vpn.com/).**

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

Radmin VPN is officially Windows-only. While [radmin-vpn-linux](https://github.com/baptisterajaut/radmin-vpn-linux) enables running it on Linux through Wine, it relies on the bundled legacy Wine GUI, requires a terminal window, and prompts for your administrator (`sudo`) password every single launch.

**Linmin VPN** replaces the Wine GUI with a clean, native desktop application in Rust:

- **Native window and tray:** a small Slint window and a tray icon (StatusNotifierItem). No terminal.
- **The official service underneath:** Radmin's own Windows service runs under Wine, so your friends on Windows notice no difference. Create, join and manage networks, approve and remove members, and chat, all from the native window.
- **Wine kept apart:** it runs in a bubblewrap sandbox with an empty home and no privileges.
- **No password on every start:** a small network service does the few things that need root, and nothing else.
- **Ready to host games:** opens the firewall for the VPN only, asks the router for a port over UPnP, has a connection check that says what is wrong and fixes what it can, and closes the ports you choose to friends.
- **Ways out of trouble:** a report for bug reports without names or addresses, and a reset of Radmin that can be undone.
- **Nothing to prepare:** a pinned, verified runtime is downloaded on first use. No FUSE, no system Wine, no Python.
- **Theming:** follows [wallust](https://github.com/huacnlee/wallust) colors when present.
- **Stays connected:** after sleep, another network or a crash of Radmin's service, it connects again by itself.
- **Tells you who is there:** a notification when a friend comes online or asks to join while the window is closed, and a mark on friends reached through Radmin's servers instead of directly.
- **Block a person:** nothing they send reaches your machine, in any network.
- **English, Brazilian Portuguese, Spanish and Russian**, and it works with the keyboard alone and with screen readers.

[ARCHITECTURE.md](ARCHITECTURE.md) explains how the parts fit; [SECURITY.md](SECURITY.md) says what each may do and what leaves your machine.

---

## Prerequisites

- **Linux x86_64** (Wayland or X11, glibc 2.35+ — Ubuntu 22.04+, Debian 12+, Linux Mint 21+, Fedora 36+, Arch)
- **bubblewrap** (`bwrap`), recommended: isolates Wine from your files.
- **wl-clipboard** (Wayland) or **xclip** (X11), to copy addresses. Wine is bundled.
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

**[docs/INSTALL.md](docs/INSTALL.md)** has copy-paste steps for Steam Deck, Ubuntu
and Debian, Fedora, and Arch, and how to verify, update and remove it.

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
linmin-vpn reset-radmin   # Install Radmin again, keeping the identity (undo-reset goes back)
linmin-vpn install-service  # Install the network service (remove-service undoes it)
linmin-vpn --tray         # Start directly minimized in the tray
linmin-vpn --help         # All commands
```

`create` and `join` also read the password from standard input, for scripts. It is never
an argument, since every user of the machine can see those.

---

## Building from Source

You need **Rust** (the version in `rust-toolchain.toml`, which rustup picks up by itself), the **mingw-w64** compiler for 32-bit Windows (`i686-w64-mingw32-gcc`; Zig works too) for the small `rvrelay.exe`, and the headers of fontconfig and xkbcommon.

```bash
git clone https://github.com/LinCastr/linmin-vpn.git
cd linmin-vpn
packaging/build.sh       # target/release/linmin-vpn, linmin-supervisor, linmin-vpnd
packaging/bundle.sh      # dist/linmin-vpn-x86_64.tar.gz
```

`cargo test --workspace` runs the tests. How releases are built, and how to
reproduce one, is in [docs/RELEASING.md](docs/RELEASING.md).

---

## Acknowledgments & Credits

- **[Baptiste Rajaut (baptisterajaut/radmin-vpn-linux)](https://github.com/baptisterajaut/radmin-vpn-linux):** For creating the pioneering Wine runtime wrapper, TAP network bridge, and standalone AppImage that powers the underlying VPN service.
- **[Slint](https://slint.dev/):** The lightweight native GUI toolkit powering the user interface.

---

## Disclaimer & Trademarks

Linmin VPN is an independent, community-driven open-source project by the [LinCastr](https://github.com/LinCastr) organization and is **not** affiliated with, endorsed by, or sponsored by **Famatech Corp.** 

*Radmin* and *Radmin VPN* are registered trademarks of Famatech Corp. Linmin VPN does not distribute or alter any Famatech binary: the official installer is downloaded from Famatech on first use, and its checksum is verified.

---

## License

GPL-3.0-or-later. See [LICENSE](LICENSE) for details.
