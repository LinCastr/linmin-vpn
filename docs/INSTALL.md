# Installing

Pick your system. All ways end the same: open Linmin VPN, press the power button, and
wait for the first setup (about 240 MB to download, 1.3 GB of free space while it unpacks).

| System | Status |
|---|---|
| Arch, CachyOS | the archive is what the developers run |
| Ubuntu, Debian, Fedora | packages built automatically; reports welcome |
| Steam Deck | should work, not tried on a device yet |
| NixOS, Flatpak | [drafts](#nixos-and-flatpak), not tried |

## Any distribution

```bash
curl -fsSL https://raw.githubusercontent.com/LinCastr/linmin-vpn/main/install.sh | bash
```

Goes to `~/.local`, updates itself from inside the app, needs no root. The first start
asks for your password once, to install the network service.

Without installing anything: unpack `linmin-vpn-x86_64.tar.gz` from the
[releases](https://github.com/LinCastr/linmin-vpn/releases) in any folder and run
`linmin-vpn/bin/linmin-vpn`.

## Steam Deck

In desktop mode, open Konsole. The `deck` user has no password at first, and
installing the network service needs one. If you never set it:

```bash
passwd
```

Then:

```bash
curl -fsSL https://raw.githubusercontent.com/LinCastr/linmin-vpn/main/install.sh | bash
```

Open Linmin VPN from the menu and press the power button. The system partition stays
read-only: the service goes to `/usr/local` and `/etc`. If a SteamOS update removes it,
the app asks to install it again.

For game mode, turn on "Start with the session" and "Turn the VPN on at startup" in the settings, or start the VPN in desktop
mode before switching.

## Ubuntu 22.04+, Debian 12+, Mint 21+

Download the `.deb` from the [releases](https://github.com/LinCastr/linmin-vpn/releases), then:

```bash
sudo apt install ./linmin-vpn_*_amd64.deb
```

Ubuntu 23.10 and later restrict user namespaces, which bubblewrap needs. Ubuntu 25.04
and later let it through; 24.04 (and Mint 22, which is built on it) does not by default.
If the app says Wine is running without isolation, that is the reason; the VPN works
anyway.

On GNOME there is no tray: open the app again to bring the window back, or install the
AppIndicator extension.

## Fedora

Download the `.rpm` from the [releases](https://github.com/LinCastr/linmin-vpn/releases), then:

```bash
sudo dnf install ./linmin-vpn-*.x86_64.rpm
```

firewalld is handled by the app. On Silverblue, Kinoite and Bazzite use the script
under [Any distribution](#any-distribution).

## Arch

The package is not in the AUR: new accounts there have been closed since the attacks of
June 2026. Build it from this repository, with the same recipe:

```bash
git clone https://github.com/LinCastr/linmin-vpn.git && cd linmin-vpn/packaging/arch && makepkg -si
```

It builds the tagged release, which takes a few minutes.

## NixOS and Flatpak

[`packaging/nix`](../packaging/nix) and [`packaging/flatpak`](../packaging/flatpak) have
drafts for people who want to help. The Flatpak cannot install the network service, so
that has to be done on the host; its [README](../packaging/flatpak/README.md) says how
and why it is not on Flathub.

## Updating

The app says when there is a new version and updates itself. The `.deb` and `.rpm` come
from no repository, so there the app downloads the new package, checks it, and has `apt`
or `dnf` install it, which asks for your password. The Arch package is updated the way it
was built.

## Removing

Turn the VPN off first. If you used the script:

```bash
linmin-vpn remove-service
```

```bash
rm -r ~/.local/bin/linmin-vpn ~/.local/lib/linmin-vpn ~/.local/share/applications/linmin-vpn.desktop ~/.local/share/icons/hicolor/256x256/apps/linmin-vpn.png
```

What stays, in either case: settings in `~/.config/linmin-vpn`, the runtime in
`~/.local/share/linmin-vpn`, and the Wine prefix in `~/.local/share/radmin-vpn-linux`.
The last one holds this computer's Radmin identity. Delete it only if you will not need
the same address and networks again.
