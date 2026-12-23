# Flatpak

```bash
tools/flatpak-cargo-sources.py > packaging/flatpak/cargo-sources.json
flatpak-builder --user --install --force-clean build-dir packaging/flatpak/io.github.lincastr.linmin-vpn.yml
```

Status: **experimental, and not a candidate for Flathub today.** The manifest has
not been built or run yet.

## Why not Flathub

| Obstacle | Detail |
|---|---|
| A root service on the host | Creating a network interface needs `linmin-vpnd` on the system bus. A Flatpak cannot install one, and Flathub does not accept apps that escape the sandbox to do it. The user has to install it by hand first (see below). |
| `--device=all` | `/dev/net/tun` cannot be granted alone. Reviewers ask for a good reason; "it is a VPN" has been one for others, but it also hands over cameras and input devices. |
| Proprietary download | Radmin's installer comes from Famatech at first run. Flathub wants such files declared as `extra-data`, which means listing the app as not fully free. |
| Weaker isolation | bubblewrap cannot nest here, so Wine shares the app's sandbox instead of having its own. |

A way in would be a portal or a packaged host service that distributions ship by
default. Until then, use the native packages or the archive.

What works towards it already: the app runs without its service and says what is missing,
metainfo and icon follow Flathub's naming, and `tools/flatpak-cargo-sources.py` lists every
crate for an offline build.

## Host part

Unpack the release archive on the host and run once:

```bash
sudo linmin-vpn/lib/linmin-vpn/linmin-vpnd install
```
