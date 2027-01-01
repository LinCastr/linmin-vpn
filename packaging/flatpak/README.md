# Flatpak

The experimental x86_64 or ARM64 bundle runs the desktop client and supervisor on
org.freedesktop.Platform 26.08. The network service runs on the host. This
bundle is distributed through GitHub Releases. Flathub supplies the runtime.

## Install

Use `uname -m` to identify your architecture (`x86_64` or `aarch64`).
Download `linmin-vpn-<arch>.flatpak`, `linmin-vpn-<arch>.tar.gz` and `SHA256SUMS`
from the same release. Check both downloads before running the installer.
If the matching `linmin-vpnd` service is already installed on the host, you
can skip the archive and the two commands that use it.

```bash
tar -xzf "linmin-vpn-$(uname -m).tar.gz" &&
sudo linmin-vpn/lib/linmin-vpn/linmin-vpnd install
```

Install and launch the bundle as your regular user.

```bash
flatpak install --user "./linmin-vpn-$(uname -m).flatpak" &&
flatpak run io.github.lincastr.linmin-vpn
```

The client talks to `io.github.lincastr.LinminVpn1` on the system bus.
The manifest grants **access to all devices** (`--device=all`) because the
client opens `/dev/net/tun`. This also exposes other devices, including
cameras and input devices, subject to the user's permissions.

## Reproduce the release packages

Run this from the repository root on x86_64 or ARM64 Linux with Docker BuildKit.

```bash
docker build -f Dockerfile.release --target portable --output dist \
  --build-arg SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)" .
```

The target repackages the desktop archive as a Flatpak and an AppImage.
It reads the Flatpak runtime, command and permissions from the manifest below.
It verifies the AppImage runtime by SHA-256, extracts both packages and checks
the client version. The release workflow compares two independent builds
before publishing the packages and their checksums.

## Build from source with flatpak-builder

For development, install the matching Freedesktop SDK, platform and Rust
extension, then run the following from the repository root.

```bash
tools/flatpak-cargo-sources.py > packaging/flatpak/cargo-sources.json
flatpak-builder --user --install --force-clean build-dir packaging/flatpak/io.github.lincastr.linmin-vpn.yml
```
