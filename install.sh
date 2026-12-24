#!/usr/bin/env bash
# Linmin VPN installer: downloads the latest release, verifies its
# checksum and installs it for the current user (no root needed).
#
#   curl -fsSL https://raw.githubusercontent.com/LinCastr/linmin-vpn/main/install.sh | bash
#
# Environment:
#   LINMIN_VERSION  release tag to install (default: latest), v0.2.0 or later
#   PREFIX          install prefix for the programs (default: ~/.local)
set -euo pipefail

REPO="LinCastr/linmin-vpn"
PREFIX="${PREFIX:-$HOME/.local}"
VERSION="${LINMIN_VERSION:-latest}"
ASSET="linmin-vpn-x86_64.tar.gz"

say()  { printf '\033[1m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[33mwarning:\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[31merror:\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(uname -s)" = "Linux" ]   || die "Linux only."
[ "$(uname -m)" = "x86_64" ]  || die "only x86_64 builds are published."
[ "$(id -u)" -ne 0 ]          || die "run as your normal user, not root."
command -v curl >/dev/null    || die "curl is required."
command -v sha256sum >/dev/null || die "sha256sum is required."
command -v tar >/dev/null     || die "tar is required."

if [ "$VERSION" = "latest" ]; then
  BASE="https://github.com/${REPO}/releases/latest/download"
else
  BASE="https://github.com/${REPO}/releases/download/${VERSION}"
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

say "Downloading Linmin VPN (${VERSION})"
curl -fsSL "${BASE}/${ASSET}" -o "${tmp}/${ASSET}" ||
  die "could not download ${BASE}/${ASSET}"
curl -fsSL "${BASE}/${ASSET}.sha256" -o "${tmp}/${ASSET}.sha256"

say "Verifying checksum"
(cd "$tmp" && sha256sum -c "${ASSET}.sha256" >/dev/null) || die "checksum mismatch, aborting."
tar --extract --gzip --no-same-owner --file "${tmp}/${ASSET}" --directory "$tmp"
new="${tmp}/linmin-vpn"

bin_dir="${PREFIX}/bin"
app_dir="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
icon_dir="${XDG_DATA_HOME:-$HOME/.local/share}/icons/hicolor/256x256/apps"
lib_dir="${PREFIX}/lib/linmin-vpn"
mkdir -p "$bin_dir" "$lib_dir" "$app_dir" "$icon_dir"

say "Installing to ${PREFIX}"
install -m 0755 "${new}/lib/linmin-vpn/linmin-supervisor" "${new}/lib/linmin-vpn/linmin-vpnd" "$lib_dir/"
install -m 0755 "${new}/bin/linmin-vpn" "${bin_dir}/linmin-vpn"
install -m 0644 "${new}/share/icons/hicolor/256x256/apps/linmin-vpn.png" "$icon_dir/"
install -m 0644 "${new}/share/applications/linmin-vpn.desktop" "$app_dir/"
sed -i "s|^Exec=.*|Exec=${bin_dir}/linmin-vpn|" "${app_dir}/linmin-vpn.desktop"
if command -v update-desktop-database >/dev/null; then
  update-desktop-database "$app_dir" 2>/dev/null || true
fi
if command -v gtk-update-icon-cache >/dev/null; then
  gtk-update-icon-cache -q "${icon_dir%/256x256/apps}" 2>/dev/null || true
fi

# Runtime dependencies are only reported, never installed behind your back.
missing=()
command -v pkexec >/dev/null || missing+=("polkit")
command -v ip >/dev/null     || missing+=("iproute2")
command -v bwrap >/dev/null  || missing+=("bubblewrap (isolates Wine from your files)")
command -v wl-copy >/dev/null || command -v xclip >/dev/null || missing+=("wl-clipboard or xclip")
if [ "${XDG_SESSION_TYPE:-}" = x11 ] && command -v ldconfig >/dev/null &&
  ! ldconfig -p | grep -F libxkbcommon-x11.so.0 >/dev/null; then
  missing+=("libxkbcommon-x11 (the window needs it on X11)")
fi
if [ "${#missing[@]}" -gt 0 ]; then
  warn "missing runtime dependencies: ${missing[*]}"
fi

case ":$PATH:" in
  *":${bin_dir}:"*) ;;
  *) warn "${bin_dir} is not in your PATH; add it to run 'linmin-vpn' from a terminal." ;;
esac

say "Done. Run 'linmin-vpn' (or open it from your app menu)."
say "The first launch downloads the Radmin runtime and asks once to install the network service."
