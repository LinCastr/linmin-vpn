#!/usr/bin/env bash
# Looks for a newer Radmin or radmin-vpn-linux than the ones pinned in
# runtime.lock, and tries them with the Wine tests before users meet them:
# Radmin updates itself on their machines.
#
#   packaging/check-upstream.sh find      prints what is pinned and what is newest
#   packaging/check-upstream.sh try DIR   pins the newest in this checkout, with
#                                         downloads in DIR, and runs the tests
#
# UPSTREAM_VERSION, UPSTREAM_APPIMAGE and RADMIN_INSTALLER (URLs, file:// too)
# replace what it would find. No test connects to Radmin's servers.
set -euo pipefail
cd "$(dirname "$0")/.."

lock=crates/linmin-supervisor/runtime.lock
repo=baptisterajaut/radmin-vpn-linux
get() { curl --fail --silent --show-error --location --retry 3 --max-time 600 "$@"; }
pinned() { awk -v key="$1" -v field="$2" '$1 == key { print $field }' "$lock"; }

# Sets version, appimage and installer. The names come from the network and end
# up in files and issues, so they have to look like what they should be.
newest() {
    # Not the API: it refuses GitHub's own runners without a token.
    version=${UPSTREAM_VERSION:-$(get --head --output /dev/null --write-out '%{url_effective}' "https://github.com/$repo/releases/latest" |
        sed -nE 's#.*/releases/tag/v([0-9.]+)$#\1#p')}
    [[ $version =~ ^[0-9]+(\.[0-9]+)+$ ]] || { echo "no release found in $repo" >&2; return 1; }
    installer=${RADMIN_INSTALLER:-$(get https://www.radmin-vpn.com/ |
        grep -oE 'https://download\.radmin-vpn\.com/download/files/Radmin_VPN_[0-9.]+\.exe' | sort -Vu | tail -1)}
    [[ $installer =~ /Radmin_VPN_[0-9.]+\.exe$ ]] || { echo "no installer found on radmin-vpn.com" >&2; return 1; }
    appimage=${UPSTREAM_APPIMAGE:-https://github.com/$repo/releases/download/v$version/RadminVPN-Linux-x86_64.AppImage}
    printf '%s\n' "version=$version" "appimage=$appimage" "installer=$installer"
}

find_newer() {
    local dead="" newer=false url
    newest
    [[ $version == "$(pinned version 2)" && ${installer##*/} == "$(basename "$(pinned installer 4)")" ]] || newer=true
    # A new installation downloads these.
    for url in "$(pinned appimage 4)" "$(pinned installer 4)"; do
        get --head --output /dev/null "$url" || dead+="$url "
    done
    echo "newer=$newer"
    echo "dead=$dead"
}

try_newest() {
    local dir=$1 pins
    mkdir -p "$dir"
    dir=$(realpath "$dir")
    newest
    get --output "$dir/upstream.AppImage" "$appimage"
    get --output "$dir/${installer##*/}" "$installer"
    cargo build --locked --workspace --bins --examples
    pins=$(target/debug/linmin-supervisor runtime pin "$dir/upstream.AppImage" "$dir/runtime")
    line() { echo "$1 $(sha256sum "$2" | cut -d' ' -f1) $(stat -c %s "$2") $3"; }
    {
        grep '^#' "$lock"
        echo "version $version"
        line appimage "$dir/upstream.AppImage" "$appimage"
        line installer "$dir/${installer##*/}" "$installer"
        echo "$pins"
    } >"$dir/runtime.lock"
    cp "$dir/runtime.lock" "$lock"
    # Ours is built from the source of the pinned version, and goes with its driver.
    # The example in its comment has what may be someone's address.
    get "https://raw.githubusercontent.com/$repo/v$version/src/tap_bridge.c" |
        sed -E 's#(sudo \./tap_bridge) 26\.[0-9.]+#\1 26.0.0.1#' >"$dir/tap_bridge.c"
    cp "$dir/tap_bridge.c" bridge/tap_bridge.c
    git --no-pager diff --stat -- "$lock" bridge/tap_bridge.c
    cargo build --locked --workspace --bins --examples
    LINMIN_E2E_RUNTIME=$dir/runtime LINMIN_E2E_INSTALLER=$dir/${installer##*/} \
        cargo test --locked -p linmin-supervisor --test wine -- --ignored --nocapture
}

case ${1-} in
    find) find_newer ;;
    try) try_newest "${2:?a directory for the downloads}" ;;
    *) sed -n '2,/^set/s/^# \{0,1\}//p' "$0" >&2; exit 2 ;;
esac
