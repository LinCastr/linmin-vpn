#!/usr/bin/env bash
# Builds "Linmin VPN.app" for Apple and Intel processors, zipped in dist/. Needs
# macOS with the command line tools. Experimental, and signed by nobody.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

export MACOSX_DEPLOYMENT_TARGET=11.0
targets=(aarch64-apple-darwin x86_64-apple-darwin)
rustup target add "${targets[@]}"
packaging/build.sh "${targets[@]/#/--target=}"

version="$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' Cargo.toml)"
app="dist/Linmin VPN.app"
rm -rf "$app" dist/linmin-vpn-macos.zip
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
for program in linmin-vpn linmin-supervisor linmin-vpnd; do
  lipo -create "target/${targets[0]}/release/$program" "target/${targets[1]}/release/$program" \
    -output "$app/Contents/MacOS/$program"
  lipo "$app/Contents/MacOS/$program" -verify_arch arm64 x86_64
done
sed "s/@VERSION@/$version/" packaging/macos/Info.plist > "$app/Contents/Info.plist"
cp LICENSE "$app/Contents/Resources/LICENSE"
cp crates/openrad/LICENSE "$app/Contents/Resources/LICENSE.openrad"

icons="$(mktemp -d)/linmin-vpn.iconset"
mkdir "$icons"
for size in 16 32 128 256; do
  sips -z "$size" "$size" data/linmin-vpn.png --out "$icons/icon_${size}x${size}.png" > /dev/null
done
iconutil --convert icns --output "$app/Contents/Resources/linmin-vpn.icns" "$icons"
rm -r "$(dirname "$icons")"

# Ad hoc: Apple silicon runs nothing without any signature. Inner programs first.
for program in linmin-supervisor linmin-vpnd; do
  codesign --force --sign - "$app/Contents/MacOS/$program"
done
codesign --force --sign - "$app"
codesign --verify --strict --deep "$app"
ditto -c -k --keepParent "$app" dist/linmin-vpn-macos.zip
echo dist/linmin-vpn-macos.zip
