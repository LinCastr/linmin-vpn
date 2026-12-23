#!/usr/bin/env bash
# The version is written in every package recipe. Fails unless they all agree,
# and agree with the tag when given one (refs/tags/v1.2.3).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

version="$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' Cargo.toml)"
failed=0
expect() {
  if [ "$2" != "$version" ]; then
    echo "error: $1 says '$2', Cargo.toml says '$version'" >&2
    failed=1
  fi
}
expect PKGBUILD "$(sed -n 's/^pkgver=//p' packaging/arch/PKGBUILD)"
expect .SRCINFO "$(sed -n 's/^\tpkgver = //p' packaging/arch/.SRCINFO)"
expect "RPM spec" "$(sed -n 's/^Version: *//p' packaging/rpm/linmin-vpn.spec)"
expect package.nix "$(sed -n 's/^  version = "\(.*\)";/\1/p' packaging/nix/package.nix)"
expect metainfo "$(sed -n 's/.*<release version="\([^"]*\)".*/\1/p' data/io.github.lincastr.linmin-vpn.metainfo.xml | head -1)"
case "${1:-}" in
  refs/tags/*) expect "the tag" "${1#refs/tags/v}" ;;
esac
[ "$failed" = 0 ] && echo "version $version everywhere"
exit "$failed"
