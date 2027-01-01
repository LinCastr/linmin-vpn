#!/usr/bin/env bash
# Builds the .rpm from the current commit (needs rpm-build and the packages in
# BuildRequires): packaging/rpm/build.sh
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

version="$(sed -n 's/^Version: *//p' packaging/rpm/linmin-vpn.spec)"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}"
top="$(mktemp -d)"
trap 'rm -rf "$top"' EXIT
mkdir -p "$top/SOURCES" dist
git archive --prefix="linmin-vpn-$version/" --output="$top/SOURCES/linmin-vpn-$version.tar.gz" HEAD
cargo vendor --locked --quiet "$top/vendor" > /dev/null
tar --create --gzip --directory "$top" --sort=name --owner=0 --group=0 --mtime="@$SOURCE_DATE_EPOCH" \
  --file "$top/SOURCES/linmin-vpn-$version-vendor.tar.gz" vendor
rpmbuild -bb --define "_topdir $top" --define "_buildhost localhost" \
  --define "use_source_date_epoch_as_buildtime 1" packaging/rpm/linmin-vpn.spec
cp "$top"/RPMS/"$(rpm --eval '%{_arch}')"/*.rpm dist/
