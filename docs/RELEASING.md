# Releases

## Reproducing one

```bash
git checkout v0.2.0
docker build -f Dockerfile.release --output dist \
  --build-arg SOURCE_DATE_EPOCH=$(git log -1 --format=%ct) .
sha256sum dist/*
```

Compare with `SHA256SUMS` of the release. Pinned: the base image by digest, rustup by
SHA-256, Rust in `rust-toolchain.toml`, the crates in `Cargo.lock`, and the GitHub
Actions by commit. Not pinned: Ubuntu 22.04's own packages, of which the C compiler,
mingw-w64, tar, gzip and dpkg shape the result. If Ubuntu updates one of those, an old
release may stop reproducing.

The release workflow builds everything twice, on two machines, and stops if a byte
differs. The RPM comes from a Fedora container, whose packages are not pinned: Fedora
keeps no old versions, so an old RPM can only be reproduced while they last.

## Files

| File | For |
|---|---|
| `linmin-vpn-x86_64.tar.gz`, `.sha256` | `install.sh`, the updater, running from any folder |
| `linmin-vpn-x86_64-linux`, `.sha256` | versions up to 0.1.5, whose updater knows only this name |
| `linmin-vpn_*_amd64.deb`, `linmin-vpn-*.rpm` | packages |
| `SHA256SUMS` | all of the above |

`packaging/bundle.sh --runtime RadminVPN-Linux-x86_64.AppImage` also makes an archive
with the Wine runtime inside, for machines that cannot reach GitHub. Radmin's installer
still comes from Famatech.

## Making one

1. Set the version in `Cargo.toml`, `packaging/arch/PKGBUILD`,
   `packaging/rpm/linmin-vpn.spec`, `packaging/nix/package.nix` and the metainfo file;
   `packaging/check-versions.sh` compares them. Run `cargo check` to update `Cargo.lock`,
   and `makepkg --printsrcinfo > .SRCINFO` in `packaging/arch/`.
2. Try it on a real network with a Windows peer. No automated test does that.
3. Run the Release workflow on the branch (`gh workflow run release.yml --ref BRANCH`).
   Without a tag it builds and compares everything and publishes nothing.
4. Push the tag `v<version>`; the workflow publishes the files. Then merge, with a merge
   commit, so that the tag stays in `main`.
5. AUR: copy `PKGBUILD`, `.SRCINFO` and `linmin-vpn.install` from `packaging/arch/` to
   the AUR repository (`ssh://aur@aur.archlinux.org/linmin-vpn.git`), run `makepkg` there
   to try it against the new tag, and push.

## Another runtime version

`linmin-supervisor runtime build APPIMAGE DIR` unpacks and trims an upstream AppImage
and checks it against `crates/linmin-supervisor/runtime.lock`. Update the pins there and run the Wine
tests; the top of `crates/linmin-supervisor/tests/wine.rs` says how.
