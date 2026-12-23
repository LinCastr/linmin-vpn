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

The release workflow builds everything in the container twice and stops if a byte
differs. The RPM is built once, in Fedora, and is not part of that comparison.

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
   `packaging/check-versions.sh` compares them. Run `cargo check` to update `Cargo.lock`.
2. Try it on a real network with a Windows peer. No automated test does that.
3. Merge, then push the tag `v<version>`. The workflow publishes the files.
4. AUR: copy `packaging/arch/` to the AUR repository, run
   `makepkg --printsrcinfo > .SRCINFO` and push.

**Merging 0.2.0:** `install.sh` on `main` needs the archive, which releases before
0.2.0 lack. Tag right after merging.

## Another runtime version

`linmin-supervisor runtime build APPIMAGE DIR` unpacks and trims an upstream AppImage
and checks it against `crates/linmin-supervisor/runtime.lock`. Update the pins there and run the Wine
tests; the top of `crates/linmin-supervisor/tests/wine.rs` says how.
