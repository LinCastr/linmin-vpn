#!/usr/bin/env python3
"""Lists the crates in Cargo.lock as Flatpak sources, for offline builds.

    tools/flatpak-cargo-sources.py > packaging/flatpak/cargo-sources.json

Everything comes from Cargo.lock: names, versions and the checksums cargo itself
enforces. Standard library only.
"""
import json
import pathlib
import tomllib

REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
CONFIG = """[source.crates-io]
replace-with = "vendored-sources"
[source.vendored-sources]
directory = "cargo/vendor"
"""


def sources(lock):
    out = []
    for package in lock["package"]:
        source = package.get("source")
        if source is None:
            continue  # ours
        if source != REGISTRY:
            raise SystemExit(f"{package['name']}: cannot fetch from {source}")
        name = f"{package['name']}-{package['version']}"
        dest = f"cargo/vendor/{name}"
        out.append({
            "type": "archive",
            "archive-type": "tar-gzip",
            "url": f"https://static.crates.io/crates/{package['name']}/{name}.crate",
            "sha256": package["checksum"],
            "dest": dest,
        })
        out.append({
            "type": "inline",
            "contents": json.dumps({"package": package["checksum"], "files": {}}),
            "dest": dest,
            "dest-filename": ".cargo-checksum.json",
        })
    out.append({"type": "inline", "contents": CONFIG, "dest": ".cargo", "dest-filename": "config.toml"})
    return out


if __name__ == "__main__":
    root = pathlib.Path(__file__).resolve().parent.parent
    lock = tomllib.loads((root / "Cargo.lock").read_text())
    print(json.dumps(sources(lock), indent=1))
