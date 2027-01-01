#!/usr/bin/env python3
"""Package the Linux desktop release archive as an AppImage and a Flatpak."""

import datetime
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import tomllib

import yaml

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"
ARCH = os.uname().machine
RUNTIME_HASHES = {
    "x86_64": "2fca8b443c92510f1483a883f60061ad09b46b978b2631c807cd873a47ec260d",
    "aarch64": "00cbdfcf917cc6c0ff6d3347d59e0ca1f7f45a6df1a428a0d6d8a78664d87444",
}
if ARCH not in RUNTIME_HASHES:
    raise SystemExit(f"Unsupported packaging architecture: {ARCH}")
NAME = f"linmin-vpn-{ARCH}"
RUNTIME = f"https://github.com/AppImage/type2-runtime/releases/download/20251108/runtime-{ARCH}"


def run(*args, **kwargs):
    subprocess.run(args, check=True, **kwargs)


def appimage(work, tree, epoch):
    runtime = work / "runtime"
    run("curl", "--proto", "=https", "--proto-redir", "=https", "--retry", "3",
        "-fsSL", RUNTIME, "-o", runtime)
    if hashlib.sha256(runtime.read_bytes()).hexdigest() != RUNTIME_HASHES[ARCH]:
        raise SystemExit("AppImage runtime checksum mismatch")

    app = work / "AppDir"
    app.mkdir()
    shutil.copytree(tree, app / "usr")
    (app / "AppRun").symlink_to("usr/bin/linmin-vpn")
    (app / ".DirIcon").symlink_to("linmin-vpn.png")
    shutil.copyfile(tree / "share/applications/linmin-vpn.desktop", app / "linmin-vpn.desktop")
    shutil.copyfile(tree / "share/icons/hicolor/256x256/apps/linmin-vpn.png", app / "linmin-vpn.png")

    # Set every timestamp, including the symlinks. mksquashfs rejects an explicit
    # time together with SOURCE_DATE_EPOCH on some distributions.
    env = os.environ.copy()
    env.pop("SOURCE_DATE_EPOCH", None)
    payload = work / "app.squashfs"
    run("mksquashfs", app, payload, "-noappend", "-all-root", "-no-xattrs",
        "-mkfs-time", epoch, "-all-time", epoch, "-comp", "zstd", env=env)
    image = DIST / f"{NAME}.AppImage"
    with image.open("wb") as out:
        for part in (runtime, payload):
            with part.open("rb") as src:
                shutil.copyfileobj(src, out)
    image.chmod(0o755)
    return image


def flatpak(work, tree, epoch):
    manifest = yaml.safe_load((ROOT / "packaging/flatpak/io.github.lincastr.linmin-vpn.yml").read_text())
    app_id = manifest["id"]
    branch = manifest["runtime-version"]
    app = work / "flatpak"
    files = app / "files"
    # The privileged helper belongs on the host. Keep it out of the sandbox.
    shutil.copytree(tree, files, ignore=shutil.ignore_patterns("linmin-vpnd"))
    (app / "metadata").write_text(
        f"[Application]\nname={app_id}\n"
        f"runtime={manifest['runtime']}/{ARCH}/{branch}\n"
        f"sdk={manifest['sdk']}/{ARCH}/{branch}\n"
    )
    desktop = files / "share/applications" / f"{app_id}.desktop"
    desktop.with_name("linmin-vpn.desktop").rename(desktop)
    run("desktop-file-edit", f"--set-icon={app_id}", desktop)
    icons = files / "share/icons/hicolor/256x256/apps"
    (icons / "linmin-vpn.png").rename(icons / f"{app_id}.png")
    meta = files / "share/metainfo" / f"{app_id}.metainfo.xml"
    meta.write_text(meta.read_text().replace(">linmin-vpn.desktop<", f">{app_id}.desktop<"))
    run("flatpak", "build-finish", "--command=" + manifest["command"], *manifest["finish-args"], app)

    repo = work / "repo"
    bundle = DIST / f"{NAME}.flatpak"
    stamp = datetime.datetime.fromtimestamp(int(epoch), datetime.timezone.utc)
    # Only the build-time icon validator needs this in containers without user namespaces.
    run("flatpak", "build-export", "--disable-sandbox", "--timestamp=" + stamp.isoformat(), repo, app, "stable")
    # OSTree also timestamps the static delta independently of the commit.
    run("faketime", "-f", stamp.strftime("%Y-%m-%d %H:%M:%S"),
        "flatpak", "build-bundle", "--runtime-repo=https://flathub.org/repo/flathub.flatpakrepo",
        repo, bundle, app_id, "stable", env=dict(os.environ, TZ="UTC", FAKETIME_DONT_FAKE_MONOTONIC="1"))
    commit = subprocess.check_output(
        ["ostree", "rev-parse", f"--repo={repo}", f"app/{app_id}/{ARCH}/stable"], text=True
    ).strip()
    return bundle, commit


def check(work, image, bundle, commit):
    # Test the actual artifacts without FUSE, a desktop or a system installation.
    repo = work / "import"
    run("ostree", "init", "--mode=archive-z2", f"--repo={repo}")
    run("ostree", "static-delta", "apply-offline", f"--repo={repo}", bundle)
    run("ostree", "checkout", "--user-mode", f"--repo={repo}", commit, work / "unpacked")
    files = work / "unpacked/files"
    helpers = files / "lib/linmin-vpn"
    if not os.access(helpers / "linmin-supervisor", os.X_OK) or (helpers / "linmin-vpnd").exists():
        raise SystemExit("Unexpected Flatpak helper layout")
    version = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]["package"]["version"]
    for cmd in ([image, "--appimage-extract-and-run"], [files / "bin/linmin-vpn"]):
        result = subprocess.check_output([*cmd, "--version"], text=True, cwd=work).strip()
        if result != f"linmin-vpn {version}":
            raise SystemExit(f"Unexpected version from {cmd[0]}: {result}")
        print(f"{cmd[0].name} reported {result}")


if __name__ == "__main__":
    epoch = os.environ["SOURCE_DATE_EPOCH"]
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        run("tar", "-xzf", DIST / f"{NAME}.tar.gz", "-C", work)
        tree = work / "linmin-vpn"
        image = appimage(work, tree, epoch)
        bundle, commit = flatpak(work, tree, epoch)
        check(work, image, bundle, commit)
