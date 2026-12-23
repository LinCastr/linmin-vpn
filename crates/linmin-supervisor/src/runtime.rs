//! The pinned radmin-vpn-linux runtime and the files installed next to it.

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};

/// Pinned radmin-vpn-linux release. Bump all three together.
pub const VERSION: &str = "1.1.0";
const APPIMAGE_URL: &str = "https://github.com/baptisterajaut/radmin-vpn-linux/releases/download/v1.1.0/RadminVPN-Linux-x86_64.AppImage";
const APPIMAGE_SHA256: &str = "965ea3976bf2d59987f864efd72811b5df333391c7a45521217b8f57ef285744";
const APPIMAGE_NAME: &str = "RadminVPN-Linux-x86_64.AppImage";

const SHIM: &str = include_str!("../../../data/sudo-shim");
const RELAY: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/rvrelay.exe"));

pub fn data_dir() -> PathBuf {
    std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| crate::home().join(".local/share"))
        .join("linmin-vpn")
}

/// The AppImage, once downloaded.
pub fn appimage() -> Option<PathBuf> {
    Some(data_dir().join(APPIMAGE_NAME)).filter(|p| p.is_file())
}

/// Writes `bytes` to `path` unless it already holds exactly that.
fn ensure_file(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    if fs::read(path).is_ok_and(|b| b == bytes) {
        return Ok(());
    }
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    fs::write(path, bytes).with_context(|| format!("write {}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}

/// Installs the `sudo` stand-in and returns the directory to put in PATH.
pub fn ensure_shim() -> Result<PathBuf> {
    let dir = data_dir().join("shim");
    ensure_file(&dir.join("sudo"), SHIM.as_bytes(), 0o755)?;
    Ok(dir)
}

pub fn ensure_relay() -> Result<PathBuf> {
    let path = data_dir().join("rvrelay.exe");
    ensure_file(&path, RELAY, 0o644)?;
    Ok(path)
}

fn sha256_file(p: &Path) -> Result<String> {
    let mut f = fs::File::open(p)?;
    let mut h = Sha256::new();
    std::io::copy(&mut f, &mut h)?;
    Ok(format!("{:x}", h.finalize()))
}

/// A copy of the pinned file the user already downloaded, to skip 180 MB.
fn local_copy() -> Option<PathBuf> {
    let home = crate::home();
    ["Downloads", "Applications", "Transferências"]
        .iter()
        .map(|d| home.join(d).join(APPIMAGE_NAME))
        .find(|p| p.is_file() && sha256_file(p).is_ok_and(|h| h == APPIMAGE_SHA256))
}

/// Downloads `url` to `dest`. A stalled connection fails instead of hanging.
fn download(url: &str, dest: &Path, progress: &dyn Fn(u64, u64)) -> Result<()> {
    let resp = ureq::AgentBuilder::new()
        .timeout_connect(std::time::Duration::from_secs(15))
        .timeout_read(std::time::Duration::from_secs(30))
        .build()
        .get(url)
        .call()?;
    let total = resp.header("Content-Length").and_then(|s| s.parse().ok()).unwrap_or(0);
    let mut reader = resp.into_reader();
    let mut out = fs::File::create(dest)?;
    let mut buf = vec![0u8; 1 << 16];
    let mut done = 0u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        out.write_all(&buf[..n])?;
        done += n as u64;
        progress(done, total);
    }
    if total > 0 && done != total {
        bail!("download interrupted ({done} of {total} bytes)");
    }
    Ok(())
}

/// Installs the AppImage from a local copy or the pinned release, and refuses
/// anything whose checksum differs. `progress` gets (bytes done, total bytes).
pub fn install(progress: &dyn Fn(u64, u64)) -> Result<()> {
    let dest = data_dir().join(APPIMAGE_NAME);
    fs::create_dir_all(data_dir())?;
    let part = dest.with_extension("AppImage.part");
    let fetched = match local_copy() {
        Some(src) => fs::copy(src, &part).map(|_| ()).map_err(Into::into),
        None => download(APPIMAGE_URL, &part, progress),
    };
    let result = fetched.and_then(|()| {
        if sha256_file(&part)? != APPIMAGE_SHA256 {
            bail!("checksum mismatch");
        }
        fs::set_permissions(&part, fs::Permissions::from_mode(0o755))?;
        fs::rename(&part, &dest)?;
        Ok(())
    });
    if result.is_err() {
        let _ = fs::remove_file(&part);
    }
    result
}
