//! The runtime: Wine and the bridge components from radmin-vpn-linux, plus the
//! Radmin installer, all pinned in `runtime.lock`.
//!
//! Upstream ships the runtime as an AppImage. It is only an archive here: its
//! `--appimage-extract` needs neither FUSE nor any other program, and nothing
//! runs from it afterwards.

use std::fs;
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::LazyLock;

use anyhow::{Context, Result, anyhow, bail};
use linmin_ipc::{Fault, FaultCode};
use sha2::{Digest, Sha256};

use crate::host::prefix::Prefix;

/// Download, extracted tree and the staging copy, with some margin.
const SPACE_NEEDED: u64 = 1300 << 20;

struct Pin {
    sha256: &'static str,
    size: u64,
    url: &'static str,
}

impl Pin {
    fn file_name(&self) -> &'static str {
        self.url.rsplit('/').next().unwrap_or(self.url)
    }
}

struct Lock {
    version: &'static str,
    appimage: Pin,
    installer: Pin,
    tree: &'static str,
    /// (sha256, path) checked before every start.
    files: Vec<(&'static str, &'static str)>,
}

static LOCK: LazyLock<Lock> =
    LazyLock::new(|| parse_lock(include_str!("../runtime.lock")).expect("runtime.lock is valid"));

fn parse_lock(text: &'static str) -> Option<Lock> {
    let lines = || text.lines().filter(|l| !l.starts_with('#')).filter_map(|l| l.split_once(' '));
    let one = |key: &str| lines().find(|(k, _)| *k == key).map(|(_, v)| v);
    let pin = |key: &str| {
        let mut words = one(key)?.split(' ');
        Some(Pin { sha256: words.next()?, size: words.next()?.parse().ok()?, url: words.next()? })
    };
    Some(Lock {
        version: one("version")?,
        appimage: pin("appimage")?,
        installer: pin("installer")?,
        tree: one("tree")?,
        files: lines().filter(|(k, _)| *k == "file").filter_map(|(_, v)| v.split_once(' ')).collect(),
    })
}

pub fn version() -> &'static str {
    LOCK.version
}

fn data_home() -> PathBuf {
    std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| crate::home().join(".local/share"))
}

pub fn data_dir() -> PathBuf {
    data_home().join("linmin-vpn")
}

/// The prefix stays where radmin-vpn-linux keeps it: it holds this machine's
/// Radmin identity, and moving it would register a new one.
fn upstream_dir() -> PathBuf {
    data_home().join("radmin-vpn-linux")
}

pub fn prefix() -> PathBuf {
    upstream_dir().join("wineprefix")
}

pub fn installer() -> PathBuf {
    upstream_dir().join(LOCK.installer.file_name())
}

fn user_runtimes() -> PathBuf {
    data_dir().join("runtime")
}

fn user_runtime() -> PathBuf {
    user_runtimes().join(LOCK.version)
}

/// Whether an earlier version of the app left its runtime, and ours is not there.
pub fn outdated() -> bool {
    !user_runtime().is_dir() && !other_versions(&user_runtimes(), LOCK.version).is_empty()
}

/// Removes the runtimes of other versions once ours is there and whole. The one
/// supervisor of this user is the only program that runs them.
pub fn remove_outdated() {
    if locate().is_ok_and(|found| found == user_runtime()) {
        remove_others(&user_runtimes(), LOCK.version);
    }
}

fn remove_others(dir: &Path, version: &str) {
    for old in other_versions(dir, version) {
        if let Err(e) = fs::remove_dir_all(&old) {
            eprintln!("linmin-supervisor: {}: {e}", old.display());
        }
    }
}

/// The directories of `dir` named after another version. Links are not followed,
/// and what is still being built has another kind of name.
fn other_versions(dir: &Path, version: &str) -> Vec<PathBuf> {
    fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter(|e| e.file_name() != version && e.file_name().as_bytes()[0].is_ascii_digit())
        .map(|e| e.path())
        .collect()
}

/// Finds the runtime and checks it. A package puts one next to the supervisor;
/// otherwise it is the one `install` built in the user's data directory.
pub fn locate() -> std::result::Result<PathBuf, Fault> {
    let packaged = std::env::current_exe().ok().and_then(|e| Some(e.parent()?.join("runtime")));
    let chosen = std::env::var_os("LINMIN_RUNTIME_DIR").map(PathBuf::from);
    let mut damage = None;
    for dir in [chosen, packaged, Some(user_runtime())].into_iter().flatten() {
        if !dir.is_dir() {
            continue;
        }
        match verify_files(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) => {
                damage.get_or_insert(Fault::new(FaultCode::RuntimeCorrupt, format!("{e:#}")));
            }
        }
    }
    Err(damage.unwrap_or_else(|| {
        Fault::new(FaultCode::RuntimeMissing, "the Radmin runtime is not installed")
    }))
}

/// Everything a start needs: the runtime, and Radmin or its installer.
pub fn ready() -> std::result::Result<PathBuf, Fault> {
    let dir = locate()?;
    if !Prefix(prefix()).has_radmin() && !installer().is_file() {
        return Err(Fault::new(FaultCode::RuntimeMissing, "Radmin itself is not installed"));
    }
    Ok(dir)
}

/// Checks the installer right before Wine runs it.
pub fn verify_installer() -> Result<()> {
    check(&installer(), LOCK.installer.sha256)
}

fn verify_files(dir: &Path) -> Result<()> {
    LOCK.files.iter().try_for_each(|(sha, path)| check(&dir.join(path), sha))
}

/// Checks a whole runtime tree, not only the files that matter most.
pub fn verify_tree(dir: &Path) -> Result<()> {
    verify_files(dir)?;
    let found = tree_digest(dir)?;
    if found != LOCK.tree {
        bail!("{}: tree digest is {found}, expected {}", dir.display(), LOCK.tree);
    }
    Ok(())
}

fn check(path: &Path, sha256: &str) -> Result<()> {
    let found = sha256_file(path).with_context(|| path.display().to_string())?;
    if found != sha256 {
        bail!("{} does not match its pinned checksum", path.display());
    }
    Ok(())
}

fn sha256_file(p: &Path) -> Result<String> {
    let mut f = fs::File::open(p)?;
    let mut h = Sha256::new();
    std::io::copy(&mut f, &mut h)?;
    Ok(format!("{:x}", h.finalize()))
}

/// SHA-256 over one line per file, sorted by path: its kind (`-` file, `x`
/// executable, `l` link), its checksum or link target, and its path. Ownership
/// and dates do not count, so every machine gets the same value.
fn tree_digest(root: &Path) -> Result<String> {
    let mut paths = Vec::new();
    let mut dirs = vec![root.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(&dir).with_context(|| dir.display().to_string())? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                dirs.push(entry.path());
            } else {
                paths.push(entry.path());
            }
        }
    }
    paths.sort_by(|a, b| a.as_os_str().as_bytes().cmp(b.as_os_str().as_bytes()));
    let mut digest = Sha256::new();
    for path in paths {
        let meta = fs::symlink_metadata(&path)?;
        let (kind, content) = if meta.is_symlink() {
            ("l", fs::read_link(&path)?.to_string_lossy().into_owned())
        } else {
            let executable = meta.permissions().mode() & 0o111 != 0;
            (if executable { "x" } else { "-" }, sha256_file(&path)?)
        };
        let name = path.strip_prefix(root)?.to_string_lossy();
        digest.update(format!("{kind} {content} {name}\n"));
    }
    Ok(format!("{:x}", digest.finalize()))
}

/// Builds the runtime tree at `dest` from the pinned AppImage.
pub fn build(appimage: &Path, dest: &Path) -> Result<()> {
    check(appimage, LOCK.appimage.sha256)?;
    unpack(appimage, dest, verify_tree)
}

/// Builds a tree of another version, which nothing vouches for yet, and returns
/// the `tree` and `file` lines that pin it.
pub fn pin(appimage: &Path, dest: &Path) -> Result<String> {
    unpack(appimage, dest, |_| Ok(()))?;
    let mut lines = format!("tree {}\n", tree_digest(dest)?);
    for (_, path) in &LOCK.files {
        let sha256 = sha256_file(&dest.join(path)).with_context(|| format!("{path} is gone"))?;
        lines += &format!("file {sha256} {path}\n");
    }
    Ok(lines)
}

fn unpack(appimage: &Path, dest: &Path, verify: impl Fn(&Path) -> Result<()>) -> Result<()> {
    if dest.exists() {
        bail!("{} already exists", dest.display());
    }
    let parent = dest.parent().context("destination")?;
    fs::create_dir_all(parent)?;
    let staging = parent.join(format!(".staging-{}", std::process::id()));
    let _ = fs::remove_dir_all(&staging);
    let result = assemble(appimage, &staging).and_then(|tree| {
        verify(&tree)?;
        Ok(fs::rename(tree, dest)?)
    });
    let _ = fs::remove_dir_all(&staging);
    result
}

fn assemble(appimage: &Path, staging: &Path) -> Result<PathBuf> {
    fs::create_dir_all(staging)?;
    // A copy of our own: the archive must be executable, and the caller's may
    // sit somewhere read-only.
    let archive = staging.join("archive");
    fs::copy(appimage, &archive)?;
    fs::set_permissions(&archive, fs::Permissions::from_mode(0o700))?;
    let out = Command::new(&archive)
        .arg("--appimage-extract")
        .current_dir(staging)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .output()
        .context("unpack the runtime")?;
    if !out.status.success() {
        bail!("unpack the runtime: {} {}", out.status, String::from_utf8_lossy(&out.stderr).trim());
    }
    let root = staging.join("squashfs-root");
    let tree = staging.join("tree");
    fs::create_dir(&tree)?;
    fs::rename(root.join("wine"), tree.join("wine"))?;
    fs::rename(root.join("usr/lib/radmin-vpn"), tree.join("components"))?;
    // Only of use to people who build programs against Wine.
    for unused in ["wine/include", "wine/share/man"] {
        let _ = fs::remove_dir_all(tree.join(unused));
    }
    // The tray filter of upstream's own launcher.
    let _ = fs::remove_file(tree.join("components/rvpn_filter_ui"));
    remove_static_libs(&tree.join("wine/lib"))?;
    Ok(tree)
}

fn remove_static_libs(dir: &Path) -> Result<()> {
    for entry in fs::read_dir(dir)?.flatten() {
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            remove_static_libs(&path)?;
        } else if path.extension().is_some_and(|e| e == "a") {
            fs::remove_file(path)?;
        }
    }
    Ok(())
}

/// Installs whatever is missing. `progress` gets (bytes done, total bytes).
pub fn install(progress: &(dyn Fn(u64, u64) + Sync)) -> Result<()> {
    let need_runtime = locate().is_err();
    let need_installer = !Prefix(prefix()).has_radmin() && verify_installer().is_err();
    let runtime_size = if need_runtime { LOCK.appimage.size } else { 0 };
    let total = runtime_size + if need_installer { LOCK.installer.size } else { 0 };
    fs::create_dir_all(data_dir())?;
    if need_runtime {
        if check_space(&data_dir()).is_err() {
            // This version of the app cannot use them, and they take half of it.
            remove_others(&user_runtimes(), LOCK.version);
        }
        check_space(&data_dir())?;
        install_runtime(&|done| progress(done, total))?;
        remove_outdated();
    }
    if need_installer {
        fs::create_dir_all(upstream_dir())?;
        fetch(&LOCK.installer, &installer(), &|done| progress(runtime_size + done, total))?;
    }
    Ok(())
}

fn install_runtime(progress: &dyn Fn(u64)) -> Result<()> {
    let dest = user_runtime();
    let parent = dest.parent().context("runtime directory")?;
    fs::create_dir_all(parent)?;
    // Left by an install that was cut short.
    for entry in fs::read_dir(parent)?.flatten() {
        if entry.file_name().as_bytes().starts_with(b".staging-") {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
    // Versions up to 0.1.5 ran this file; now it is only the way to the runtime.
    let ours = data_dir().join(LOCK.appimage.file_name());
    match local_copy(&LOCK.appimage) {
        Some(found) => {
            progress(LOCK.appimage.size);
            replace(&dest, |to| build(&found, to))?;
        }
        None => {
            fetch(&LOCK.appimage, &ours, progress)?;
            replace(&dest, |to| build(&ours, to))?;
        }
    }
    let _ = fs::remove_file(&ours);
    Ok(())
}

/// Builds next to `dest` and swaps it in, so a failure leaves the old one.
fn replace(dest: &Path, make: impl Fn(&Path) -> Result<()>) -> Result<()> {
    let fresh = dest.with_file_name(format!(".staging-new-{}", std::process::id()));
    make(&fresh)?;
    let _ = fs::remove_dir_all(dest);
    fs::rename(&fresh, dest)?;
    Ok(())
}

fn check_space(dir: &Path) -> Result<()> {
    let path = std::ffi::CString::new(dir.as_os_str().as_bytes())?;
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(path.as_ptr(), &mut s) } == 0 {
        let free = s.f_bavail as u64 * s.f_frsize as u64;
        if free < SPACE_NEEDED {
            bail!("{} has {} MB free and needs {} MB", dir.display(), free >> 20, SPACE_NEEDED >> 20);
        }
    }
    Ok(())
}

/// A copy of a pinned file the user already has, to skip the download.
fn local_copy(pin: &Pin) -> Option<PathBuf> {
    let home = crate::home();
    [data_dir(), home.join("Downloads"), home.join("Applications"), home.join("Transferências")]
        .into_iter()
        .map(|d| d.join(pin.file_name()))
        .find(|p| check(p, pin.sha256).is_ok())
}

fn fetch(pin: &Pin, dest: &Path, progress: &dyn Fn(u64)) -> Result<()> {
    let part = dest.with_extension("part");
    let result = download(pin.url, &part, progress)
        .and_then(|()| check(&part, pin.sha256))
        .and_then(|()| Ok(fs::rename(&part, dest)?))
        .map_err(|e| anyhow!("{}: {e:#}", pin.file_name()));
    if result.is_err() {
        let _ = fs::remove_file(&part);
    }
    result
}

/// Downloads `url` to `dest`. A stalled connection fails instead of hanging.
fn download(url: &str, dest: &Path, progress: &dyn Fn(u64)) -> Result<()> {
    let resp = ureq::AgentBuilder::new()
        .timeout_connect(std::time::Duration::from_secs(15))
        .timeout_read(std::time::Duration::from_secs(30))
        .build()
        .get(url)
        .call()?;
    let mut reader = resp.into_reader();
    let mut out = fs::File::create(dest)?;
    let mut buf = vec![0u8; 1 << 16];
    let mut done = 0u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            return Ok(());
        }
        out.write_all(&buf[..n])?;
        done += n as u64;
        progress(done);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_lock_pins_everything() {
        let sha = |s: &str| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit());
        assert!(sha(LOCK.appimage.sha256) && sha(LOCK.installer.sha256) && sha(LOCK.tree));
        assert!(LOCK.appimage.url.contains(LOCK.version));
        assert!([&LOCK.appimage, &LOCK.installer].iter().all(|p| p.url.starts_with("https://") && p.size > 0));
        // Everything the host starts or copies is on the per-start list.
        for needed in ["components/tap_bridge", "components/rvpn_launcher.exe", "wine/bin/wineserver"] {
            assert!(LOCK.files.iter().any(|(s, p)| *p == needed && sha(s)), "{needed}");
        }
    }

    #[test]
    fn only_runtimes_of_other_versions_are_removed() {
        let root = std::env::temp_dir().join(format!("linmin-runtimes-{}", std::process::id()));
        let elsewhere = root.join("elsewhere");
        let dir = root.join("runtime");
        for kept in [&elsewhere, &dir.join("1.1.3"), &dir.join(".staging-7"), &dir.join("notes")] {
            fs::create_dir_all(kept).unwrap();
            fs::write(kept.join("file"), "").unwrap();
        }
        fs::create_dir_all(dir.join("1.1.0/wine")).unwrap();
        fs::create_dir_all(dir.join("1.1.30")).unwrap();
        fs::write(dir.join("1.0"), "a file").unwrap();
        std::os::unix::fs::symlink(&elsewhere, dir.join("1.0.9")).unwrap();
        assert_eq!(other_versions(&dir, "1.1.3").len(), 2);
        remove_others(&dir, "1.1.3");
        let mut left: Vec<_> = fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name()).collect();
        left.sort();
        assert_eq!(left, [".staging-7", "1.0", "1.0.9", "1.1.3", "notes"]);
        assert!(elsewhere.join("file").exists() && dir.join("1.1.3/file").exists());
        assert!(other_versions(&root.join("nothing here"), "1.1.3").is_empty());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn the_tree_digest_sees_content_names_modes_and_links() {
        let root = std::env::temp_dir().join(format!("linmin-tree-{}", std::process::id()));
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::write(root.join("sub/a"), "one").unwrap();
        std::os::unix::fs::symlink("sub/a", root.join("link")).unwrap();
        let mut seen = vec![tree_digest(&root).unwrap()];
        assert_eq!(tree_digest(&root).unwrap(), seen[0]);
        let mut changed = |what: &str| {
            let digest = tree_digest(&root).unwrap();
            assert!(!seen.contains(&digest), "{what} went unnoticed");
            seen.push(digest);
        };
        fs::write(root.join("sub/a"), "two").unwrap();
        changed("content");
        fs::set_permissions(root.join("sub/a"), fs::Permissions::from_mode(0o755)).unwrap();
        changed("mode");
        fs::rename(root.join("sub/a"), root.join("sub/b")).unwrap();
        changed("name");
        fs::remove_file(root.join("link")).unwrap();
        std::os::unix::fs::symlink("sub/b", root.join("link")).unwrap();
        changed("link target");
        fs::remove_dir_all(&root).unwrap();
    }
}
