//! In-app update checker and self-updater via GitHub Releases, for copies that
//! no package manager looks after and for our own `.deb` and `.rpm`, which come
//! from no repository. The system's package manager installs those.
//!
//! A release has the three programs in one archive. Versions up to 0.1.5 were a
//! single file and update themselves with that file alone;
//! [`complete_install`] then fetches the other two.

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};
use serde::Deserialize;

use crate::desktop::ICON_PNG;

pub const CURRENT_VERSION: &str = concat!("v", env!("CARGO_PKG_VERSION"));
pub const GITHUB_REPO: &str = "LinCastr/linmin-vpn";
/// Unpacks to `linmin-vpn/bin/linmin-vpn` and `linmin-vpn/lib/linmin-vpn/…`.
#[cfg(target_arch = "aarch64")]
const ASSET_NAME: &str = "linmin-vpn-aarch64.tar.gz";
#[cfg(target_arch = "aarch64")]
const CHECKSUM_NAME: &str = "linmin-vpn-aarch64.tar.gz.sha256";
#[cfg(not(target_arch = "aarch64"))]
const ASSET_NAME: &str = "linmin-vpn-x86_64.tar.gz";
#[cfg(not(target_arch = "aarch64"))]
const CHECKSUM_NAME: &str = "linmin-vpn-x86_64.tar.gz.sha256";
/// Every file of a release, among them the packages.
const SUMS_NAME: &str = "SHA256SUMS";
const COMPANIONS: [&str; 2] = ["linmin-supervisor", "linmin-vpnd"];

#[derive(Deserialize, Debug)]
struct ReleaseAsset {
    name: String,
}

#[derive(Deserialize, Debug)]
struct ReleaseInfo {
    tag_name: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    assets: Vec<ReleaseAsset>,
}

/// Parses "v0.1.2" or "0.1.2" into (major, minor, patch).
fn parse_version(v: &str) -> Option<(u32, u32, u32)> {
    let s = v.trim().strip_prefix('v').unwrap_or(v.trim());
    let mut parts = s.split('.');
    let maj = parts.next()?.parse().ok()?;
    let min = parts.next()?.parse().ok()?;
    let patch = parts.next().unwrap_or("0").parse().ok()?;
    Some((maj, min, patch))
}

pub fn is_newer(remote: &str, current: &str) -> bool {
    match (parse_version(remote), parse_version(current)) {
        (Some(r), Some(c)) => r > c,
        _ => false,
    }
}

/// Picks the highest semver published release that includes both the Linux
/// archive and its `.sha256` checksum.
fn pick_latest_release(releases: &[ReleaseInfo]) -> Option<String> {
    releases
        .iter()
        .filter(|r| !r.draft && !r.prerelease)
        .filter(|r| {
            r.assets.iter().any(|a| a.name == ASSET_NAME)
                && r.assets.iter().any(|a| a.name == CHECKSUM_NAME)
        })
        .filter_map(|r| Some((parse_version(&r.tag_name)?, r.tag_name.as_str())))
        .max_by_key(|(ver, _)| *ver)
        .map(|(_, tag)| tag.to_string())
}

/// Resolves the highest available published release tag on GitHub.
pub fn latest_release_tag() -> Result<Option<String>> {
    let ua = format!("linmin-vpn/{}", env!("CARGO_PKG_VERSION"));
    let list_url = format!("https://api.github.com/repos/{GITHUB_REPO}/releases?per_page=30");
    let resp = ureq::get(&list_url)
        .set("User-Agent", &ua)
        .timeout(std::time::Duration::from_secs(5))
        .call();
    if let Ok(resp) = resp
        && let Ok(releases) = serde_json::from_reader::<_, Vec<ReleaseInfo>>(resp.into_reader())
            && let Some(best) = pick_latest_release(&releases) {
                return Ok(Some(best));
            }

    // Fallback to /releases/latest if the list endpoint was unavailable.
    let latest_url = format!("https://api.github.com/repos/{GITHUB_REPO}/releases/latest");
    let resp = ureq::get(&latest_url)
        .set("User-Agent", &ua)
        .timeout(std::time::Duration::from_secs(5))
        .call()?;
    let info: ReleaseInfo = serde_json::from_reader(resp.into_reader())?;
    Ok(Some(info.tag_name))
}

/// Our own packages. What a distribution or the AUR installed is theirs to update.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Package {
    Deb,
    Rpm,
}

impl Package {
    /// The one that put this program here.
    fn of_this() -> Option<Self> {
        static FOUND: std::sync::OnceLock<Option<Package>> = std::sync::OnceLock::new();
        *FOUND.get_or_init(|| {
            let exe = crate::setup::exe_path().ok()?;
            let owns = |tool: &str, query: &str| {
                let answer = Command::new(tool).arg(query).arg(&exe).stdin(Stdio::null()).output();
                answer.is_ok_and(|out| out.status.success())
            };
            let has = |tool: &str| Path::new("/usr/bin").join(tool).exists();
            // An image-based system installs packages its own way.
            if Path::new("/run/ostree-booted").exists() {
                None
            } else if has("apt-get") && owns("dpkg", "-S") {
                Some(Self::Deb)
            } else if has("dnf") && owns("rpm", "-qf") {
                Some(Self::Rpm)
            } else {
                None
            }
        })
    }

    fn installer(self) -> &'static str {
        match self {
            Self::Deb => "/usr/bin/apt-get",
            Self::Rpm => "/usr/bin/dnf",
        }
    }

    /// Its checksum and name in the list of a release.
    fn find(self, sums: &str) -> Option<(String, String)> {
        let end = match self {
            Self::Deb if cfg!(target_arch = "aarch64") => "_arm64.deb",
            Self::Rpm if cfg!(target_arch = "aarch64") => ".aarch64.rpm",
            Self::Deb => "_amd64.deb",
            Self::Rpm => ".x86_64.rpm",
        };
        sums.lines().find_map(|line| {
            let (sum, name) = line.split_once(char::is_whitespace)?;
            let name = name.trim_start_matches([' ', '*']);
            // It becomes a path: a plain file name only.
            let plain = match self {
                Self::Deb => name.starts_with("linmin-vpn_"),
                Self::Rpm => name.starts_with("linmin-vpn-") && !name.starts_with("linmin-vpn-headless-"),
            } && !name.contains('/');
            (plain && name.ends_with(end)).then(|| (sum.to_lowercase(), name.to_string()))
        })
    }
}

/// Whether this copy knows how to update itself.
fn supported() -> bool {
    cfg!(any(target_arch = "x86_64", target_arch = "aarch64"))
        && (replaceable() || Package::of_this().is_some())
}

/// Whether this copy may replace its own files. One that a package installed may not.
fn replaceable() -> bool {
    // The releases have programs for Linux only.
    if !cfg!(target_os = "linux") {
        return false;
    }
    let Ok(exe) = crate::setup::exe_path() else { return false };
    let Some(dir) = exe.parent().and_then(|d| std::ffi::CString::new(d.as_os_str().as_encoded_bytes()).ok()) else {
        return false;
    };
    unsafe { libc::access(dir.as_ptr(), libc::W_OK) == 0 }
}

/// Checks the latest GitHub release. Returns Some(latest_tag) if newer than current.
pub fn check_for_update() -> Result<Option<String>> {
    if !supported() {
        return Ok(None);
    }
    Ok(latest_release_tag()?.filter(|latest| is_newer(latest, CURRENT_VERSION)))
}

/// Downloads the latest release and replaces this copy with it.
pub fn apply_update(progress: impl Fn(f32)) -> Result<String> {
    // Always resolve the highest available release at update time so the app
    // jumps straight to the latest version instead of stepping version-by-version.
    let tag = latest_release_tag()?.context("no release found")?;
    let exe = crate::setup::exe_path()?;
    if !replaceable() && let Some(package) = Package::of_this() {
        update_package(&tag, package, &progress)?;
        return Ok(tag);
    }
    install(&tag, &exe, true, &progress)?;
    // Also update ~/.local/bin/linmin-vpn if it exists and differs from exe
    let user_bin = crate::home().join(".local/bin/linmin-vpn");
    if user_bin.exists() && user_bin != exe && !user_bin.is_symlink() {
        install(&tag, &user_bin, true, &|_| {})?;
    }
    Ok(tag)
}

/// Downloads our package and has the system install it. Asks for the password.
fn update_package(tag: &str, package: Package, progress: &impl Fn(f32)) -> Result<()> {
    let cache = std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| crate::home().join(".cache"));
    let work = cache.join("linmin-vpn/update");
    let _ = fs::remove_dir_all(&work);
    fs::create_dir_all(&work).with_context(|| work.display().to_string())?;
    let (sum, name) = package.find(&text(tag, SUMS_NAME)?).context("the release has no package for this system")?;
    let file = download(tag, &name, &sum, &work, progress)?;
    let tool = package.installer();
    let out = Command::new("pkexec").args([tool, "install", "-y"]).arg(&file).stdin(Stdio::null()).output().context("pkexec")?;
    let error = String::from_utf8_lossy(&out.stderr);
    if out.status.code() == Some(126) {
        bail!(crate::tr!("cancelled", "cancelado", "cancelado", "отменено", "annulé", "abgebrochen"));
    }
    if error.contains("authentication agent") {
        let file = file.display();
        bail!(crate::tr!(
            "this session has no polkit agent to ask for the password; run `sudo {tool} install {file}`",
            "esta sessão não tem um agente do polkit para pedir a senha; rode `sudo {tool} install {file}`",
            "esta sesión no tiene un agente de polkit que pida la contraseña; ejecuta `sudo {tool} install {file}`",
            "в этом сеансе нет агента polkit для запроса пароля; выполните `sudo {tool} install {file}`",
            "cette session n'a pas d'agent polkit pour demander le mot de passe ; exécutez `sudo {tool} install {file}`",
            "diese Sitzung hat keinen Polkit-Agenten, der nach dem Passwort fragt; führe `sudo {tool} install {file}` aus"
        ));
    }
    if !out.status.success() {
        bail!("{tool}: {}", error.trim().lines().next_back().unwrap_or_default());
    }
    let _ = fs::remove_dir_all(&work);
    Ok(())
}

/// Fetches this version's other programs when only this one is here.
pub fn complete_install() -> Result<()> {
    if COMPANIONS.iter().all(|name| linmin_ipc::find_component(name).is_some()) || !replaceable() {
        return Ok(());
    }
    install(CURRENT_VERSION, &crate::setup::exe_path()?, false, &|_| {})
}

/// Where the companions of `exe` go: the places `find_component` looks in.
fn companions_dir(exe: &Path) -> PathBuf {
    let dir = exe.parent().unwrap_or_else(|| Path::new("."));
    match dir.parent() {
        Some(prefix) if dir.ends_with("bin") => prefix.join("lib/linmin-vpn"),
        _ => dir.to_path_buf(),
    }
}

fn install(tag: &str, exe: &Path, with_app: bool, progress: &impl Fn(f32)) -> Result<()> {
    let lib = companions_dir(exe);
    fs::create_dir_all(&lib).with_context(|| lib.display().to_string())?;
    // On the same file system as the targets, so that moving is atomic.
    let work = lib.join(format!(".update.{}", std::process::id()));
    let _ = fs::remove_dir_all(&work);
    fs::create_dir(&work).with_context(|| work.display().to_string())?;
    let result = text(tag, CHECKSUM_NAME)
        .and_then(|sum| download(tag, ASSET_NAME, sum.split_whitespace().next().unwrap_or_default(), &work, progress))
        .and_then(|archive| place(&archive, &work, exe, &lib, with_app));
    let _ = fs::remove_dir_all(&work);
    result
}

/// Unpacks the archive and moves its programs into place, this one last: it is
/// what the user sees as "updated".
fn place(archive: &Path, work: &Path, exe: &Path, lib: &Path, with_app: bool) -> Result<()> {
    let out = Command::new("tar")
        .args(["--extract", "--gzip", "--no-same-owner", "--strip-components=1", "--file"])
        .arg(archive)
        .arg("--directory")
        .arg(work)
        .args(["linmin-vpn/bin", "linmin-vpn/lib"])
        .stdin(Stdio::null())
        .output()
        .context("tar")?;
    if !out.status.success() {
        bail!("unpack the release: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    let mut moves: Vec<(PathBuf, PathBuf)> =
        COMPANIONS.iter().map(|name| (work.join("lib/linmin-vpn").join(name), lib.join(name))).collect();
    if with_app {
        moves.push((work.join("bin/linmin-vpn"), exe.to_path_buf()));
    }
    // All or nothing, as far as a missing file goes.
    for (from, _) in &moves {
        fs::set_permissions(from, fs::Permissions::from_mode(0o755))
            .with_context(|| format!("the release lacks {}", from.display()))?;
    }
    for (from, to) in &moves {
        fs::rename(from, to)
            .or_else(|_| {
                // `bin` may be on another file system than `lib`.
                let near = to.with_extension("new");
                fs::copy(from, &near).and_then(|_| fs::rename(&near, to))
            })
            .with_context(|| format!("replace {}", to.display()))?;
    }
    Ok(())
}

/// The icon that `install.sh` put into the user's theme. Updating replaces only
/// the programs, and an update runs the code of the version it replaces, so each
/// version brings the icon up to date itself when it starts. Launchers and the
/// tray look the icon up by name and would show the old one otherwise.
pub fn refresh_icon() {
    if !replaceable() {
        return;
    }
    let data = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| crate::home().join(".local/share"));
    let theme = data.join("icons/hicolor");
    match replace_icon(&theme) {
        // Not everyone has the tool, and the icon works without its cache.
        Ok(true) => {
            let _ = Command::new("gtk-update-icon-cache").arg("-q").arg(&theme)
                .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status();
        }
        Ok(false) => {}
        Err(e) => eprintln!("linmin-vpn: could not update the icon: {e}"),
    }
}

/// Whether the icon in `theme` was another one. Adds none where there is none.
fn replace_icon(theme: &Path) -> std::io::Result<bool> {
    let icon = theme.join("256x256/apps/linmin-vpn.png");
    match fs::read(&icon) {
        Ok(old) if old != ICON_PNG => {}
        Ok(_) => return Ok(false),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    }
    let near = icon.with_extension("new");
    fs::write(&near, ICON_PNG)?;
    fs::rename(&near, &icon)?;
    Ok(true)
}

/// A file of a release. No overall deadline, but a stalled connection fails
/// instead of hanging.
fn get(tag: &str, name: &str) -> Result<ureq::Response> {
    let url = format!("https://github.com/{GITHUB_REPO}/releases/download/{tag}/{name}");
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(std::time::Duration::from_secs(15))
        .timeout_read(std::time::Duration::from_secs(30))
        .user_agent(concat!("linmin-vpn/", env!("CARGO_PKG_VERSION")))
        .build();
    agent.get(&url).call().with_context(|| format!("download {name}"))
}

/// A small one, whole.
fn text(tag: &str, name: &str) -> Result<String> {
    let mut text = String::new();
    get(tag, name)?.into_reader().take(16 * 1024).read_to_string(&mut text)?;
    Ok(text)
}

fn download(tag: &str, name: &str, sum: &str, work: &Path, progress: &impl Fn(f32)) -> Result<PathBuf> {
    // The checksum is required: never install a binary we could not verify.
    let expected = sum.to_lowercase();
    if expected.len() != 64 {
        bail!("invalid checksum file");
    }
    let resp = get(tag, name)?;
    let total = resp.header("Content-Length").and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
    let mut reader = resp.into_reader();
    let archive = work.join(name);
    let mut out = fs::File::create(&archive)?;
    let mut buf = vec![0u8; 64 * 1024];
    let mut done = 0u64;
    let mut hasher = Sha256::new();
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        out.write_all(&buf[..n])?;
        hasher.update(&buf[..n]);
        done += n as u64;
        if total > 0 {
            progress(done as f32 / total as f32);
        }
    }
    out.flush()?;
    if total > 0 && done != total {
        bail!("download interrupted ({done} of {total} bytes)");
    }
    let actual = format!("{:x}", hasher.finalize());
    if actual != expected {
        bail!("checksum mismatch: expected {expected}, got {actual}");
    }
    Ok(archive)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_comparison() {
        assert!(is_newer("v0.1.2", "v0.1.1"));
        assert!(is_newer("v0.2.0", "v0.1.9"));
        assert!(is_newer("v1.0.0", "v0.9.9"));
        assert!(!is_newer("v0.1.0", "v0.1.1"));
        assert!(!is_newer("v0.1.1", "v0.1.1"));
    }

    #[test]
    fn finds_the_package_among_the_checksums() {
        let sums = "00  linmin-vpn-headless_0.4.0_arm64.deb\n\
                    11  linmin-vpn-headless_0.4.0_amd64.deb\n\
                    AA  linmin-vpn-0.4.0-1.fc43.x86_64.rpm\n\
                    bb  linmin-vpn-x86_64.tar.gz\n\
                    cc *linmin-vpn_0.4.0_amd64.deb\n\
                    dd  linmin-vpn-0.4.0-1.fc43.aarch64.rpm\n\
                    ee *linmin-vpn_0.4.0_arm64.deb\n";
        let (rpm, deb) = if cfg!(target_arch = "aarch64") {
            (("dd", "linmin-vpn-0.4.0-1.fc43.aarch64.rpm"), ("ee", "linmin-vpn_0.4.0_arm64.deb"))
        } else {
            (("aa", "linmin-vpn-0.4.0-1.fc43.x86_64.rpm"), ("cc", "linmin-vpn_0.4.0_amd64.deb"))
        };
        assert_eq!(Package::Rpm.find(sums), Some((rpm.0.into(), rpm.1.into())));
        assert_eq!(Package::Deb.find(sums), Some((deb.0.into(), deb.1.into())));
        assert_eq!(Package::Deb.find("cc  linmin-vpn_../x_amd64.deb\ndd  linmin-vpn_../x_arm64.deb"), None);
    }

    #[test]
    fn picks_highest_published_release_with_assets() {
        let mk = |tag: &str, draft: bool, pre: bool, ok_assets: bool| ReleaseInfo {
            tag_name: tag.into(),
            draft,
            prerelease: pre,
            assets: if ok_assets {
                vec![
                    ReleaseAsset { name: ASSET_NAME.into() },
                    ReleaseAsset { name: CHECKSUM_NAME.into() },
                ]
            } else {
                vec![ReleaseAsset { name: ASSET_NAME.into() }]
            },
        };
        let list = vec![
            mk("v0.1.2", false, false, true),
            mk("v0.1.5", false, false, true),
            mk("v0.1.3", false, false, true),
            mk("v0.2.0", true, false, true),  // draft ignored
            mk("v0.2.1", false, true, true),  // prerelease ignored
            mk("v0.1.9", false, false, false), // missing checksum ignored
        ];
        assert_eq!(pick_latest_release(&list).as_deref(), Some("v0.1.5"));
    }

    #[test]
    fn a_release_lands_next_to_the_app_in_either_layout() {
        let root = std::env::temp_dir().join(format!("linmin-update-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let tree = root.join("tree/linmin-vpn");
        for (path, text) in [
            ("bin/linmin-vpn", "app"),
            ("lib/linmin-vpn/linmin-supervisor", "supervisor"),
            ("lib/linmin-vpn/linmin-vpnd", "vpnd"),
        ] {
            fs::create_dir_all(tree.join(path).parent().unwrap()).unwrap();
            fs::write(tree.join(path), text).unwrap();
        }
        let archive = root.join("release.tar.gz");
        let packed = Command::new("tar").arg("-czf").arg(&archive).arg("-C").arg(root.join("tree")).arg("linmin-vpn").status();
        assert!(packed.unwrap().success());

        for (exe, lib) in [("a/bin/linmin-vpn", "a/lib/linmin-vpn"), ("b/linmin-vpn", "b")] {
            let (exe, lib) = (root.join(exe), root.join(lib));
            fs::create_dir_all(exe.parent().unwrap()).unwrap();
            fs::write(&exe, "old").unwrap();
            assert_eq!(companions_dir(&exe), lib);
            let work = lib.join("work");
            fs::create_dir_all(&work).unwrap();
            place(&archive, &work, &exe, &lib, false).unwrap();
            assert_eq!(fs::read_to_string(&exe).unwrap(), "old");
            place(&archive, &work, &exe, &lib, true).unwrap();
            assert_eq!(fs::read_to_string(&exe).unwrap(), "app");
            assert_eq!(fs::read_to_string(lib.join("linmin-vpnd")).unwrap(), "vpnd");
            assert_eq!(fs::metadata(&exe).unwrap().permissions().mode() & 0o777, 0o755);
        }
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn an_old_icon_is_replaced_and_a_missing_one_is_not_added() {
        let theme = std::env::temp_dir().join(format!("linmin-icon-{}", std::process::id()));
        let _ = fs::remove_dir_all(&theme);
        let apps = theme.join("256x256/apps");
        let icon = apps.join("linmin-vpn.png");
        fs::create_dir_all(&apps).unwrap();
        assert!(!replace_icon(&theme).unwrap());
        assert!(!icon.exists());
        fs::write(&icon, "old").unwrap();
        assert!(replace_icon(&theme).unwrap());
        assert_eq!(fs::read(&icon).unwrap(), ICON_PNG);
        assert!(!replace_icon(&theme).unwrap());
        assert_eq!(fs::read_dir(&apps).unwrap().count(), 1);
        fs::remove_dir_all(&theme).unwrap();
    }
}
