//! Installs the daemon on a system where no package did.
//!
//! The files are the ones the packages ship, built into the binary, with their
//! paths moved to `/usr/local`. One run as root puts all of them in place, so the
//! app needs a single administrator prompt and no shell.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use crate::run::{exists, run};

const PACKAGED_DIR: &str = "/usr/lib/linmin-vpn";
const LOCAL_DIR: &str = "/usr/local/libexec/linmin-vpn";
const UNIT: &str = "linmin-vpnd.service";

/// (where it goes, content). `{share}` is `/usr/share`, the only place older
/// polkits read, or `/usr/local/share` where that is read-only (image-based
/// systems).
const FILES: [(&str, &str); 6] = [
    ("/etc/systemd/system/linmin-vpnd.service", include_str!("../../../data/systemd/linmin-vpnd.service")),
    (
        "/usr/local/share/dbus-1/system-services/io.github.lincastr.LinminVpn1.service",
        include_str!("../../../data/dbus/io.github.lincastr.LinminVpn1.service"),
    ),
    (
        "/etc/dbus-1/system.d/io.github.lincastr.LinminVpn1.conf",
        include_str!("../../../data/dbus/io.github.lincastr.LinminVpn1.conf"),
    ),
    (
        "{share}/polkit-1/actions/io.github.lincastr.linmin-vpn.policy",
        include_str!("../../../data/polkit/io.github.lincastr.linmin-vpn.policy"),
    ),
    ("/etc/polkit-1/rules.d/50-linmin-vpn.rules", include_str!("../../../data/polkit/50-linmin-vpn.rules")),
    ("/etc/NetworkManager/conf.d/90-linmin-vpn.conf", include_str!("../../../data/networkmanager/90-linmin-vpn.conf")),
];
/// Only read by polkit 0.105, and only wanted where that is what runs.
const PKLA: (&str, &str) = (
    "/etc/polkit-1/localauthority/50-local.d/linmin-vpn.pkla",
    include_str!("../../../data/polkit/linmin-vpn.pkla"),
);

/// The shell helper of versions up to 0.1.5, replaced by this daemon.
const OLD_HELPER: &str = "/usr/local/libexec/linmin-vpn/radmin-net";

struct Layout {
    /// `/` in production.
    root: PathBuf,
    share: &'static str,
}

impl Layout {
    fn system() -> Self {
        Self { root: "/".into(), share: if read_only(c"/usr/share") { "/usr/local/share" } else { "/usr/share" } }
    }

    fn path(&self, template: &str) -> PathBuf {
        self.root.join(template.replace("{share}", self.share).trim_start_matches('/'))
    }

    fn files(&self) -> Vec<(PathBuf, String)> {
        let pkla = self.path("/etc/polkit-1/localauthority").is_dir().then_some(PKLA);
        FILES
            .into_iter()
            .chain(pkla)
            .map(|(path, text)| (self.path(path), text.replace(PACKAGED_DIR, LOCAL_DIR)))
            .collect()
    }

    /// Whether [`install`] or an older version put a program here.
    fn installed(&self) -> bool {
        ["linmin-vpnd", "radmin-net"].iter().any(|file| self.path(LOCAL_DIR).join(file).exists())
    }

    fn write(&self, binary: &Path) -> Result<()> {
        put(&self.path(LOCAL_DIR).join("linmin-vpnd"), &fs::read(binary)?, 0o755)?;
        for (path, text) in self.files() {
            put(&path, text.as_bytes(), 0o644)?;
        }
        let _ = fs::remove_file(self.path(OLD_HELPER));
        Ok(())
    }

    /// `packaged`: what is in `/usr/share` belongs to a package now.
    fn remove(&self, packaged: bool) {
        // Both places for `{share}`: the system may have changed since.
        let shares = ["/usr/local/share", "/usr/share"];
        for share in &shares[..if packaged { 1 } else { 2 }] {
            for (path, _) in FILES.iter().chain([&PKLA]) {
                let _ = fs::remove_file(self.root.join(path.replace("{share}", share).trim_start_matches('/')));
            }
        }
        for file in ["linmin-vpnd", "radmin-net"] {
            let _ = fs::remove_file(self.path(LOCAL_DIR).join(file));
        }
        let _ = fs::remove_dir(self.path(LOCAL_DIR));
    }
}

fn read_only(path: &std::ffi::CStr) -> bool {
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    unsafe { libc::statvfs(path.as_ptr(), &mut s) == 0 && s.f_flag & libc::ST_RDONLY != 0 }
}

/// Writes next to the target and renames, so a running daemon keeps its binary
/// and nobody ever sees half a file.
fn put(path: &Path, content: &[u8], mode: u32) -> Result<()> {
    let at = || path.display().to_string();
    let dir = path.parent().with_context(at)?;
    fs::create_dir_all(dir).with_context(at)?;
    let fresh = path.with_extension("linmin-new");
    fs::write(&fresh, content).with_context(at)?;
    fs::set_permissions(&fresh, fs::Permissions::from_mode(mode)).with_context(at)?;
    fs::rename(&fresh, path).with_context(at)
}

fn packaged() -> bool {
    Path::new(PACKAGED_DIR).join("linmin-vpnd").exists()
}

fn need_root() -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        bail!("run this as root, for example with pkexec or sudo");
    }
    Ok(())
}

pub fn install() -> Result<()> {
    need_root()?;
    if packaged() {
        bail!("a package already installed it in {PACKAGED_DIR}");
    }
    // The umask of whoever called must not decide who can read these files.
    unsafe { libc::umask(0o022) };
    let layout = Layout::system();
    layout.write(Path::new("/proc/self/exe"))?;
    if exists("restorecon") {
        optional("restorecon", &["-R", LOCAL_DIR]);
    }
    reload();
    if Path::new("/run/systemd/system").is_dir() {
        // An older version that is still running makes way for this one.
        optional("systemctl", &["stop", UNIT]);
    }
    Ok(())
}

/// Removes what [`install`] and older versions put on the system, and nothing
/// that a package owns: packages run this too, so that no old copy shadows them.
pub fn uninstall() -> Result<()> {
    need_root()?;
    let (layout, packaged) = (Layout::system(), packaged());
    // Without a copy of ours, what is in /etc is the administrator's.
    if packaged && !layout.installed() {
        reload();
        return Ok(());
    }
    if exists("systemctl") {
        optional("systemctl", &["stop", UNIT]);
    }
    layout.remove(packaged);
    reload();
    Ok(())
}

/// Tells the running system about the change. A missing service is fine: it
/// reads its files when it starts.
fn reload() {
    if Path::new("/run/systemd/system").is_dir() {
        optional("systemctl", &["daemon-reload"]);
    }
    let reload_bus = || -> zbus::Result<()> {
        zbus::blocking::fdo::DBusProxy::new(&zbus::blocking::Connection::system()?)?.reload_config()?;
        Ok(())
    };
    if let Err(e) = reload_bus() {
        eprintln!("linmin-vpnd: reload the system bus: {e}");
    }
    if exists("nmcli") {
        optional("nmcli", &["general", "reload", "conf"]);
    }
}

fn optional(program: &str, args: &[&str]) {
    if let Err(e) = run(program, args) {
        eprintln!("linmin-vpnd: {e:#}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_and_uninstall_leave_nothing_behind() {
        let root = std::env::temp_dir().join(format!("linmin-install-{}", std::process::id()));
        fs::create_dir_all(root.join("etc/polkit-1/localauthority")).unwrap();
        fs::create_dir_all(root.join("usr/local/libexec/linmin-vpn")).unwrap();
        fs::write(root.join(&OLD_HELPER[1..]), "old").unwrap();
        for share in ["/usr/share", "/usr/local/share"] {
            let layout = Layout { root: root.clone(), share };
            assert_eq!(layout.installed(), share == "/usr/share", "the old helper counts, once");
            layout.write(Path::new("/proc/self/exe")).unwrap();
            assert!(!root.join(&OLD_HELPER[1..]).exists());
            let files = layout.files();
            assert_eq!(files.len(), 7);
            for (path, text) in files {
                let written = fs::read_to_string(&path).unwrap();
                assert_eq!(written, text);
                assert!(!written.contains(PACKAGED_DIR), "{}", path.display());
                assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o644);
            }
            assert!(layout.installed());
            layout.remove(true);
            assert!(!layout.installed());
            assert_eq!(count_files(&root), if share == "/usr/share" { 1 } else { 0 });
            layout.remove(false);
            assert_eq!(count_files(&root), 0);
        }
        fs::remove_dir_all(&root).unwrap();
    }

    fn count_files(dir: &Path) -> usize {
        fs::read_dir(dir)
            .unwrap()
            .flatten()
            .map(|e| if e.path().is_dir() { count_files(&e.path()) } else { 1 })
            .sum()
    }
}
