//! Puts the service where launchd finds it. One run as root, like on Linux.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use anyhow::{Context, Result, bail};

const LABEL: &str = "system/io.github.lincastr.linmin-vpnd";
const PROGRAM: &str = "/Library/PrivilegedHelperTools/io.github.lincastr.linmin-vpnd";
const PLIST: &str = "/Library/LaunchDaemons/io.github.lincastr.linmin-vpnd.plist";
const PLIST_TEXT: &str = include_str!("../../../../data/macos/io.github.lincastr.linmin-vpnd.plist");

fn need_root() -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        bail!("run this as root, for example with sudo");
    }
    Ok(())
}

/// Writes next to the target and renames: macOS kills a program whose file changes
/// under it, and nobody ever sees half a file.
fn put(path: &Path, content: &[u8], mode: u32) -> Result<()> {
    let at = || path.display().to_string();
    fs::create_dir_all(path.parent().with_context(at)?).with_context(at)?;
    let fresh = path.with_extension("linmin-new");
    fs::write(&fresh, content).with_context(at)?;
    fs::set_permissions(&fresh, fs::Permissions::from_mode(mode)).with_context(at)?;
    fs::rename(&fresh, path).with_context(at)
}

fn launchctl(args: &[&str]) -> Result<()> {
    let out = Command::new("/bin/launchctl").args(args).stdin(Stdio::null()).output().context("launchctl")?;
    if !out.status.success() {
        bail!("launchctl {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(())
}

pub fn install() -> Result<()> {
    need_root()?;
    unsafe { libc::umask(0o022) };
    let own = fs::read(std::env::current_exe()?).context("read this program")?;
    put(Path::new(PROGRAM), &own, 0o755)?;
    put(Path::new(PLIST), PLIST_TEXT.as_bytes(), 0o644)?;
    // An older version makes way. It leaves in its own time, and until then
    // launchd refuses the new one.
    let _ = launchctl(&["bootout", LABEL]);
    let mut result = Ok(());
    for _ in 0..20 {
        result = launchctl(&["bootstrap", "system", PLIST]);
        if result.is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    result
}

pub fn uninstall() -> Result<()> {
    need_root()?;
    let _ = launchctl(&["bootout", LABEL]);
    for path in [PLIST, PROGRAM] {
        match fs::remove_file(path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e).context(path),
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_service_file_names_what_is_installed() {
        assert!(PLIST_TEXT.contains(&format!("<string>{PROGRAM}</string>")));
        assert!(PLIST_TEXT.contains(&format!("<string>{}</string>", LABEL.strip_prefix("system/").unwrap())));
        assert!(PLIST_TEXT.contains(&format!("<string>{}</string>", linmin_ipc::HELPER_SOCKET)));
    }
}
