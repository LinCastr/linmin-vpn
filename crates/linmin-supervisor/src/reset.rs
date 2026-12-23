//! Starting over with a fresh Wine prefix, and going back.
//!
//! The prefix holds the Radmin installation and this machine's identity. A reset
//! moves it aside, and the next start makes a new one. The old one stays until
//! another reset replaces it: with a new identity, networks can only be joined
//! again by someone who still knows their passwords.

use std::fs;
use std::io::{ErrorKind, Result};
use std::path::{Path, PathBuf};

use crate::host::prefix::{Prefix, is_there};

fn beside(prefix: &Path, suffix: &str) -> PathBuf {
    let mut name = prefix.file_name().unwrap_or_default().to_os_string();
    name.push(suffix);
    prefix.with_file_name(name)
}

fn backup(prefix: &Path) -> PathBuf {
    beside(prefix, ".before-reset")
}

pub fn can_undo(prefix: &Path) -> bool {
    backup(prefix).is_dir()
}

fn remove(dir: &Path) -> Result<()> {
    match fs::remove_dir_all(dir) {
        Err(e) if e.kind() != ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

fn trash(prefix: &Path) -> PathBuf {
    beside(prefix, ".deleted")
}

/// Deletes what a reset or an undo left over. Apart from them, because it takes a
/// while and they must not be interrupted by a start.
pub fn tidy(prefix: &Path) -> Result<()> {
    remove(&trash(prefix))
}

/// Only while nothing runs in the prefix. [`tidy`] comes after.
pub fn reset(prefix: &Path, keep_identity: bool) -> Result<()> {
    if !is_there(prefix) {
        return Ok(());
    }
    let (backup, trash) = (backup(prefix), trash(prefix));
    remove(&trash)?;
    let old = Prefix(prefix.to_path_buf());
    let identity = old.identity()?;
    // One that never was on the network is no reason to lose an older one.
    if old.registered()? {
        if can_undo(prefix) {
            fs::rename(&backup, &trash)?;
        }
        fs::rename(prefix, &backup)?;
    } else {
        fs::rename(prefix, &trash)?;
    }
    if keep_identity && let Some(identity) = identity {
        fs::create_dir_all(prefix)?;
        Prefix(prefix.to_path_buf()).leave_identity(&identity)?;
    }
    Ok(())
}

pub fn undo(prefix: &Path) -> Result<()> {
    let trash = trash(prefix);
    remove(&trash)?;
    if !can_undo(prefix) {
        return Err(ErrorKind::NotFound.into());
    }
    if is_there(prefix) {
        fs::rename(prefix, &trash)?;
    }
    fs::rename(backup(prefix), prefix)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HIVE: &str = "WINE REGISTRY Version 2\n\n[Software\\\\Wow6432Node\\\\Famatech\\\\RadminVPN\\\\1.0] 1\n\
        \"Alias\"=\"ME\"\n\"RID\"=hex(b):07,00,00,00,00,00,00,00\n";

    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("linmin-reset-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn prefix(&self) -> PathBuf {
            self.0.join("wineprefix")
        }

        fn fill(&self, hive: &str) {
            fs::create_dir_all(self.prefix()).unwrap();
            fs::write(self.prefix().join("system.reg"), hive).unwrap();
            fs::write(self.prefix().join("radmin_mac"), "02:00:00:00:00:01\n").unwrap();
        }

        fn names(&self) -> Vec<String> {
            let mut names: Vec<String> =
                fs::read_dir(&self.0).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
            names.sort();
            names
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn the_old_one_comes_back() {
        let d = Dir::new("undo");
        d.fill(HIVE);
        reset(&d.prefix(), false).unwrap();
        assert_eq!(d.names(), ["wineprefix.before-reset"]);
        // Nothing left to reset, nothing lost.
        reset(&d.prefix(), false).unwrap();
        assert!(can_undo(&d.prefix()));
        // A new one that never got anywhere does not replace the good one.
        d.fill("WINE REGISTRY Version 2\n");
        reset(&d.prefix(), true).unwrap();
        d.fill("WINE REGISTRY Version 2\n\n[Other] 1\n");
        undo(&d.prefix()).unwrap();
        tidy(&d.prefix()).unwrap();
        assert_eq!(d.names(), ["wineprefix"]);
        assert_eq!(fs::read_to_string(d.prefix().join("system.reg")).unwrap(), HIVE);
        assert!(undo(&d.prefix()).is_err());
        assert_eq!(d.names(), ["wineprefix"]);
    }

    #[test]
    fn the_identity_moves_on_even_before_the_first_start() {
        let d = Dir::new("keep");
        d.fill(HIVE);
        reset(&d.prefix(), true).unwrap();
        reset(&d.prefix(), true).unwrap();
        tidy(&d.prefix()).unwrap();
        assert_eq!(d.names(), ["wineprefix", "wineprefix.before-reset"]);
        let new = Prefix(d.prefix());
        assert_eq!(fs::read_to_string(d.prefix().join("radmin_mac")).unwrap(), "02:00:00:00:00:01\n");
        // Wine makes the registry, and the identity goes into it once.
        fs::write(d.prefix().join("system.reg"), "WINE REGISTRY Version 2\n\n[Other] 1\n\"x\"=\"y\"\n").unwrap();
        assert!(!new.registered().unwrap());
        new.take_identity().unwrap();
        new.take_identity().unwrap();
        let hive = fs::read_to_string(d.prefix().join("system.reg")).unwrap();
        assert!(new.registered().unwrap());
        assert_eq!(hive.matches("\"RID\"").count(), 1);
        assert!(hive.contains("[Other]"));
    }
}
