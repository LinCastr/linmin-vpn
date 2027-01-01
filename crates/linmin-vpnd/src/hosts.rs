//! The service can write one existing inode under /etc. Never grant write
//! access to the whole directory for a rename, or accept a path over D-Bus.
use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::Path;

use anyhow::{Context, Result, ensure};
use linmin_ipc::{Hosts, valid_label, valid_vpn_ip};

const BEGIN: &str = "# BEGIN linmin-vpn\n";
const END: &str = "# END linmin-vpn\n";
const LIMIT: usize = 2 * 1024 * 1024;

fn entry(ip: &str, name: &str) -> Result<()> {
    ensure!(ip.parse().is_ok_and(valid_vpn_ip), "invalid VPN address");
    let (label, suffix) = name.split_once('.').context("missing private suffix")?;
    ensure!(valid_label(label), "invalid peer label");
    Hosts {
        enabled: true,
        suffix: suffix.into(),
    }
    .validate()?;
    Ok(())
}

fn block(entries: &[(String, String)]) -> Result<String> {
    ensure!(entries.len() <= 1024, "too many peer hostnames");
    if entries.is_empty() {
        return Ok(String::new());
    }
    let mut names = BTreeSet::new();
    let mut text = BEGIN.to_owned();
    for (ip, name) in entries {
        entry(ip, name)?;
        ensure!(names.insert(name), "duplicate peer hostname");
        text.push_str(&format!("{ip}\t{name}\n"));
    }
    text.push_str(END);
    Ok(text)
}

// Reject ambiguous markers and foreign edits inside the block. Bytes outside
// the markers belong to the administrator and must survive every update.
fn managed(text: &str) -> Result<std::ops::Range<usize>> {
    let mut range = None;
    let mut start = None;
    let mut offset = 0;
    for line in text.split_inclusive('\n') {
        if line == BEGIN {
            ensure!(start.is_none() && range.is_none(), "multiple hosts blocks");
            start = Some(offset);
        } else if line == END {
            range = Some(start.take().context("unmatched hosts marker")?..offset + line.len());
        } else if start.is_some() {
            let (ip, name) = line
                .trim_end_matches('\n')
                .split_once('\t')
                .context("unexpected hosts entry")?;
            entry(ip, name)?;
        } else {
            ensure!(
                !line.contains(BEGIN.trim()) && !line.contains(END.trim()),
                "ambiguous hosts marker"
            );
        }
        offset += line.len();
    }
    ensure!(start.is_none(), "unterminated hosts block");
    Ok(range.unwrap_or(offset..offset))
}

fn write_tail(file: &File, offset: u64, tail: &[u8]) -> Result<()> {
    file.write_all_at(tail, offset)?;
    file.set_len(offset + tail.len() as u64)?;
    file.sync_data()?;
    Ok(())
}

fn update(path: &Path, replacement: &str) -> Result<()> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    file.try_lock()?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file()
            && meta.nlink() == 1
            && meta.uid() == unsafe { libc::geteuid() }
            && meta.mode() & 0o022 == 0,
        "unsafe hosts file"
    );
    let mut original = String::new();
    (&file).take((LIMIT + 1) as u64).read_to_string(&mut original)?;
    ensure!(original.len() <= LIMIT, "hosts file too large");
    let range = managed(&original)?;
    if &original[range.clone()] == replacement {
        return Ok(());
    }
    ensure!(
        range.start == 0 || original[..range.start].ends_with('\n'),
        "hosts file needs a final newline"
    );
    let tail = format!("{replacement}{}", &original[range.end..]);
    ensure!(range.start + tail.len() <= LIMIT, "hosts file too large");
    let current = std::fs::symlink_metadata(path)?;
    ensure!(
        (meta.dev(), meta.ino(), meta.len(), meta.ctime(), meta.ctime_nsec())
            == (
                current.dev(),
                current.ino(),
                current.len(),
                current.ctime(),
                current.ctime_nsec()
            ),
        "hosts file changed"
    );
    let offset = range.start as u64;
    if let Err(e) = write_tail(&file, offset, tail.as_bytes()) {
        write_tail(&file, offset, &original.as_bytes()[range.start..]).context("restoring hosts file")?;
        return Err(e);
    }
    Ok(())
}

fn check_target(path: &Path) -> Result<()> {
    let link_meta = std::fs::symlink_metadata(path)
        .with_context(|| format!("could not inspect {}", path.display()))?;
    ensure!(
        !link_meta.file_type().is_symlink(),
        "local peer hostnames are not supported because {} is a symbolic link (for example, on NixOS); configure static entries in your system configuration instead",
        path.display()
    );
    ensure!(
        link_meta.is_file()
            && link_meta.nlink() == 1
            && link_meta.uid() == unsafe { libc::geteuid() }
            && link_meta.mode() & 0o022 == 0,
        "local peer hostnames require a regular, owner-owned, non-symlink {} file",
        path.display()
    );
    Ok(())
}

/// Check that `/etc/hosts` can be updated before prompting for authorization.
pub fn check_supported() -> Result<()> {
    check_target(Path::new("/etc/hosts"))
}

/// Validate before asking for administrator consent.
pub fn validate(entries: &[(String, String)]) -> Result<()> {
    block(entries).map(|_| ())
}

fn recover_at(path: &Path) -> Result<()> {
    // Symlinked or non-regular hosts files (such as on NixOS) can never hold
    // our managed block; skip quietly instead of warning on every start/stop.
    let link_meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    if !link_meta.file_type().is_file() {
        return Ok(());
    }
    let mut text = String::new();
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    file.take((LIMIT + 1) as u64).read_to_string(&mut text)?;
    if text.contains(BEGIN) {
        update(path, "")?;
    }
    Ok(())
}

/// Startup and ExecStopPost may run on machines that never opted in.
pub fn recover() -> Result<()> {
    recover_at(Path::new("/etc/hosts"))
}

pub fn apply(entries: &[(String, String)]) -> Result<()> {
    update(Path::new("/etc/hosts"), &block(entries)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_arbitrary_records_or_public_names() {
        for (ip, name) in [
            ("192.0.2.3", "a.b.internal"),
            ("26.0.0.0", "a.b.internal"),
            ("26.255.255.255", "a.b.internal"),
            ("26.0.0.1", "localhost"),
            ("26.0.0.1", "a.example.org"),
            ("26.0.0.1", "a.b.internal\n"),
            ("26.0.0.1", "a b.c.internal"),
            ("26.0.0.1", "a#b.c.internal"),
            ("26.0.0.1", "a.-b.internal"),
            ("26.0.0.1\tbad", "a.b.internal"),
        ] {
            assert!(block(&[(ip.into(), name.into())]).is_err());
        }
        let item = ("26.0.0.1".into(), "test.lab.internal".into());
        assert!(block(&vec![item.clone(); 1025]).is_err());
        assert!(block(&[item.clone(), item]).is_err());
        for text in [
            BEGIN.to_owned(),
            END.to_owned(),
            format!("{BEGIN}{BEGIN}{END}"),
            format!("{BEGIN}127.0.0.1 localhost\n{END}"),
            format!("{BEGIN}{END}{BEGIN}{END}"),
        ] {
            assert!(managed(&text).is_err());
        }
    }

    #[test]
    fn updates_preserve_other_lines_permissions_and_inode() {
        let dir = std::env::temp_dir().join(format!("linmin-hosts-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("hosts");
        let original = "127.0.0.1 localhost\n";
        std::fs::write(&path, original).unwrap();
        let meta = path.metadata().unwrap();
        let data = block(&[("26.0.0.1".into(), "test.lab.internal".into())]).unwrap();
        update(&path, &data).unwrap();
        update(&path, &data).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), format!("{original}{data}"));
        std::fs::write(&path, format!("{original}{data}# added\n")).unwrap();
        update(&path, "").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), format!("{original}# added\n"));
        assert_eq!(meta.ino(), path.metadata().unwrap().ino());
        assert_eq!(meta.mode(), path.metadata().unwrap().mode());
        let link = dir.join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(update(&link, &data).is_err());
        let err = check_target(&link).unwrap_err().to_string();
        assert!(err.contains("symbolic link") && err.contains("NixOS"), "{err}");
        assert!(check_target(&path).is_ok());
        // Recovery ignores symlinked hosts files quietly even if the target has markers.
        std::fs::write(&path, format!("{original}{data}")).unwrap();
        recover_at(&link).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), format!("{original}{data}"));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
