//! The one contract between the Linmin VPN front end and its supervisor.
//!
//! The front end links this crate and nothing else from the backend, so it has
//! no way to reach the network engine or the system: everything it can ask
//! for is a [`Request`], and everything it can learn is a [`Response`].
//!
//! Transport: a Unix stream socket in the user's runtime directory. A client
//! connects, writes one JSON line, reads one JSON line, and hangs up. Both sides
//! carry [`PROTOCOL_VERSION`]; a mismatch is refused, never guessed at.

mod client;
mod health;
mod helper;
mod hosts;
mod types;
mod wire;

pub use client::{call, call_timeout, ensure_running, find_component, is_running};
pub use health::*;
pub use helper::*;
pub use hosts::*;
pub use types::*;
pub use wire::{MAX_LINE, peer_uid, read_message, same_user, write_message};

use std::path::PathBuf;

/// Bump on any incompatible change to [`Request`] or [`Response`].
pub const PROTOCOL_VERSION: u32 = 1;

/// Private per-user directory for the sockets, `$XDG_RUNTIME_DIR/linmin-vpn`.
/// Without a session runtime directory, a per-uid directory under `/tmp`, or in
/// the folder macOS keeps for each user, since that is not cleaned meanwhile.
pub fn runtime_dir() -> PathBuf {
    match std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from).filter(|p| p.is_absolute()) {
        Some(dir) => dir.join("linmin-vpn"),
        #[cfg(target_os = "macos")]
        None if std::env::var_os("TMPDIR").is_some() => std::env::temp_dir().join("linmin-vpn"),
        None => PathBuf::from(format!("/tmp/linmin-vpn-{}", unsafe { libc::getuid() })),
    }
}

/// Where the supervisor listens.
pub fn socket_path() -> PathBuf {
    runtime_dir().join("supervisor.sock")
}

/// Creates [`runtime_dir`] with mode 0700 and checks that it is really ours: in
/// the `/tmp` fallback another user could have created the name first.
pub fn ensure_runtime_dir() -> std::io::Result<PathBuf> {
    use std::io::{Error, ErrorKind};
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    let dir = runtime_dir();
    match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
        Err(e) if e.kind() != ErrorKind::AlreadyExists => return Err(e),
        _ => {}
    }
    let meta = std::fs::symlink_metadata(&dir)?;
    if !meta.is_dir() || meta.uid() != unsafe { libc::getuid() } {
        return Err(Error::new(
            ErrorKind::PermissionDenied,
            format!("{} is not a directory owned by this user", dir.display()),
        ));
    }
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    Ok(dir)
}
