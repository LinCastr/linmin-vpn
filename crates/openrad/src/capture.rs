//! Linmin: opt-in record of what arrives, to learn what openrad does not read yet.
//! The file has names, addresses and messages: it stays on this machine.

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;

/// Appends one record to the file named by `LINMIN_CAPTURE`, if set.
pub fn record(source: &str, bytes: &[u8]) {
    let Some(path) = std::env::var_os("LINMIN_CAPTURE") else { return };
    let file = std::fs::OpenOptions::new().append(true).create(true).mode(0o600).open(path);
    if let Ok(mut file) = file {
        let _ = writeln!(file, "{source} {}", hex::encode(bytes));
    }
}
