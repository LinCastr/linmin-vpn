//! linmin-supervisor: the process that speaks the Radmin protocol for Linmin VPN.
//!
//! It offers the front end the typed interface in `linmin-ipc`, asks
//! `linmin-vpnd` for what needs root, runs as the desktop user, and exits by
//! itself when idle.

mod health;
mod import;
mod native;
mod net;
mod ports;
mod probe;
mod server;

use std::path::PathBuf;

use anyhow::{Result, bail};

const USAGE: &str = "usage: linmin-supervisor    run as the background service";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    if let Err(e) = run(&args) {
        eprintln!("linmin-supervisor: {e:#}");
        std::process::exit(1);
    }
}

fn run(args: &[&str]) -> Result<()> {
    match args {
        [] => server::run(),
        _ => bail!("{USAGE}"),
    }
}

fn home() -> PathBuf {
    std::env::var_os("HOME").map(Into::into).unwrap_or_else(|| "/".into())
}

fn data_home() -> PathBuf {
    std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| home().join(".local/share"))
}

/// Versions before 1.0 downloaded Wine and Radmin here. The Wine prefix, which
/// the identity comes from, is somewhere else and stays.
fn remove_old_runtime() {
    let _ = std::fs::remove_dir_all(data_home().join("linmin-vpn/runtime"));
}
