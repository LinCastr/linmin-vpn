//! linmin-supervisor: the only Linmin VPN process that knows about Wine.
//!
//! It owns the runtime, the prefix, the Radmin service and the `rvrelay.exe`
//! pipe bridge, and offers the front end the typed interface in `linmin-ipc`.
//! It runs as the desktop user, and exits by itself when idle.

mod health;
mod import;
mod native;
mod net;
mod ports;
mod probe;
mod server;

use std::path::PathBuf;

use anyhow::{Result, bail};

const USAGE: &str = "\
usage: linmin-supervisor                             run as the background service
       linmin-supervisor runtime verify [DIR]        check a runtime against the pins
       linmin-supervisor runtime build APPIMAGE DIR  build a runtime, for packagers
       linmin-supervisor runtime pin APPIMAGE DIR    build one of another version, and print its pins";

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
