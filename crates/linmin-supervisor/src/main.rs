//! linmin-supervisor: the only Linmin VPN process that knows about Wine.
//!
//! It owns the runtime, the prefix, the Radmin service and the `rvrelay.exe`
//! pipe bridge, and offers the front end the typed interface in `linmin-ipc`.
//! It runs as the desktop user, and exits by itself when idle.

mod launcher;
mod msg;
mod pipe;
mod proto;
mod runtime;
mod server;
mod session;
mod state;

fn main() {
    if let Err(e) = server::run() {
        eprintln!("linmin-supervisor: {e:#}");
        std::process::exit(1);
    }
}

fn home() -> std::path::PathBuf {
    std::env::var_os("HOME").map(Into::into).unwrap_or_else(|| "/".into())
}
