//! linmin-vpn: a small native front end for Radmin VPN on Linux.
//!
//! This binary provides the command line and, with the desktop feature, a window and tray icon.
//! The Radmin protocol and the network belong to `linmin-supervisor`, which
//! it reaches through the typed requests in `linmin-ipc` and nothing else.

mod backend;
mod cli;
mod health;
mod i18n;
mod portcheck;
mod report;
mod routes;
mod setup;

#[cfg(feature = "desktop")]
mod chat;
#[cfg(feature = "desktop")]
mod desktop;
#[cfg(feature = "desktop")]
mod news;
#[cfg(feature = "desktop")]
mod notify;
#[cfg(feature = "desktop")]
mod ping;
#[cfg(feature = "desktop")]
mod theme;
#[cfg(feature = "desktop")]
mod update;

use std::path::PathBuf;

pub fn home() -> PathBuf {
    std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/"))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(code) = cli::run(&args) {
        std::process::exit(code);
    }

    #[cfg(feature = "desktop")]
    desktop::run(&args);
    #[cfg(not(feature = "desktop"))]
    cli::print_help();
}
