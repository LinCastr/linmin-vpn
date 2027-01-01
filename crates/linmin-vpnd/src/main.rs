//! linmin-vpnd: the only part of Linmin VPN that runs as root.
//!
//! It can create, configure and remove one network interface, `radminvpn0`, and
//! open the local firewall for Radmin peers on it. It takes no paths, commands or
//! interface names from its callers, runs no shell, and asks polkit about every session. It
//! starts on demand over D-Bus and exits when idle.

#[cfg(target_os = "linux")]
mod bus;
#[cfg(target_os = "linux")]
mod firewall;
#[cfg(target_os = "linux")]
mod hosts;
#[cfg(target_os = "linux")]
mod install;
#[cfg(target_os = "linux")]
mod link;
#[cfg(target_os = "linux")]
mod polkit;
#[cfg(any(target_os = "macos", test))]
mod macos;
mod run;
#[cfg(target_os = "linux")]
mod searches;

use std::process::ExitCode;

#[cfg(target_os = "linux")]
use {
    bus::{cleanup, serve},
    install::{install, uninstall},
};
#[cfg(target_os = "macos")]
use macos::{cleanup, install, serve, uninstall};

const USAGE: &str = "\
usage: linmin-vpnd             serve the app (on the system bus; on macOS, launchd starts it)
       linmin-vpnd cleanup     remove what a crashed session left behind
       linmin-vpnd install     install this binary and its system files (as root)
       linmin-vpnd uninstall   undo that (as root)";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        [] => serve(),
        #[cfg(target_os = "linux")]
        ["openwrt"] => bus::serve_openwrt(),
        ["cleanup"] => {
            cleanup();
            Ok(())
        }
        ["install"] => install(),
        ["uninstall"] => uninstall(),
        _ => Err(anyhow::anyhow!("{USAGE}")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("linmin-vpnd: {e:#}");
            ExitCode::FAILURE
        }
    }
}
