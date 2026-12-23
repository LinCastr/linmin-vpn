//! linmin-vpnd: the only part of Linmin VPN that runs as root.
//!
//! It can create, configure and remove one network interface, `radminvpn0`, and
//! open the local firewall for Radmin peers on it. It takes no paths, commands or
//! names from its callers, runs no shell, and asks polkit about every session. It
//! starts on demand over D-Bus and exits when idle.

mod bus;
mod firewall;
mod install;
mod link;
mod polkit;
mod run;
mod searches;

use std::process::ExitCode;

const USAGE: &str = "\
usage: linmin-vpnd             serve io.github.lincastr.LinminVpn1 on the system bus
       linmin-vpnd cleanup     remove what a crashed session left behind
       linmin-vpnd install     install this binary and its system files (as root)
       linmin-vpnd uninstall   undo that (as root)";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        [] => bus::serve(),
        ["cleanup"] => {
            bus::cleanup();
            Ok(())
        }
        ["install"] => install::install(),
        ["uninstall"] => install::uninstall(),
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
