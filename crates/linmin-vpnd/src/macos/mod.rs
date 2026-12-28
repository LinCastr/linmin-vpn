//! The network service on macOS. Experimental: nobody has run it on a real Mac yet.
//!
//! macOS has neither TAP devices, D-Bus nor polkit. Instead there is a pair of
//! `feth` interfaces, a Unix socket that launchd makes, and a rule: only root and
//! whoever is logged in at the machine's own screen are served.

// The parts below that need nothing from macOS are tested on Linux too.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

mod filter;
mod frames;
mod install;

#[cfg(target_os = "macos")]
mod feth;
#[cfg(target_os = "macos")]
mod service;

#[cfg(target_os = "macos")]
pub use {
    install::{install, uninstall},
    service::{cleanup, serve},
};

/// What programs see and use.
const DEV: &str = "feth2600";
/// Its other end, where this service reads and writes the frames.
const PEER: &str = "feth2601";
