//! The relay between the TAP device and the FIFOs of the Wine driver.
//!
//! `bridge/tap_bridge.c` is radmin-vpn-linux's own; only an address in a comment
//! was made up. The program its releases carry only runs on glibc 2.38 or newer, which leaves out Ubuntu 22.04,
//! Debian 12 and Linux Mint 21. Linked in here, it needs what the rest needs.

use std::ffi::{c_char, c_int};

unsafe extern "C" {
    fn linmin_tap_bridge(argc: c_int, argv: *mut *mut c_char) -> c_int;
}

/// The argument that makes this program the relay.
pub const ARG: &str = "tap-bridge";

/// Runs until the session ends or the driver goes away.
pub fn main() -> ! {
    // SAFETY: it ignores its arguments, and nothing else runs in this process.
    std::process::exit(unsafe { linmin_tap_bridge(0, std::ptr::null_mut()) })
}
