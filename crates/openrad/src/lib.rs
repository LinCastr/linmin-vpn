//! Reusable protocol, session, peer, tunnel and long-lived application engine.
#[cfg(unix)]
mod capture;
pub mod chat;
pub mod client;
mod config;
pub mod crypto;
#[cfg(any(unix, windows))]
pub mod daemon;
pub mod diagnostics;
#[doc(hidden)]
pub mod early_log;
#[doc(hidden)]
pub mod file_io;
pub mod i18n;
pub mod incoming;
pub mod network;
pub mod output;
pub mod peer;
pub mod portmap;
pub mod protocol;
pub mod releases;
#[cfg(unix)]
#[doc(hidden)]
#[path = "platform/resource_limits.rs"]
pub mod resource_limits;
pub mod runtime;
mod scheduling;
pub mod session;
#[doc(hidden)]
pub mod setup;
pub mod tap;
pub mod tunnel;
pub mod udp;
mod wake;
#[cfg(windows)]
#[path = "platform/windows_crash.rs"]
mod windows_crash;
#[cfg(windows)]
#[doc(hidden)]
#[path = "platform/windows_io.rs"]
pub mod windows_io;
#[cfg(any(windows, test))]
#[path = "platform/windows_radmin.rs"]
mod windows_radmin;
#[cfg(windows)]
#[doc(hidden)]
#[path = "platform/windows_security.rs"]
pub mod windows_security;
#[cfg(windows)]
#[doc(hidden)]
#[path = "platform/windows_setup.rs"]
pub mod windows_setup;

pub use config::{
    control_port, set_control_port, DEFAULT_BOOTSTRAP_HOST, DEFAULT_CONTROL_PORT, SERVER_MODULUS,
};
