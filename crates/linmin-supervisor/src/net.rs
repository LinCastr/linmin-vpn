//! The VPN interface, from the supervisor's side: asks `linmin-vpnd` to change
//! it, and reads its state without any privilege.

use std::ffi::CStr;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::AsRawFd;

use linmin_ipc::{Fault, FaultCode};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(any(target_os = "macos", test))]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
mod macos;

#[cfg(target_os = "linux")]
pub use linux::Net;
#[cfg(target_os = "macos")]
pub use macos::Net;

/// The only things that can happen to the interface.
pub enum NetOp {
    /// Create the interface with this MAC and bring it up.
    Open { mac: [u8; 6] },
    AddV4(Ipv4Addr),
    AddV6(Ipv6Addr),
}

/// What can be set for a session.
pub enum Tuning {
    Mtu(u32),
    /// Ahead of another VPN that uses the same addresses.
    RoutePriority(bool),
    /// Copy game searches that programs send to the local network.
    LanBroadcast(bool),
}

#[cfg(target_os = "linux")]
const DEV: &str = openrad::tap::DEFAULT_LINUX_INTERFACE_NAME;
#[cfg(target_os = "macos")]
const DEV: &str = "feth2600";

#[cfg(target_os = "linux")]
const SIOCGIFMTU: libc::Ioctl = libc::SIOCGIFMTU as _;
/// Not in the libc crate: `_IOWR('i', 51, struct ifreq)`.
#[cfg(target_os = "macos")]
const SIOCGIFMTU: libc::c_ulong = 0xc020_6933;

type Result<T = ()> = std::result::Result<T, Fault>;

fn firewall_fault(f: Fault) -> Fault {
    if f.code == FaultCode::NetworkFailed { Fault::new(FaultCode::FirewallFailed, f.message) } else { f }
}

/// Whether some process holds the interface, ours or another launcher's.
pub fn busy() -> bool {
    let running = libc::IFF_RUNNING as u32;
    interface(|i| (i.ifa_flags & running != 0).then_some(())).is_some()
}

/// The first answer `find` gives for one of the interface's entries.
fn interface<T>(find: impl Fn(&libc::ifaddrs) -> Option<T>) -> Option<T> {
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: the list is only walked between getifaddrs and freeifaddrs.
    unsafe {
        if libc::getifaddrs(&mut list) != 0 {
            return None;
        }
        let entries = std::iter::successors(list.as_ref(), |i| i.ifa_next.as_ref());
        let found = entries
            .filter(|i| CStr::from_ptr(i.ifa_name).to_bytes() == DEV.as_bytes())
            .find_map(find);
        libc::freeifaddrs(list);
        found
    }
}

/// 0 without an interface.
pub fn mtu() -> u32 {
    // SAFETY: an ifreq with a NUL-terminated name, for an ioctl that reads the
    // name and writes the MTU.
    unsafe {
        let mut request: libc::ifreq = std::mem::zeroed();
        for (to, from) in request.ifr_name.iter_mut().zip(DEV.bytes()) {
            *to = from as libc::c_char;
        }
        let Ok(socket) = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) else { return 0 };
        match libc::ioctl(socket.as_raw_fd(), SIOCGIFMTU, &mut request) {
            0 => request.ifr_ifru.ifru_mtu as u32,
            _ => 0,
        }
    }
}

