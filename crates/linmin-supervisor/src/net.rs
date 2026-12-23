//! The VPN interface, from the supervisor's side: asks the privileged helper to
//! change it, and reads its state without any privilege.

use std::ffi::CStr;
use std::fs;
use std::net::Ipv4Addr;
use std::process::{Command, Stdio};

use linmin_ipc::{Fault, FaultCode};

use crate::host::proto::NetOp;

/// Fixed by the runtime's components.
pub const DEV: &str = "radminvpn0";
/// Where Radmin peers announce themselves on the LAN.
const DISCOVERY_GROUP: &str = "224.0.2.60";
const HELPER: &str = "/usr/local/libexec/linmin-vpn/radmin-net";

type Result = std::result::Result<(), Fault>;

/// Whether some process holds the interface, ours or another launcher's.
pub fn busy() -> bool {
    let running = libc::IFF_RUNNING as u32;
    interface(|i| (i.ifa_flags & running != 0).then_some(())).is_some()
}

pub fn apply(op: &NetOp) -> Result {
    match op {
        NetOp::Open { mac } => open(mac),
        NetOp::AddV4(ip) => {
            // Already there when the service set it through netsh first.
            optional(helper(&["ip", "addr", "add", &format!("{ip}/8"), "dev", DEV]));
            helper(&["ip", "route", "replace", "26.0.0.0/8", "dev", DEV])
        }
        NetOp::AddV6(ip) => helper(&["ip", "-6", "addr", "add", &format!("{ip}/128"), "dev", DEV]),
        NetOp::Flush => helper(&["ip", "addr", "flush", "dev", DEV]),
    }
}

fn open(mac: &str) -> Result {
    if !std::path::Path::new(HELPER).is_file() {
        return Err(Fault::new(
            FaultCode::NetworkHelperUnavailable,
            format!("{HELPER} is not installed"),
        ));
    }
    optional(helper(&["modprobe", "tun"]));
    // A crashed session leaves its interface behind, with nobody attached.
    close();
    let user = user_name()?;
    helper(&["ip", "tuntap", "add", "dev", DEV, "mode", "tap", "user", &user])?;
    helper(&["ip", "link", "set", DEV, "address", mac])?;
    optional(helper(&["nmcli", "device", "set", DEV, "managed", "no"]));
    helper(&["ip", "link", "set", DEV, "up"])?;
    helper(&["ip", "link", "set", DEV, "multicast", "on"])?;
    helper(&["ip", "link", "set", DEV, "allmulticast", "on"])?;
    // Peers answer from addresses the strict reverse path check would drop.
    helper(&["sysctl", "-w", &format!("net.ipv4.conf.{DEV}.rp_filter=0")])?;
    helper(&["sysctl", "-w", &format!("net.ipv4.conf.{DEV}.accept_local=1")])?;
    helper(&["ip", "route", "replace", &format!("{DISCOVERY_GROUP}/32"), "dev", DEV])
}

pub fn close() {
    if index().is_some() {
        optional(helper(&["ip", "link", "delete", DEV]));
    }
}

/// For steps the VPN works without. The failure still goes to the log.
fn optional(r: Result) {
    if let Err(f) = r {
        eprintln!("linmin-supervisor: {f}");
    }
}

fn helper(args: &[&str]) -> Result {
    let out = Command::new("pkexec")
        .arg(HELPER)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| Fault::new(FaultCode::NetworkHelperUnavailable, format!("pkexec: {e}")))?;
    if out.status.success() {
        return Ok(());
    }
    // pkexec: 126 when dismissed, 127 when not authorized.
    let code = match out.status.code() {
        Some(126 | 127) => FaultCode::NotAuthorized,
        _ => FaultCode::NetworkFailed,
    };
    let error = String::from_utf8_lossy(&out.stderr);
    Err(Fault::new(code, format!("{}: {}", args.join(" "), error.trim())))
}

fn user_name() -> std::result::Result<String, Fault> {
    let entry = unsafe { libc::getpwuid(libc::getuid()) };
    if entry.is_null() {
        return Err(Fault::new(FaultCode::Internal, "the current user has no passwd entry"));
    }
    Ok(unsafe { CStr::from_ptr((*entry).pw_name) }.to_string_lossy().into_owned())
}

/// IPv4 address of the VPN interface.
pub fn address() -> Option<Ipv4Addr> {
    interface(|i| {
        // SAFETY: the kernel's sockaddr matches its own family field.
        unsafe {
            let addr = i.ifa_addr.as_ref().filter(|a| a.sa_family as i32 == libc::AF_INET)?;
            let addr = &*std::ptr::from_ref(addr).cast::<libc::sockaddr_in>();
            Some(Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr)))
        }
    })
}

pub fn index() -> Option<u32> {
    let name = std::ffi::CString::new(DEV).expect("no NUL");
    match unsafe { libc::if_nametoindex(name.as_ptr()) } {
        0 => None,
        index => Some(index),
    }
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

/// Radmin addresses the kernel has resolved on the VPN interface: the peers
/// this machine has talked to. Radmin keeps names to itself, so only IPs.
pub fn peers() -> Vec<Ipv4Addr> {
    let arp = fs::read_to_string("/proc/net/arp").unwrap_or_default();
    let mut out: Vec<Ipv4Addr> = arp
        .lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let ip: Ipv4Addr = f.first()?.parse().ok()?;
            (f.len() >= 6 && f[5] == DEV && f[2] == "0x2" && ip.octets()[0] == 26).then_some(ip)
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

