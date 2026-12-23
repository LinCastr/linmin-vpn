//! The VPN interface, from the supervisor's side: asks `linmin-vpnd` to change
//! it, and reads its state without any privilege.

use std::collections::HashMap;
use std::ffi::CStr;
use std::fs;
use std::net::Ipv4Addr;
use std::os::fd::AsRawFd;

use linmin_ipc::{Fault, FaultCode};
use zbus::blocking::Connection;
use zbus::zvariant::Value;

use crate::host::proto::NetOp;
use crate::ports::Protocol;

/// Fixed by the runtime's components.
pub const DEV: &str = "radminvpn0";
const SERVICE: &str = "io.github.lincastr.LinminVpn1";
const PATH: &str = "/io/github/lincastr/LinminVpn1";

type Result<T = ()> = std::result::Result<T, Fault>;

/// A connection to the system bus. The interface belongs to it: when it goes,
/// even because this process crashed, `linmin-vpnd` puts everything back.
pub struct Net(Connection);

impl Net {
    pub fn connect() -> Result<Self> {
        Connection::system().map(Self).map_err(|e| {
            Fault::new(FaultCode::NetworkHelperUnavailable, format!("system bus: {e}"))
        })
    }

    /// No timeout: the user may be typing a password.
    fn call<A>(&self, method: &str, args: &A) -> Result<zbus::Message>
    where
        A: serde::Serialize + zbus::zvariant::DynamicType,
    {
        self.0
            .call_method(Some(SERVICE), PATH, Some(SERVICE), method, args)
            .map_err(|e| Fault::new(code(&e), e.to_string()))
    }

    pub fn apply(&self, op: &NetOp) -> Result {
        match op {
            NetOp::Open { mac } => self.call("OpenSession", &(mac,)),
            NetOp::AddV4(ip) => self.call("AddAddress", &(ip.to_string(),)),
            NetOp::AddV6(ip) => self.call("AddAddress", &(ip.to_string(),)),
            NetOp::Flush => self.call("FlushAddresses", &()),
        }
        .map(|_| ())
    }

    /// Opens or closes the firewall for peers, and returns which one it was.
    pub fn set_firewall(&self, open: bool) -> Result<String> {
        let reply = self.call("SetFirewall", &(open,)).map_err(firewall_fault)?;
        reply.body().deserialize().map_err(|e| Fault::new(FaultCode::Internal, e.to_string()))
    }

    /// Opens Radmin's own ports, in place of earlier ones.
    pub fn open_ports(&self, ports: &[(Protocol, u16)]) -> Result {
        let ports: Vec<(&str, u16)> = ports.iter().map(|&(p, n)| (p.name(), n)).collect();
        self.call("OpenPorts", &(ports,)).map(|_| ()).map_err(firewall_fault)
    }

    /// Keeps peers away from these ports, in place of earlier ones.
    pub fn block_ports(&self, ports: &[u16]) -> Result {
        self.call("BlockPorts", &(ports,)).map(|_| ()).map_err(firewall_fault)
    }

    /// Drops everything from these peers, in place of earlier ones.
    pub fn block_peers(&self, peers: &[Ipv4Addr]) -> Result {
        let peers: Vec<String> = peers.iter().map(Ipv4Addr::to_string).collect();
        self.call("BlockPeers", &(peers,)).map(|_| ()).map_err(firewall_fault)
    }

    /// Sets one option of the interface.
    pub fn tune(&self, option: &str, value: Value<'_>) -> Result {
        self.call("SetTuning", &(HashMap::from([(option, value)]),)).map(|_| ())
    }

    /// Whether the service is there; starts it if needed.
    pub fn probe(&self) -> Result {
        self.call("Status", &()).map(|_| ())
    }

    /// Waits for the cleanup, so that "off" means off.
    pub fn close(&self) {
        // Refused when the session never opened.
        let _ = self.call("CloseSession", &());
    }
}

fn firewall_fault(f: Fault) -> Fault {
    if f.code == FaultCode::NetworkFailed { Fault::new(FaultCode::FirewallFailed, f.message) } else { f }
}

fn code(e: &zbus::Error) -> FaultCode {
    let name = match e {
        zbus::Error::MethodError(name, ..) => name.as_str().rsplit('.').next().unwrap_or_default().to_string(),
        _ => return FaultCode::NetworkHelperUnavailable,
    };
    match name.as_str() {
        "AccessDenied" => FaultCode::NotAuthorized,
        "LimitsExceeded" => FaultCode::InterfaceBusy,
        "Failed" | "InvalidArgs" => FaultCode::NetworkFailed,
        // Not installed, not startable, or without polkit.
        _ => FaultCode::NetworkHelperUnavailable,
    }
}

/// Whether some process holds the interface, ours or another launcher's.
pub fn busy() -> bool {
    let running = libc::IFF_RUNNING as u32;
    interface(|i| (i.ifa_flags & running != 0).then_some(())).is_some()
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
        match libc::ioctl(socket.as_raw_fd(), libc::SIOCGIFMTU, &mut request) {
            0 => request.ifr_ifru.ifru_mtu as u32,
            _ => 0,
        }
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

