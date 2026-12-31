//! Over the system bus.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::net::Ipv4Addr;
use std::os::fd::AsRawFd;

use anyhow::{Context, bail};
use linmin_ipc::{Fault, FaultCode};
use zbus::blocking::Connection;
use zbus::zvariant::Value;

use super::{DEV, NetOp, Result, Tuning, firewall_fault};

const SERVICE: &str = "io.github.lincastr.LinminVpn1";
const PATH: &str = "/io/github/lincastr/LinminVpn1";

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
            NetOp::Open { mac } => {
                self.call("OpenSession", &(mac.map(|b| format!("{b:02x}")).join(":"),))
            }
            NetOp::AddV4(ip) => self.call("AddAddress", &(ip.to_string(),)),
            NetOp::AddV6(ip) => self.call("AddAddress", &(ip.to_string(),)),
        }
        .map(|_| ())
    }

    /// Attaches to the interface that `linmin-vpnd` made for this user.
    pub fn open_tap(&self) -> anyhow::Result<File> {
        let file = OpenOptions::new().read(true).write(true).open("/dev/net/tun").context("open /dev/net/tun")?;
        // SAFETY: an ifreq with a NUL-terminated name, for TUNSETIFF.
        unsafe {
            let mut request: libc::ifreq = std::mem::zeroed();
            for (to, from) in request.ifr_name.iter_mut().zip(DEV.bytes()) {
                *to = from as libc::c_char;
            }
            request.ifr_ifru.ifru_flags = (libc::IFF_TAP | libc::IFF_NO_PI) as libc::c_short;
            if libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, &request) != 0 {
                bail!("attach to the interface: {}", std::io::Error::last_os_error());
            }
        }
        Ok(file)
    }

    /// Opens or closes the firewall for peers, and returns which one it was.
    pub fn set_firewall(&self, open: bool) -> Result<String> {
        let reply = self.call("SetFirewall", &(open,)).map_err(firewall_fault)?;
        reply.body().deserialize().map_err(|e| Fault::new(FaultCode::Internal, e.to_string()))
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

    pub fn set_hosts(&self, entries: &std::collections::BTreeMap<String, Ipv4Addr>) -> Result {
        let records: Vec<_> = entries.iter().map(|(name, ip)| (ip.to_string(), name)).collect();
        self.call("SetHosts", &(records,)).map(|_| ())
    }

    /// Sets one option of the interface.
    pub fn tune(&self, option: Tuning) -> Result {
        let (option, value): (_, Value<'_>) = match option {
            Tuning::Mtu(mtu) => ("mtu", mtu.into()),
            Tuning::RoutePriority(on) => ("route_priority", on.into()),
            Tuning::LanBroadcast(on) => ("lan_broadcast", on.into()),
        };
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
