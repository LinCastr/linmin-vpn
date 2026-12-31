//! Over the socket that launchd keeps for `linmin-vpnd`.

use std::fs::File;
use std::net::Ipv4Addr;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::sync::Mutex;

use anyhow::Context;
use linmin_ipc::{
    Fault, FaultCode, HELPER_SOCKET, HelperReply, HelperRequest, read_message, receive_descriptor, write_message,
};

use super::{NetOp, Result, Tuning, firewall_fault};

/// The interface belongs to this connection: when it goes, even because this
/// process crashed, `linmin-vpnd` puts everything back.
pub struct Net {
    /// One request at a time.
    service: Mutex<UnixStream>,
    /// Carries the frames, for as long as the interface is there.
    frames: Mutex<Option<OwnedFd>>,
}

fn lost(e: std::io::Error) -> Fault {
    Fault::new(FaultCode::NetworkHelperUnavailable, format!("network service: {e}"))
}

impl Net {
    pub fn connect() -> Result<Self> {
        UnixStream::connect(HELPER_SOCKET).map(Self::over).map_err(lost)
    }

    fn over(service: UnixStream) -> Self {
        Self { service: Mutex::new(service), frames: Mutex::new(None) }
    }

    fn call(&self, request: &HelperRequest) -> Result<String> {
        let mut service = self.service.lock().unwrap();
        write_message(&mut *service, request).map_err(lost)?;
        if matches!(request, HelperRequest::Open { .. }) {
            *self.frames.lock().unwrap() = receive_descriptor(&service).map_err(lost)?;
        }
        let reply = read_message(&*service).map_err(|f| Fault { code: FaultCode::NetworkHelperUnavailable, ..f })?;
        match reply {
            HelperReply::Done(answer) => Ok(answer),
            HelperReply::Error(fault) => Err(fault),
        }
    }

    pub fn apply(&self, op: &NetOp) -> Result {
        let request = match *op {
            NetOp::Open { mac } => HelperRequest::Open { mac },
            NetOp::AddV4(ip) => HelperRequest::AddV4(ip),
            NetOp::AddV6(ip) => HelperRequest::AddV6(ip),
        };
        self.call(&request).map(drop)
    }

    /// The same frames every time: whoever took them before must be gone.
    pub fn open_tap(&self) -> anyhow::Result<File> {
        let frames = self.frames.lock().unwrap();
        Ok(frames.as_ref().context("there is no interface")?.try_clone()?.into())
    }

    /// macOS decides by program, so this only says whether its firewall is on.
    pub fn set_firewall(&self, open: bool) -> Result<String> {
        self.call(&HelperRequest::SetFirewall { open }).map_err(firewall_fault)
    }

    /// Keeps peers away from these ports, in place of earlier ones.
    pub fn block_ports(&self, ports: &[u16]) -> Result {
        self.call(&HelperRequest::BlockPorts { ports: ports.into() }).map(drop).map_err(firewall_fault)
    }

    /// Drops everything from these peers, in place of earlier ones.
    pub fn block_peers(&self, peers: &[Ipv4Addr]) -> Result {
        self.call(&HelperRequest::BlockPeers { peers: peers.into() }).map(drop).map_err(firewall_fault)
    }

    /// Sets one option of the interface.
    pub fn tune(&self, option: Tuning) -> Result {
        let request = match option {
            Tuning::Mtu(mtu) => HelperRequest::SetMtu { mtu },
            Tuning::RoutePriority(on) => HelperRequest::PrioritizeRoute { on },
            // The app does not offer it on macOS.
            Tuning::LanBroadcast(false) => return Ok(()),
            Tuning::LanBroadcast(true) => {
                return Err(Fault::new(FaultCode::NetworkFailed, "game searches are not copied on macOS"));
            }
        };
        self.call(&request).map(drop)
    }

    /// Whether the service is there; starts it if needed.
    pub fn probe(&self) -> Result {
        self.call(&HelperRequest::Status).map(drop)
    }

    /// Waits for the cleanup, so that "off" means off.
    pub fn close(&self) {
        // Refused when the session never opened.
        let _ = self.call(&HelperRequest::Close);
        *self.frames.lock().unwrap() = None;
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixDatagram;

    use linmin_ipc::send_descriptor;

    use super::*;

    #[test]
    fn the_interface_can_be_taken_again_after_a_lost_connection() {
        let (ours, mut service) = UnixStream::pair().unwrap();
        let (far, near) = UnixDatagram::pair().unwrap();
        let answers = std::thread::spawn(move || {
            assert_eq!(read_message::<HelperRequest>(&service).unwrap(), HelperRequest::Open { mac: [2; 6] });
            send_descriptor(&service, Some(near.as_fd())).unwrap();
            drop(near);
            write_message(&mut service, &HelperReply::Done(String::new())).unwrap();
            assert_eq!(read_message::<HelperRequest>(&service).unwrap(), HelperRequest::BlockPorts { ports: vec![22] });
            let fault = Fault::new(FaultCode::NetworkFailed, "x");
            write_message(&mut service, &HelperReply::Error(fault)).unwrap();
        });
        let net = Net::over(ours);
        assert!(net.open_tap().is_err());
        net.apply(&NetOp::Open { mac: [2; 6] }).unwrap();
        for _ in 0..2 {
            let mut tap = net.open_tap().unwrap();
            tap.write_all(&[1; 60]).unwrap();
            assert_eq!(far.recv(&mut [0; 99]).unwrap(), 60);
            far.send(&[2; 61]).unwrap();
            assert_eq!(tap.read(&mut [0; 99]).unwrap(), 61);
        }
        assert_eq!(net.block_ports(&[22]).unwrap_err().code, FaultCode::FirewallFailed);
        answers.join().unwrap();
        // The service is gone.
        assert_eq!(net.probe().unwrap_err().code, FaultCode::NetworkHelperUnavailable);
        net.close();
        assert!(net.open_tap().is_err());
    }
}
