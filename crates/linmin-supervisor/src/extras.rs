//! What a session does besides connecting: the firewall, the port mapping and
//! LAN broadcasts. None of it can stop the VPN, and all of it ends with the
//! session.

use std::net::IpAddr;
use std::path::Path;
use std::sync::Mutex;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use linmin_ipc::{Extra, Fault, FaultCode, Options};

use crate::net::Net;
use crate::ports::{self, Protocol};
use crate::upnp::{self, Mapping};

/// How often to look for a change of Radmin's ports. It opens them some time
/// after it is ready, and may move.
const LOOK: Duration = Duration::from_secs(20);

/// What the snapshot shows.
#[derive(Clone, Default)]
pub struct Report {
    pub firewall: Extra,
    pub port_mapping: Extra,
    pub blocked: Extra,
    pub blocked_peers: Extra,
    /// The router's outside address, once it mapped something.
    pub router: Option<IpAddr>,
}

struct Extras<'a> {
    net: &'a Net,
    prefix: &'a Path,
    report: &'a Mutex<Report>,
    now: Options,
    ports: Vec<(Protocol, u16)>,
    /// When the ports were last opened and mapped.
    since: Instant,
    /// Which firewall is open.
    firewall: Option<String>,
    mapping: Option<Mapping>,
}

/// Runs until `wanted` closes, which is when the session ends. The first message
/// comes when the VPN is up.
pub fn run(net: &Net, prefix: &Path, wanted: &Receiver<Options>, report: &Mutex<Report>) {
    let mut me = Extras {
        net,
        prefix,
        report,
        now: Options {
            firewall: false,
            port_mapping: false,
            lan_broadcast: false,
            blocked_ports: Vec::new(),
            blocked_peers: Vec::new(),
        },
        ports: Vec::new(),
        since: Instant::now(),
        firewall: None,
        mapping: None,
    };
    loop {
        match wanted.recv_timeout(LOOK) {
            Ok(next) => me.change(next),
            Err(RecvTimeoutError::Timeout) => me.look(),
            // Dropping the mapping removes it. The firewall closes with the
            // interface, in linmin-vpnd.
            Err(RecvTimeoutError::Disconnected) => return,
        }
    }
}

impl Extras<'_> {
    fn change(&mut self, next: Options) {
        let before = std::mem::replace(&mut self.now, next.clone());
        // Before the firewall opens.
        if next.blocked_ports != before.blocked_ports {
            self.block();
        }
        if next.blocked_peers != before.blocked_peers {
            self.block_peers();
        }
        if next.lan_broadcast != before.lan_broadcast
            && let Err(f) = self.net.tune("lan_broadcast", next.lan_broadcast.into())
        {
            eprintln!("linmin-supervisor: LAN broadcast: {f}");
        }
        let ports = ports::of_radmin(self.prefix);
        let moved = ports != self.ports;
        self.ports = ports;
        if next.firewall != before.firewall {
            self.show_firewall(if next.firewall { Extra::Working } else { Extra::Off });
            match self.net.set_firewall(next.firewall) {
                Ok(name) => {
                    self.firewall = next.firewall.then_some(name);
                    self.open_ports();
                }
                Err(f) => {
                    self.firewall = None;
                    self.show_firewall(failed(f));
                }
            }
        } else if moved {
            self.open_ports();
        }
        if moved || next.port_mapping != before.port_mapping {
            self.map();
        }
        if moved {
            self.since = Instant::now();
        }
    }

    fn look(&mut self) {
        let ports = ports::of_radmin(self.prefix);
        let changed = ports != self.ports;
        if changed || self.since.elapsed() > upnp::RENEW {
            self.ports = ports;
            self.open_ports();
            // Reloading the system's firewall may have dropped them.
            if !self.now.blocked_ports.is_empty() {
                self.block();
            }
            if !self.now.blocked_peers.is_empty() {
                self.block_peers();
            }
            self.map();
            self.since = Instant::now();
        }
    }

    fn block(&self) {
        let ports = &self.now.blocked_ports;
        let state = match self.net.block_ports(ports) {
            Ok(()) if ports.is_empty() => Extra::Off,
            Ok(()) => Extra::Active(ports.iter().map(u16::to_string).collect::<Vec<_>>().join(", ")),
            Err(f) => failed(f),
        };
        self.report.lock().unwrap().blocked = state;
    }

    fn block_peers(&self) {
        let peers = &self.now.blocked_peers;
        let state = match self.net.block_peers(peers) {
            Ok(()) if peers.is_empty() => Extra::Off,
            Ok(()) => Extra::Active(peers.len().to_string()),
            Err(f) => failed(f),
        };
        self.report.lock().unwrap().blocked_peers = state;
    }

    /// Radmin's own ports, in the firewall that is open.
    fn open_ports(&self) {
        let Some(name) = &self.firewall else { return };
        self.show_firewall(match self.net.open_ports(&self.ports) {
            Ok(()) => Extra::Active(name.clone()),
            Err(f) => failed(f),
        });
    }

    /// Extends the mapping, or makes a new one if there is none, the ports
    /// changed or the router forgot it.
    fn map(&mut self) {
        if !self.now.port_mapping {
            self.mapping = None;
            return self.show_mapping(Extra::Off);
        }
        if self.mapping.as_mut().is_some_and(|m| m.ports() == self.ports && m.renew().is_ok()) {
            return;
        }
        // The old one goes first: it may hold the same ports.
        self.mapping = None;
        if self.ports.is_empty() {
            let f = Fault::new(FaultCode::NoOpenPort, "Radmin is not listening on any port yet");
            return self.show_mapping(failed(f));
        }
        self.show_mapping(Extra::Working);
        match upnp::find_gateway().and_then(|g| Mapping::open(g, self.ports.clone())) {
            Ok(mapping) => {
                let router = mapping.outside();
                self.report.lock().unwrap().router = router;
                self.show_mapping(Extra::Active(mapping.describe()));
                self.mapping = Some(mapping);
            }
            Err(f) => self.show_mapping(failed(f)),
        }
    }

    fn show_firewall(&self, state: Extra) {
        self.report.lock().unwrap().firewall = state;
    }

    fn show_mapping(&self, state: Extra) {
        self.report.lock().unwrap().port_mapping = state;
    }
}

fn failed(f: Fault) -> Extra {
    eprintln!("linmin-supervisor: {f}");
    Extra::Failed(f)
}
