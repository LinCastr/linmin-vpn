//! The result of a health check, as facts. Wording is up to the front end.

use std::net::{IpAddr, Ipv4Addr};

use serde::{Deserialize, Serialize};

use crate::{Extra, Fault, FaultCode, Runtime};

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Health {
    pub findings: Vec<Finding>,
    pub peers: Vec<PeerHealth>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Good,
    /// Worth knowing; only the user can tell whether it matters.
    Note,
    /// Works, but not as well as it could, or could not be checked.
    Warning,
    Bad,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "check", content = "result", rename_all = "snake_case")]
pub enum Finding {
    /// The VPN is off, so there is not much to look at.
    VpnOff,
    Runtime(Runtime),
    /// `linmin-vpnd` answers, or why it does not.
    NetworkService(Option<Fault>),
    /// Whether Wine is kept apart from the user's files.
    Isolation { active: bool },
    Interface { up: bool, mtu: u32 },
    /// This machine's address on the VPN interface.
    Address(Option<Ipv4Addr>),
    /// Whether the Radmin service under Wine talks to us.
    RadminService { answers: bool },
    /// Whether traffic to peers leaves through the VPN, and if not, what
    /// address it leaves from.
    Route { elsewhere: Option<Ipv4Addr> },
    Firewall(Extra),
    PortMapping(Extra),
    Nat(Nat),
    /// Programs that wait for connections where peers cannot reach them. For
    /// most that is on purpose; for a game it is not.
    OutOfReach(Vec<Listener>),
    /// Programs that peers can connect to: the game, and maybe more than that.
    WithinReach(Vec<Listener>),
    /// The ports the user wants closed to peers.
    Blocked(Extra),
}

/// A program that waits for connections on some address of this machine.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Listener {
    /// Empty when it is another user's, such as a system service's.
    pub program: String,
    pub port: u16,
    pub address: IpAddr,
}

/// How the routers between here and the internet treat connections from outside.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Nat {
    /// This machine has the public address itself.
    None,
    /// The same outside port for every destination: direct connections work.
    Friendly,
    /// Another outside port for every destination: often only relays work.
    Strict,
    /// There is a second router (often the provider's) behind the first, so a
    /// port opened on the first is not reachable from the internet.
    Double,
    /// The test servers did not answer.
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PeerHealth {
    pub alias: String,
    pub ip: Ipv4Addr,
    /// `None` when Radmin did not say.
    pub channel: Option<Channel>,
    /// `None` when nothing came back. Windows ignores pings by default.
    pub ping: Option<Ping>,
    /// What Radmin itself measured.
    pub rtt_ms: Option<u32>,
    /// The largest packet that gets through, when that is less than the
    /// interface allows: bigger ones vanish.
    pub path_mtu: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Channel {
    Direct,
    /// Through a Famatech server.
    Relay,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Ping {
    pub average_ms: f32,
    pub loss_percent: u8,
    /// How much one answer's time differs from the next one's, on average.
    #[serde(default)]
    pub jitter_ms: f32,
}

/// The average difference between neighbours.
pub fn jitter(times: &[f32]) -> f32 {
    let steps = times.len().saturating_sub(1).max(1);
    times.windows(2).map(|w| (w[1] - w[0]).abs()).sum::<f32>() / steps as f32
}

impl Finding {
    pub fn verdict(&self) -> Verdict {
        use Verdict::{Bad, Good, Note, Warning};
        match self {
            Self::VpnOff => Warning,
            Self::Runtime(Runtime::Ready { .. }) => Good,
            Self::Runtime(Runtime::Installing { .. }) => Warning,
            Self::Runtime(_) => Bad,
            Self::NetworkService(fault) => if fault.is_none() { Good } else { Bad },
            Self::Isolation { active } => if *active { Good } else { Warning },
            Self::Interface { up, .. } => if *up { Good } else { Bad },
            Self::Address(ip) => if ip.is_some() { Good } else { Bad },
            Self::RadminService { answers } => if *answers { Good } else { Bad },
            Self::Route { elsewhere } => if elsewhere.is_none() { Good } else { Bad },
            Self::Firewall(Extra::Failed(_)) => Bad,
            Self::Firewall(Extra::Active(_)) | Self::PortMapping(Extra::Active(_)) => Good,
            Self::Firewall(_) | Self::PortMapping(_) => Warning,
            Self::Nat(Nat::None | Nat::Friendly) => Good,
            Self::Nat(_) => Warning,
            Self::OutOfReach(_) | Self::WithinReach(_) => Note,
            Self::Blocked(Extra::Active(_)) => Good,
            Self::Blocked(Extra::Off | Extra::Working) => Warning,
            Self::Blocked(Extra::Failed(_)) => Bad,
        }
    }

    /// Whether [`crate::Request::Tune`] can do something about it.
    pub fn tunable(&self) -> bool {
        match self {
            Self::Route { elsewhere } => elsewhere.is_some(),
            // Refused once is not refused for good.
            Self::Firewall(Extra::Failed(f)) => f.code == FaultCode::NotAuthorized,
            Self::Firewall(e) | Self::PortMapping(e) => *e == Extra::Off,
            _ => false,
        }
    }
}

impl PeerHealth {
    /// Games cope with a delay better than with one that keeps changing.
    pub fn unsteady(&self) -> bool {
        self.ping.is_some_and(|p| p.jitter_ms > 30.0)
    }

    pub fn verdict(&self) -> Verdict {
        let lossy = self.ping.is_some_and(|p| p.loss_percent > 5);
        if self.path_mtu.is_some() || lossy {
            Verdict::Bad
        } else if self.unsteady() || self.channel == Some(Channel::Relay) || (self.ping.is_none() && self.rtt_ms.is_none()) {
            Verdict::Warning
        } else {
            Verdict::Good
        }
    }
}

impl Health {
    /// The MTU that would let every packet through, if the current one does not.
    pub fn better_mtu(&self) -> Option<u32> {
        self.peers.iter().filter_map(|p| p.path_mtu).min()
    }

    pub fn tunable(&self) -> bool {
        self.better_mtu().is_some() || self.findings.iter().any(Finding::tunable)
    }

    pub fn verdict(&self) -> Verdict {
        let all = self.findings.iter().map(Finding::verdict).chain(self.peers.iter().map(PeerHealth::verdict));
        all.max().unwrap_or(Verdict::Good)
    }
}
