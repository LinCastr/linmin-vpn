//! Messages between the supervisor and the sandboxed Wine host it starts.
//!
//! One JSON object per line over the host's stdin and stdout. The host has no
//! bus, no supervisor socket and no privileges, so configuring the interface is
//! something it can only ask for.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

use linmin_ipc::{Display, Fault, Step};
use serde::{Deserialize, Serialize};

/// First line on the host's stdin.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    /// Runtime tree with `wine/` and `components/`.
    pub runtime: PathBuf,
    pub prefix: PathBuf,
    /// The verified Radmin installer, for a prefix that has no Radmin yet.
    pub installer: PathBuf,
    /// Unix socket the host opens; every connection gets its own relay.
    pub relay_socket: PathBuf,
}

/// Host to supervisor.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Event {
    /// What the start sequence is doing now.
    Step(Step),
    /// A change to the interface; answered with [`Order::Reply`].
    Net(NetOp),
    Ready(Ipv4Addr),
    WindowClosed,
    /// The session is over because of this. The host exits right after.
    Failed(Fault),
}

/// The only things that can happen to the interface on the host's behalf.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetOp {
    /// Create the interface with this MAC and bring it up.
    Open { mac: String },
    AddV4(Ipv4Addr),
    AddV6(Ipv6Addr),
    /// Remove every address.
    Flush,
}

/// Supervisor to host. End of file means [`Order::Stop`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Order {
    Reply(Result<(), Fault>),
    OpenWindow(Display),
    Stop,
}
