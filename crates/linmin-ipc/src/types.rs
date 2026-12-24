//! Requests, responses and the state snapshot.

use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::{Channel, Health};

/// Everything the front end may ask of the supervisor.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "method", content = "params", rename_all = "snake_case")]
pub enum Request {
    /// Version check.
    Hello,
    /// Current state. Cheap; the front end polls it.
    Snapshot,
    /// Looks for what may keep games from working. Takes up to a minute.
    CheckHealth,
    /// Does what can be done for this session about what a check found, and
    /// checks again.
    Tune,
    /// Turns the VPN on. Returns at once; progress shows in the snapshot.
    Start(Options),
    /// Applies other options, now if the VPN is on.
    Configure(Options),
    /// Turns the VPN off. Returns at once.
    Stop,
    /// Forgets the last failure, so the snapshot reads "off" again.
    ClearFailure,
    /// Fetches, verifies and installs the pinned runtime in the background.
    InstallRuntime,
    CreateNetwork { name: String, password: String, allow_without_password: bool },
    JoinNetwork {
        name: String,
        password: String,
        /// One of [`Request::PublicNetworks`]. Those have no password.
        #[serde(default)]
        public: bool,
    },
    UpdateNetwork {
        id: NetworkId,
        name: String,
        allow_without_password: bool,
        block_new_members: bool,
        new_password: Option<String>,
    },
    LeaveNetwork { id: NetworkId },
    DeleteNetwork { id: NetworkId },
    ApproveJoin { id: NetworkId, node: u64 },
    /// Removes a member, or turns down somebody who asked to join.
    KickMember { id: NetworkId, node: u64 },
    SetAdmin { id: NetworkId, node: u64, admin: bool },
    /// Disconnects from a network without leaving it, or connects again.
    SetNetworkEnabled { id: NetworkId, enabled: bool },
    /// The public networks with `filter` in their name.
    PublicNetworks { filter: String },
    /// The last messages of a chat. Asking also marks them as read here.
    Chat { with: ChatWith },
    SendChat { with: ChatWith, text: String },
    Rename { alias: String },
    /// One ping, for a front end that shows them live.
    Ping { ip: Ipv4Addr },
    /// What the last session and the Radmin service wrote. Has names and addresses.
    Logs,
    /// Starts over with a fresh Radmin installation, made on the next start. Only
    /// with the VPN off. The old one is kept for [`Request::UndoReset`].
    ResetRadmin {
        /// Stay the same machine to Radmin, with its name and networks.
        keep_identity: bool,
    },
    /// Brings back what the last reset put aside, in place of what is there now.
    UndoReset,
    /// Opens Radmin's own window. The service takes one GUI client at a time, so
    /// the native client stands down until that window closes.
    OpenRadminWindow { display: Display },
    /// Asks an idle supervisor to exit, so an updated one can take its place.
    Shutdown,
}

/// The other side of a chat: everybody in a network, or one person.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChatWith {
    Network(NetworkId),
    Node(u64),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Message {
    pub id: u64,
    /// Empty when the author is not known any more.
    pub author: String,
    /// Sent from this machine.
    pub mine: bool,
    /// Seconds since 1970, or 0 when the service did not say.
    pub time: i64,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PublicNetwork {
    pub name: String,
    pub members: u32,
}

/// What a session does besides connecting. All of it is undone at the end.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Options {
    /// Let Radmin peers through the local firewall.
    pub firewall: bool,
    /// Ask the router (UPnP) to forward Radmin's port, for direct connections.
    pub port_mapping: bool,
    /// Copy LAN broadcasts to the VPN, for games that search the LAN that way.
    pub lan_broadcast: bool,
    /// Ports of this machine that stay closed to peers, whatever the firewall says.
    pub blocked_ports: Vec<u16>,
    /// People who reach nothing here, by their address on the VPN.
    pub blocked_peers: Vec<Ipv4Addr>,
}

impl Default for Options {
    fn default() -> Self {
        Self { firewall: true, port_mapping: true, lan_broadcast: false, blocked_ports: Vec::new(), blocked_peers: Vec::new() }
    }
}

/// How one of the [`Options`] is doing.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", content = "detail", rename_all = "snake_case")]
pub enum Extra {
    #[default]
    Off,
    Working,
    /// The text says what exactly: which firewall, which ports.
    Active(String),
    /// The VPN works without it, but maybe not as well.
    Failed(Fault),
}

/// The end of a log file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Log {
    pub name: String,
    pub text: String,
}

/// The X display for the one feature that needs it. The cookie travels by value
/// because the sandboxed Wine cannot read the user's Xauthority file.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Display {
    pub name: String,
    #[serde(default)]
    pub xauthority: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "result", content = "data", rename_all = "snake_case")]
pub enum Response {
    Hello { version: String },
    Snapshot(Box<Snapshot>),
    Health(Health),
    /// How long the answer took, in milliseconds; `None` when none came in time.
    Ping(Option<f32>),
    Logs(Vec<Log>),
    PublicNetworks(Vec<PublicNetwork>),
    Chat(Vec<Message>),
    /// The request was accepted and has nothing to return.
    Done,
    Error(Fault),
}

/// A failure with a stable code for the front end to translate, and an English
/// message with the specifics for the log and for bug reports.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Fault {
    pub code: FaultCode,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FaultCode {
    /// The two sides speak different protocol versions.
    ProtocolMismatch,
    /// The supervisor could not be found, started or reached.
    SupervisorUnavailable,
    BadRequest,
    /// This Radmin installation has no window of its own (any more).
    WindowMissing,
    /// The runtime has not been downloaded yet.
    RuntimeMissing,
    /// A runtime file does not match its pinned checksum.
    RuntimeCorrupt,
    /// Download or installation of a component failed.
    InstallFailed,
    /// Wine could not create or update its prefix.
    PrefixFailed,
    /// The network helper is missing or did not answer.
    NetworkHelperUnavailable,
    /// Polkit refused, or the user closed its dialog.
    NotAuthorized,
    /// The interface could not be configured.
    NetworkFailed,
    /// Another Radmin session holds the interface.
    InterfaceBusy,
    /// The local firewall could not be opened.
    FirewallFailed,
    /// Radmin has no port open for others yet, so there is nothing to forward.
    NoOpenPort,
    /// No router on this network answers UPnP.
    NoGateway,
    /// The router refused to forward the port.
    PortMappingFailed,
    /// The Radmin service stopped.
    ServiceExited,
    /// The Radmin servers never registered this machine.
    HandshakeRejected,
    /// Registered, but the adapter never became ready.
    ServiceNotReady,
    /// The Radmin service inside the prefix is too old.
    UnsupportedVersion,
    /// The VPN is off, or the service pipe is not connected yet.
    NotConnected,
    /// The Radmin service refused a command; the number is its own code.
    Service(u32),
    Timeout,
    Internal,
}

impl Fault {
    pub fn new(code: FaultCode, message: impl Into<String>) -> Self {
        Self { code, message: message.into() }
    }
}

impl std::fmt::Display for Fault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Fault {}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", content = "detail", rename_all = "snake_case")]
pub enum Phase {
    #[default]
    Off,
    Starting(Step),
    On,
    Stopping,
    Failed(Fault),
}

/// Where a start is at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Step {
    CheckingRuntime,
    /// First run only.
    CreatingPrefix,
    /// First run only.
    InstallingRadmin,
    PreparingPrefix,
    CreatingInterface,
    ConfiguringAdapter,
    StartingService,
    /// The service is up and talks to the Radmin servers.
    Connecting,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", content = "detail", rename_all = "snake_case")]
pub enum Runtime {
    #[default]
    Missing,
    /// Bytes done and in total; a total of 0 means it is not known yet.
    Installing { done: u64, total: u64 },
    Ready { version: String },
    Broken(Fault),
}

/// Something that works, but not the way it should. Never silent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Notice {
    /// bubblewrap is missing or may not create namespaces here, so Wine runs
    /// without file system isolation.
    NoSandbox,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Snapshot {
    pub phase: Phase,
    pub runtime: Runtime,
    /// The runtime of an earlier version is there, and the one this version needs
    /// is not. Not a state of `runtime`: an app from before would not know it.
    #[serde(default)]
    pub runtime_outdated: bool,
    /// The VPN was on and is on its way back by itself.
    #[serde(default)]
    pub reconnecting: bool,
    /// This machine's address on the VPN.
    pub ip: Option<Ipv4Addr>,
    pub alias: String,
    /// `None` until the service has sent its state.
    pub networks: Option<Vec<Network>>,
    /// Peers the kernel has seen, for when `networks` is not available yet.
    pub seen: Vec<Ipv4Addr>,
    pub notices: Vec<Notice>,
    pub firewall: Extra,
    pub port_mapping: Extra,
    /// Whether [`Options::blocked_ports`] are closed. A supervisor from before
    /// they existed says nothing, which reads as `Off`.
    #[serde(default)]
    pub blocked: Extra,
    /// The same for [`Options::blocked_peers`].
    #[serde(default)]
    pub blocked_peers: Extra,
    /// There is something for [`Request::UndoReset`] to bring back.
    #[serde(default)]
    pub can_undo_reset: bool,
    /// Log file of the current or last session.
    pub log: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Network {
    pub id: NetworkId,
    pub name: String,
    pub allow_without_password: bool,
    pub block_new_members: bool,
    /// False when the service did not say how the two flags above are set.
    pub props_known: bool,
    pub can_delete: bool,
    pub last_admin: bool,
    /// This machine is an administrator of it.
    #[serde(default)]
    pub admin: bool,
    /// See [`Request::SetNetworkEnabled`].
    #[serde(default)]
    pub disabled: bool,
    /// It has a chat.
    #[serde(default)]
    pub chat: bool,
    /// Chat messages nobody looked at yet.
    #[serde(default)]
    pub unread: u32,
    pub nodes: Vec<Node>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Node {
    pub id: u64,
    pub alias: String,
    pub ip: Option<Ipv4Addr>,
    pub online: bool,
    /// The delay, measured by pinging it, or by Radmin if it does not answer pings.
    pub rtt_ms: Option<u32>,
    /// How this machine reaches it, when it is connected and Radmin said.
    #[serde(default)]
    pub channel: Option<Channel>,
    /// Asked to join and still waits for an administrator.
    pub applicant: bool,
    /// An administrator of the network it is listed under.
    #[serde(default)]
    pub admin: bool,
    /// Messages of the chat with only this person that nobody looked at yet.
    #[serde(default)]
    pub unread: u32,
}

/// A Radmin network GUID, as 32 lower-case hex digits on the wire.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(into = "String", try_from = "String")]
pub struct NetworkId(pub [u8; 16]);

impl std::fmt::Display for NetworkId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

impl From<NetworkId> for String {
    fn from(id: NetworkId) -> String {
        id.to_string()
    }
}

impl std::str::FromStr for NetworkId {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        if s.len() != 32 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("a network id has 32 hex digits".into());
        }
        let mut id = [0u8; 16];
        for (i, b) in id.iter_mut().enumerate() {
            *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(|e| e.to_string())?;
        }
        Ok(Self(id))
    }
}

impl TryFrom<String> for NetworkId {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        s.parse()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_id_round_trips_and_rejects_junk() {
        let id = NetworkId([0xab; 16]);
        assert_eq!(id.to_string().parse::<NetworkId>(), Ok(id));
        assert!("ab".parse::<NetworkId>().is_err());
        // 32 bytes, but not on char boundaries: must not panic.
        assert!("é".repeat(16).parse::<NetworkId>().is_err());
        assert!("+f".repeat(16).parse::<NetworkId>().is_err());
    }
}
