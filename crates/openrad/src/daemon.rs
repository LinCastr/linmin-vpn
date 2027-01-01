//! Shared per-user VPN service and bounded local control protocol.
#![cfg(any(unix, windows))]
#[cfg(windows)]
#[path = "platform/windows_pipe.rs"]
mod windows_pipe;
#[cfg(windows)]
#[path = "platform/windows_spawn.rs"]
mod windows_spawn;

use crate::{
    diagnostics::Diagnostics,
    early_log::{self, Stage},
    network::{MemberAction, NetworkPassword, NetworkRequest},
    protocol::Identity,
    runtime::{self, BlockDirection, BlockList, BroadcastSelection, Command, Snapshot, Update},
};
use anyhow::{anyhow, bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
#[cfg(unix)]
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::{
    fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    net::{UnixListener, UnixStream},
};
#[cfg(unix)]
use std::process::{Command as ProcessCommand, Stdio};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    net::Ipv4Addr,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{self, Sender, SyncSender},
        Arc, Mutex, MutexGuard, PoisonError, RwLock,
    },
    thread,
    time::{Duration, Instant},
};

const REQUEST_LIMIT: u64 = 64 * 1024;
const REPLY_LIMIT: u64 = 8 * 1024 * 1024;
const CONTROL_CONNECTION_LIMIT: usize = 32;
const COMMAND_QUEUE_LIMIT: usize = 128;
#[cfg(unix)]
const SOCKET: &str = "control.sock";

/// A self-hosted, protocol-compatible server chosen instead of the official one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomServer {
    pub host: Ipv4Addr,
    pub port: u16,
}
impl CustomServer {
    pub fn new(host: Ipv4Addr, port: u16) -> Result<Self> {
        let server = Self { host, port };
        server.validate()?;
        Ok(server)
    }
    fn validate(&self) -> Result<()> {
        ensure!(
            !self.host.is_unspecified() && !self.host.is_broadcast() && !self.host.is_multicast(),
            "Enter the server's IPv4 address"
        );
        ensure!(self.port != 0, "Enter a server port from 1 to 65535");
        Ok(())
    }
    /// Directory name of this server's identity slot inside the profile.
    fn slot(&self) -> String {
        format!("{}-{}", self.host, self.port)
    }
    pub fn address(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

/// Where new sessions go: registration host, control port and RSA modulus.
pub struct ServerEndpoint {
    pub host: String,
    pub port: u16,
    pub modulus: Vec<u8>,
}

const SERVER_FILE: &str = "server.json";

/// Read and validate a public modulus file before it is trusted for sessions.
pub fn read_modulus_file(path: &Path) -> Result<Vec<u8>> {
    let bytes = crate::file_io::read_bounded(path, 4096)
        .with_context(|| format!("Could not read the modulus file {}", path.display()))?;
    ensure!(!bytes.is_empty(), "public modulus size is invalid");
    crate::crypto::validate_modulus(&bytes)
        .context("The modulus file is not a valid OpenRad server modulus")?;
    Ok(bytes.to_vec())
}

#[derive(Clone)]
pub struct DataDir {
    pub path: PathBuf,
    /// The active server, cached at open and refreshed whenever the profile
    /// lock is taken, so identity reads and writes made under that lock always
    /// target the current server's identity slot.
    server: Arc<RwLock<Option<CustomServer>>>,
}
impl DataDir {
    pub fn open(override_path: Option<PathBuf>) -> Result<Self> {
        let path = match override_path {
            Some(path) => path,
            None => {
                #[cfg(unix)]
                let base = std::env::var_os("XDG_STATE_HOME")
                    .map(PathBuf::from)
                    .or_else(|| {
                        std::env::var_os("HOME")
                            .map(|home| PathBuf::from(home).join(".local/state"))
                    })
                    .context("Set HOME or use --data-dir")?;
                #[cfg(windows)]
                let base = std::env::var_os("LOCALAPPDATA")
                    .map(PathBuf::from)
                    .context("Set LOCALAPPDATA or use --data-dir")?;
                let canonical = base.join("openrad");
                let legacy = directories::ProjectDirs::from("org", "OpenRad", "openrad")
                    .map(|dirs| dirs.data_local_dir().to_path_buf());
                if !canonical.join("profile").exists() && !canonical.join("settings.json").exists()
                {
                    legacy
                        .filter(|path| path.join("settings.json").exists())
                        .unwrap_or(canonical)
                } else {
                    canonical
                }
            }
        };
        let path = if path.is_absolute() {
            path
        } else {
            std::env::current_dir()?.join(path)
        };
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        builder.mode(0o700);
        builder.create(&path)?;
        let path = path.canonicalize()?;
        let meta = fs::metadata(&path)?;
        ensure!(meta.is_dir(), "data path is not a directory");
        #[cfg(unix)]
        ensure!(
            meta.uid() == unsafe { libc::getuid() },
            "data directory must be owned by the current user"
        );
        #[cfg(unix)]
        ensure!(
            meta.mode() & 0o077 == 0,
            "data directory must have mode 0700: {}",
            path.display()
        );
        #[cfg(unix)]
        ensure!(
            path.join(SOCKET).as_os_str().len() < 100,
            "data directory path is too long for a Unix socket"
        );
        crate::output::secure_directory(&path)?;
        let dir = Self {
            path,
            server: Arc::default(),
        };
        dir.reload_server()?;
        Ok(dir)
    }
    fn read_server(&self) -> Result<Option<CustomServer>> {
        let path = self.path.join(SERVER_FILE);
        let Some(bytes) = crate::file_io::read_optional_bounded(&path, 4096)? else {
            return Ok(None);
        };
        let server = serde_json::from_slice::<CustomServer>(&bytes)
            .map_err(anyhow::Error::from)
            .and_then(|server| server.validate().map(|()| server))
            .with_context(|| {
                format!(
                    "Server settings at {} are invalid. Delete the file to use the official server; saved identities are kept",
                    path.display()
                )
            })?;
        Ok(Some(server))
    }
    fn reload_server(&self) -> Result<()> {
        let server = self.read_server()?;
        *self.server.write().unwrap_or_else(PoisonError::into_inner) = server;
        Ok(())
    }
    /// The custom server this profile uses, or None for the official server.
    pub fn server(&self) -> Option<CustomServer> {
        self.server
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
    /// Identities are only valid on the server that issued them, so each
    /// server keeps its own identity slot. The official server uses the
    /// profile root (unchanged from earlier releases); a custom server uses
    /// `servers/HOST-PORT`, with the same file or credential-store storage.
    pub fn identity_root(&self) -> PathBuf {
        match self.server() {
            None => self.path.clone(),
            Some(server) => self.path.join("servers").join(server.slot()),
        }
    }
    /// Resolve the active server and point this process's control sessions
    /// at its port. Call before provisioning or starting the service.
    pub fn use_server(&self) -> Result<ServerEndpoint> {
        let endpoint = match self.server() {
            None => ServerEndpoint {
                host: crate::DEFAULT_BOOTSTRAP_HOST.into(),
                port: crate::DEFAULT_CONTROL_PORT,
                modulus: self.load_modulus()?,
            },
            Some(server) => {
                let modulus = crate::file_io::read_optional_bounded(&self.modulus(), 4096)?
                    .context("The custom server's modulus file is missing. Choose the server again with its modulus file")?;
                crate::crypto::validate_modulus(&modulus)?;
                ServerEndpoint {
                    host: server.host.to_string(),
                    port: server.port,
                    modulus: modulus.to_vec(),
                }
            }
        };
        crate::set_control_port(endpoint.port);
        Ok(endpoint)
    }
    /// Switch to a custom server, or back to the official one with None.
    /// Hold the profile lock and the stopped-service lock. Only the server
    /// selection changes; every server's identity stays in its own slot, so
    /// switching back restores the previous identity untouched. A custom
    /// server needs a modulus the first time; later switches may reuse it.
    pub fn set_server(&self, change: Option<(CustomServer, Option<Vec<u8>>)>) -> Result<()> {
        let Some((server, modulus)) = change else {
            match fs::remove_file(self.path.join(SERVER_FILE)) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
            return self.reload_server();
        };
        server.validate()?;
        let slot = self.path.join("servers").join(server.slot());
        for directory in [self.path.join("servers"), slot.clone()] {
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            builder.mode(0o700);
            match builder.recursive(false).create(&directory) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error.into()),
            }
            let meta = fs::symlink_metadata(&directory)?;
            ensure!(
                meta.is_dir(),
                "Server folder {} is not a directory",
                directory.display()
            );
            crate::output::secure_directory(&directory)?;
        }
        match modulus {
            Some(modulus) => {
                crate::crypto::validate_modulus(&modulus)?;
                atomic_save(&slot.join("modulus.bin"), &modulus)?;
            }
            None => ensure!(
                crate::file_io::read_optional_bounded(&slot.join("modulus.bin"), 4096)?.is_some(),
                "Choose the server's modulus file"
            ),
        }
        atomic_save(&self.path.join(SERVER_FILE), &serde_json::to_vec(&server)?)?;
        self.reload_server()
    }
    #[cfg(unix)]
    pub fn socket(&self) -> PathBuf {
        self.path.join(SOCKET)
    }
    pub fn endpoint_exists(&self) -> bool {
        #[cfg(unix)]
        {
            self.socket().exists()
        }
        #[cfg(windows)]
        {
            windows_pipe::exists(&self.path)
        }
    }
    pub fn identity(&self) -> PathBuf {
        self.identity_root().join("profile/identity.json")
    }
    /// A private-profile marker, broken link or inaccessible file must not
    /// switch storage backends or authorize a second device registration. An
    /// interrupted CLI initialization can leave a profile without an identity.
    /// The loader reports that error instead of treating the profile as fresh.
    pub fn identity_file_present(&self) -> bool {
        match fs::symlink_metadata(self.identity()) {
            Ok(_) => true,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                match fs::symlink_metadata(self.identity_root().join("profile")) {
                    Ok(_) => true,
                    Err(error) => error.kind() != std::io::ErrorKind::NotFound,
                }
            }
            Err(error) => error.kind() != std::io::ErrorKind::NotFound,
        }
    }
    /// The official slot keeps the legacy `init --modulus` override inside
    /// `profile/`. A custom server's modulus sits beside its slot's `profile/`
    /// so that it never selects private-file identity storage by itself.
    pub fn modulus(&self) -> PathBuf {
        match self.server() {
            None => self.path.join("profile/modulus.bin"),
            Some(_) => self.identity_root().join("modulus.bin"),
        }
    }
    fn lock(&self) -> Result<File> {
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        let file = options.open(self.path.join("service.lock"))?;
        file.try_lock()
            .context("OpenRad service is already running for this profile")?;
        Ok(file)
    }
    /// Hold while replacing a profile to exclude a running VPN service.
    pub fn stopped_lock(&self) -> Result<File> {
        self.lock()
    }
    /// Recover a leftover socket only after proving no service owns this profile.
    pub fn cleanup_stopped_endpoint(&self) -> Result<bool> {
        let Ok(_lock) = self.lock() else {
            return Ok(false);
        };
        #[cfg(unix)]
        match fs::symlink_metadata(self.socket()) {
            Ok(meta) if meta.file_type().is_socket() => fs::remove_file(self.socket())?,
            Ok(_) => bail!(
                "refusing to remove non-socket at {}",
                self.socket().display()
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        Ok(!self.endpoint_exists())
    }
    pub fn load_identity(&self) -> Result<Identity> {
        if !self.identity_file_present() {
            let entry = self.entry()?;
            let secret = zeroize::Zeroizing::new(entry.get_secret().map_err(|_| {
                anyhow!("Could not read the saved identity. Unlock your credential store; your identity has not been replaced.")
            })?);
            ensure!(secret.as_slice() != b"openrad-provisioning-pending-v1",
                "An earlier registration did not finish saving. Import a saved identity to recover; OpenRad will not create another identity automatically.");
            return Identity::from_secret(&secret);
        }
        Identity::load(&self.identity()).with_context(|| {
            format!(
                "No saved identity at {}. Run `openrad init` first",
                self.identity().display()
            )
        })
    }
    fn load_modulus(&self) -> Result<Vec<u8>> {
        if let Some(bytes) = crate::file_io::read_optional_bounded(&self.modulus(), 4096)? {
            ensure!(!bytes.is_empty(), "public modulus size is invalid");
            Ok(bytes.to_vec())
        } else {
            Ok(crate::SERVER_MODULUS.to_vec())
        }
    }
    pub fn entry(&self) -> Result<keyring::Entry> {
        Ok(keyring::Entry::new(
            "org.openrad.desktop",
            &self.identity_root().to_string_lossy(),
        )?)
    }
    pub fn save_identity(&self, identity: &Identity) -> Result<()> {
        let secret = zeroize::Zeroizing::new(serde_json::to_vec(identity)?);
        if self.identity_file_present() {
            atomic_save(&self.identity(), &secret)
        } else {
            self.entry()?.set_secret(&secret).map_err(|_| anyhow!(
                "Could not save the identity in the credential store. Keep this window open, unlock your keyring, then retry."
            ))
        }
    }
    pub fn profile_lock(&self) -> Result<File> {
        let file = self.profile_lock_file()?;
        file.lock()?;
        self.reload_server()?;
        Ok(file)
    }
    /// Desktop operations must fail visibly instead of waiting indefinitely
    /// for another frontend to finish changing the identity.
    pub fn try_profile_lock(&self) -> Result<File> {
        let file = self.profile_lock_file()?;
        file.try_lock()
            .context("Another frontend is changing this identity. Try again shortly.")?;
        self.reload_server()?;
        Ok(file)
    }
    fn profile_lock_file(&self) -> Result<File> {
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        let file = options.open(self.path.join("identity.lock"))?;
        Ok(file)
    }
    pub fn preferences(&self) -> Result<ServicePreferences> {
        let path = self.path.join("service.json");
        let Some(bytes) = crate::file_io::read_optional_bounded(&path, 64 * 1024)? else {
            return Ok(ServicePreferences::default());
        };
        let preferences: ServicePreferences = serde_json::from_slice(&bytes)?;
        preferences.validate()?;
        Ok(preferences)
    }
    pub fn save_preferences(&self, preferences: &ServicePreferences) -> Result<()> {
        preferences.validate()?;
        atomic_save(
            &self.path.join("service.json"),
            &serde_json::to_vec(preferences)?,
        )
    }
}

/// Atomic private writes also preserve the previous identity on storage errors.
fn atomic_save(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
    let temporary = path.with_extension(format!(
        "{}-{}.tmp",
        std::process::id(),
        rand::random::<u64>()
    ));
    let result = (|| -> Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        let mut file = options.open(&temporary)?;
        std::io::Write::write_all(&mut file, bytes)?;
        file.sync_all()?;
        fs::rename(&temporary, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    result
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ServicePreferences {
    pub interface_name: String,
    pub force_relay: bool,
    pub auto_reconnect: bool,
    pub reconnect_attempts: u32,
    pub reconnect_base_delay_seconds: u64,
    pub traffic_peers: Option<std::collections::BTreeSet<u64>>,
    pub broadcast_peer: Option<u64>,
    /// None migrates the legacy single-recipient preference on first use.
    pub broadcast_peers: Option<BroadcastSelection>,
    /// Stealth-blocked virtual addresses; applied live, without reconnecting.
    pub blocked: BlockList,
}
impl Default for ServicePreferences {
    fn default() -> Self {
        Self {
            interface_name: crate::tap::DEFAULT_LINUX_INTERFACE_NAME.into(),
            force_relay: false,
            auto_reconnect: true,
            reconnect_attempts: 3,
            reconnect_base_delay_seconds: 2,
            traffic_peers: None,
            broadcast_peer: None,
            broadcast_peers: None,
            blocked: BlockList::new(),
        }
    }
}
impl ServicePreferences {
    fn validate(&self) -> Result<()> {
        crate::tap::validate_linux_interface_name(&self.interface_name)?;
        ensure!(
            self.broadcast_peer != Some(0)
                && self.broadcast_peers.as_ref().is_none_or(|selection| {
                    selection
                        .peers()
                        .is_none_or(|peers| peers.len() <= 1024 && !peers.contains(&0))
                })
                && (1..=10).contains(&self.reconnect_attempts)
                && (1..=30).contains(&self.reconnect_base_delay_seconds)
                && self
                    .traffic_peers
                    .as_ref()
                    .is_none_or(|peers| peers.len() <= 1024 && !peers.contains(&0))
                && self.blocked.len() <= runtime::MAX_BLOCKED_ADDRESSES
                && self
                    .blocked
                    .keys()
                    .all(|address| runtime::validate_block_address(*address).is_ok()),
            "Settings are out of range"
        );
        Ok(())
    }
    pub fn broadcast_selection(&self) -> BroadcastSelection {
        self.broadcast_peers.clone().unwrap_or_else(|| {
            self.broadcast_peer.map_or(BroadcastSelection::All, |rid| {
                BroadcastSelection::Include(std::collections::BTreeSet::from([rid]))
            })
        })
    }
    pub fn set_broadcast_selection(&mut self, selection: BroadcastSelection) {
        self.broadcast_peer = match &selection {
            BroadcastSelection::Include(peers) if peers.len() == 1 => peers.first().copied(),
            _ => None,
        };
        self.broadcast_peers = Some(selection);
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum Request {
    Status,
    Networks,
    Peers,
    Search {
        query: String,
        cursor: u64,
    },
    Join {
        name: String,
        password: Option<NetworkPassword>,
    },
    Create {
        name: String,
        password: NetworkPassword,
    },
    Leave {
        network: String,
    },
    Delete {
        network: String,
    },
    Member {
        network: String,
        member: u64,
        action: MemberActionWire,
    },
    Enable {
        network: String,
        enabled: bool,
    },
    Update {
        network: String,
        name: String,
        allow_without_password: bool,
        block_new_members: bool,
        password: Option<NetworkPassword>,
    },
    /// Sends a chat record built by `chat::request`.
    Chat {
        record: Vec<u8>,
    },
    RetryPeers,
    RetryInterface,
    /// Linux: the TAP descriptor travels as SCM_RIGHTS data with this request.
    AttachInterface,
    Ping {
        peer: u64,
    },
    Rename {
        node_name: String,
    },
    BroadcastPeer {
        target: Option<String>,
    },
    BroadcastPeers {
        targets: Option<Vec<String>>,
        #[serde(default)]
        exclude: bool,
    },
    /// Stealth-block a virtual address, or change its direction.
    Block {
        address: String,
        direction: BlockDirection,
    },
    Unblock {
        address: String,
    },
    BlockList,
    Configure {
        preferences: ServicePreferences,
    },
    #[cfg(target_os = "linux")]
    SetInterfaceName {
        name: String,
    },
    Reconnect,
    Stop,
}
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemberActionWire {
    Kick,
    GrantAdmin,
    RevokeAdmin,
    Approve,
}
impl From<MemberActionWire> for MemberAction {
    fn from(value: MemberActionWire) -> Self {
        match value {
            MemberActionWire::Kick => Self::Kick,
            MemberActionWire::GrantAdmin => Self::GrantAdmin,
            MemberActionWire::RevokeAdmin => Self::RevokeAdmin,
            MemberActionWire::Approve => Self::Approve,
        }
    }
}
impl Request {
    pub fn from_runtime(command: Command) -> Result<Self> {
        Ok(match command {
            Command::Search { query, cursor } => Self::Search { query, cursor },
            Command::Ping { peer } => Self::Ping { peer },
            Command::RetryPeers => Self::RetryPeers,
            Command::RetryInterface => Self::RetryInterface,
            Command::AttachInterface(_) => {
                bail!("interface descriptors are attached with `attach_interface`")
            }
            Command::Join(name) => Self::Join {
                name,
                password: None,
            },
            Command::Leave(network) => Self::Leave { network },
            Command::Network(request) => match request {
                NetworkRequest::Join { name, password } => Self::Join { name, password },
                NetworkRequest::Create { name, password } => Self::Create { name, password },
                NetworkRequest::Leave { network } => Self::Leave { network },
                NetworkRequest::Delete { network } => Self::Delete { network },
                NetworkRequest::Member {
                    network,
                    member,
                    action,
                } => Self::Member {
                    network,
                    member,
                    action: match action {
                        MemberAction::Kick => MemberActionWire::Kick,
                        MemberAction::GrantAdmin => MemberActionWire::GrantAdmin,
                        MemberAction::RevokeAdmin => MemberActionWire::RevokeAdmin,
                        MemberAction::Approve => MemberActionWire::Approve,
                    },
                },
                NetworkRequest::Enable { network, enabled } => Self::Enable { network, enabled },
                NetworkRequest::Update { network, name, allow_without_password, block_new_members, password } => {
                    Self::Update { network, name, allow_without_password, block_new_members, password }
                }
            },
            Command::Chat(record) => Self::Chat { record },
            Command::Tagged { .. } => bail!("unsupported control command"),
        })
    }
}
#[derive(Serialize, Deserialize)]
pub struct Reply {
    pub ok: bool,
    pub message: String,
    pub data: Value,
}
impl Reply {
    fn ok(message: impl Into<String>, data: Value) -> Self {
        Self {
            ok: true,
            message: message.into(),
            data,
        }
    }
    fn error(message: impl Into<String>) -> Self {
        Self {
            ok: false,
            message: message.into(),
            data: Value::Null,
        }
    }
}

fn resolve_broadcast_peer(
    target: &str,
    own_rid: u64,
    snapshot: Option<&Snapshot>,
) -> Result<Option<u64>> {
    if target == "0.0.0.0" {
        return Ok(None);
    }
    if let Ok(peer) = target.parse::<u64>() {
        ensure!(
            peer != 0 && peer != own_rid,
            "Broadcast peer RID must be nonzero and belong to another device"
        );
        return Ok(Some(peer));
    }
    let snapshot = snapshot.context("Connect before selecting a broadcast peer by name or IP; a RID can be saved while disconnected")?;
    let ip = target.parse::<std::net::Ipv4Addr>().ok();
    let mut matches = snapshot.peers.values().filter(|view| {
        view.peer.rid != own_rid
            && ip.map_or_else(|| view.peer.name == target, |ip| view.peer.vip == ip)
    });
    let peer = matches.next().map(|view| view.peer.rid);
    ensure!(
        peer.is_some() && matches.next().is_none(),
        "Broadcast peer not found or ambiguous; use its RID from `openrad peers`"
    );
    Ok(peer)
}

fn broadcast_peer_reply(selection: BroadcastSelection) -> Reply {
    let peer = match &selection {
        BroadcastSelection::Include(peers) if peers.len() == 1 => peers.first().copied(),
        _ => None,
    };
    let message = match &selection {
        BroadcastSelection::All => "Outgoing broadcasts: all peers".to_owned(),
        BroadcastSelection::Include(_) if peer.is_some() => {
            format!("Outgoing broadcasts: RID {peer}", peer = peer.unwrap())
        }
        BroadcastSelection::Include(peers) => format!(
            "Outgoing broadcasts: only RIDs {}",
            peers
                .iter()
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        ),
        BroadcastSelection::Exclude(peers) => format!(
            "Outgoing broadcasts: excluding RIDs {}",
            peers
                .iter()
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        ),
    };
    Reply::ok(
        message,
        json!({"broadcast_peer": peer, "broadcast_peers": selection}),
    )
}

fn resolve_broadcast_selection(
    targets: &[String],
    exclude: bool,
    own_rid: u64,
    snapshot: Option<&Snapshot>,
) -> Result<BroadcastSelection> {
    ensure!(
        targets.len() <= 1024
            && targets
                .iter()
                .all(|target| !target.is_empty() && target.len() <= 256),
        "Broadcast selection supports at most 1024 peers; each target must contain 1 to 256 bytes"
    );
    if targets.is_empty() || targets == ["0.0.0.0"] {
        ensure!(
            !exclude,
            "Specify peers to exclude from outgoing broadcasts"
        );
        return Ok(BroadcastSelection::All);
    }
    let peers = targets
        .iter()
        .map(|target| {
            resolve_broadcast_peer(target, own_rid, snapshot)?
                .context("Use 0.0.0.0 alone to restore all broadcast peers")
        })
        .collect::<Result<std::collections::BTreeSet<_>>>()?;
    Ok(if exclude {
        BroadcastSelection::Exclude(peers)
    } else {
        BroadcastSelection::Include(peers)
    })
}

/// Query or save the shared policy without starting or reconnecting the VPN.
pub fn broadcast_peer(dir: &DataDir, target: Option<String>) -> Result<Reply> {
    broadcast_peers(dir, target.map(|target| vec![target]), false)
}

pub fn broadcast_peers(
    dir: &DataDir,
    targets: Option<Vec<String>>,
    exclude: bool,
) -> Result<Reply> {
    if dir.endpoint_exists() {
        return request(dir, &Request::BroadcastPeers { targets, exclude });
    }
    let _profile_lock = dir.try_profile_lock()?;
    let _service_lock = dir.stopped_lock()?;
    let mut preferences = dir.preferences()?;
    if let Some(targets) = targets {
        preferences
            .set_broadcast_selection(resolve_broadcast_selection(&targets, exclude, 0, None)?);
        dir.save_preferences(&preferences)?;
    } else {
        ensure!(
            !exclude,
            "Specify peers to exclude from outgoing broadcasts"
        );
    }
    Ok(broadcast_peer_reply(preferences.broadcast_selection()))
}

/// A stealth-block edit; `None` direction removes the address.
pub type BlockChange = (String, Option<BlockDirection>);

fn parse_block_address(address: &str) -> Result<std::net::Ipv4Addr> {
    let address = address
        .trim()
        .parse()
        .map_err(|_| anyhow!("Enter a peer's VPN IPv4 address"))?;
    runtime::validate_block_address(address)?;
    Ok(address)
}

fn apply_block_change(blocked: &mut BlockList, (address, direction): &BlockChange) -> Result<()> {
    let address = parse_block_address(address)?;
    match direction {
        Some(direction) => {
            ensure!(
                blocked.contains_key(&address) || blocked.len() < runtime::MAX_BLOCKED_ADDRESSES,
                "Stealth block supports at most 1024 addresses"
            );
            blocked.insert(address, *direction);
        }
        None => {
            ensure!(
                blocked.remove(&address).is_some(),
                "This address is not blocked"
            );
        }
    }
    Ok(())
}

fn block_reply(blocked: &BlockList) -> Reply {
    let message = if blocked.is_empty() {
        "Stealth block: no addresses".to_owned()
    } else {
        format!("Stealth block: {} addresses", blocked.len())
    };
    Reply::ok(message, json!({ "blocked": blocked }))
}

/// Query or edit the stealth-block list. A running service applies it live;
/// otherwise the saved preferences are edited directly.
pub fn stealth_block(dir: &DataDir, change: Option<BlockChange>) -> Result<Reply> {
    if dir.endpoint_exists() {
        return request(
            dir,
            &match change {
                Some((address, Some(direction))) => Request::Block { address, direction },
                Some((address, None)) => Request::Unblock { address },
                None => Request::BlockList,
            },
        );
    }
    let _profile_lock = dir.try_profile_lock()?;
    let _service_lock = dir.stopped_lock()?;
    let mut preferences = dir.preferences()?;
    if let Some(change) = change {
        apply_block_change(&mut preferences.blocked, &change)?;
        dir.save_preferences(&preferences)?;
    }
    Ok(block_reply(&preferences.blocked))
}

#[cfg(unix)]
fn limit_read(stream: &UnixStream, timeout: Duration) -> std::io::Result<()> {
    match stream.set_read_timeout(Some(timeout)) {
        // macOS refuses this once both directions are closed. What the other end
        // sent is still there, and reading it cannot block any more.
        Err(e) if cfg!(target_os = "macos") && e.raw_os_error() == Some(libc::EINVAL) => Ok(()),
        result => result,
    }
}

#[cfg(unix)]
fn read_bounded(
    stream: &mut UnixStream,
    limit: u64,
    timeout: Duration,
) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    let until = Instant::now() + timeout;
    let mut data = zeroize::Zeroizing::new(Vec::new());
    let mut buffer = zeroize::Zeroizing::new([0; 8192]);
    loop {
        let remaining = until.saturating_duration_since(Instant::now());
        ensure!(!remaining.is_zero(), "service request timed out");
        limit_read(stream, remaining)?;
        let length = match stream.read(buffer.as_mut_slice()) {
            Ok(length) => length,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        };
        if length == 0 {
            break;
        }
        data.extend_from_slice(&buffer[..length]);
        ensure!(
            data.len() as u64 <= limit,
            "local control message too large"
        );
    }
    Ok(data)
}
#[cfg(unix)]
fn write_bounded(stream: &mut UnixStream, mut bytes: &[u8], timeout: Duration) -> Result<()> {
    let until = Instant::now() + timeout;
    while !bytes.is_empty() {
        let remaining = until.saturating_duration_since(Instant::now());
        ensure!(!remaining.is_zero(), "service request timed out");
        stream.set_write_timeout(Some(remaining))?;
        match stream.write(bytes) {
            Ok(0) => bail!("service closed the control connection"),
            Ok(length) => bytes = &bytes[length..],
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}
/// macOS has no such flag: there each descriptor is marked right after arrival.
#[cfg(target_os = "linux")]
const RECEIVE_FLAGS: i32 = libc::MSG_CMSG_CLOEXEC;
#[cfg(target_os = "macos")]
const RECEIVE_FLAGS: i32 = 0;

/// Like `read_bounded`, but keeps one SCM_RIGHTS descriptor sent with the
/// request. Extra or truncated descriptor transfers are closed and rejected.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn read_bounded_with_descriptor(
    stream: &mut UnixStream,
    limit: u64,
    timeout: Duration,
) -> Result<(zeroize::Zeroizing<Vec<u8>>, Option<std::os::fd::OwnedFd>)> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    let until = Instant::now() + timeout;
    let mut data = zeroize::Zeroizing::new(Vec::new());
    let mut buffer = zeroize::Zeroizing::new([0u8; 8192]);
    let mut descriptors: Vec<OwnedFd> = Vec::new();
    loop {
        let remaining = until.saturating_duration_since(Instant::now());
        ensure!(!remaining.is_zero(), "service request timed out");
        limit_read(stream, remaining)?;
        let mut iov = libc::iovec {
            iov_base: buffer.as_mut_ptr().cast(),
            iov_len: buffer.len(),
        };
        let mut control = [0usize; 8];
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = std::mem::size_of_val(&control) as _;
        // SAFETY: msg points at live iovec/control buffers for this call only.
        let length = unsafe { libc::recvmsg(stream.as_raw_fd(), &mut msg, RECEIVE_FLAGS) };
        if length < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error.into());
        }
        // recvmsg installs every delivered descriptor; own them all first so
        // any later rejection closes them.
        unsafe {
            let mut c = libc::CMSG_FIRSTHDR(&msg);
            while !c.is_null() {
                if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
                    let bytes = ((*c).cmsg_len as usize).saturating_sub(libc::CMSG_LEN(0) as usize);
                    for index in 0..bytes / std::mem::size_of::<RawFd>() {
                        let fd =
                            std::ptr::read_unaligned(libc::CMSG_DATA(c).cast::<RawFd>().add(index));
                        #[cfg(target_os = "macos")]
                        libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
                        descriptors.push(OwnedFd::from_raw_fd(fd));
                    }
                }
                c = libc::CMSG_NXTHDR(&msg, c);
            }
        }
        ensure!(
            descriptors.len() <= 1 && msg.msg_flags & libc::MSG_CTRUNC == 0,
            "invalid descriptor transfer"
        );
        if length == 0 {
            break;
        }
        data.extend_from_slice(&buffer[..length as usize]);
        ensure!(
            data.len() as u64 <= limit,
            "local control message too large"
        );
    }
    Ok((data, descriptors.pop()))
}

/// Hand a terminal-authorized TAP descriptor to the running service.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn attach_interface(dir: &DataDir, file: File) -> Result<Reply> {
    let timeout = Duration::from_secs(10);
    let until = Instant::now() + timeout;
    let mut stream =
        connect_control(dir, until).context("Service is stopped. Run `openrad start` first")?;
    let payload = serde_json::to_vec(&Request::AttachInterface)?;
    send_with_descriptor(&mut stream, &payload, &file, timeout)?;
    drop(file); // The service now holds its own copy.
    stream.shutdown(std::net::Shutdown::Write)?;
    let bytes = read_bounded(
        &mut stream,
        REPLY_LIMIT,
        until.saturating_duration_since(Instant::now()),
    )?;
    ensure!(!bytes.is_empty(), "service closed the control connection");
    Ok(serde_json::from_slice(&bytes)?)
}
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn send_with_descriptor(
    stream: &mut UnixStream,
    payload: &[u8],
    file: &File,
    timeout: Duration,
) -> Result<()> {
    use std::os::fd::AsRawFd;
    ensure!(!payload.is_empty(), "empty control request");
    let mut iov = libc::iovec {
        iov_base: payload.as_ptr().cast_mut().cast(),
        iov_len: payload.len(),
    };
    let mut control = [0usize; 8];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    let fd_size = std::mem::size_of::<std::os::fd::RawFd>() as u32;
    stream.set_write_timeout(Some(timeout))?;
    // SAFETY: the control buffer is large enough for one descriptor record,
    // sendmsg only reads the payload, and every pointer refers to live buffers.
    let sent = unsafe {
        msg.msg_controllen = libc::CMSG_SPACE(fd_size) as _;
        let c = libc::CMSG_FIRSTHDR(&msg);
        (*c).cmsg_level = libc::SOL_SOCKET;
        (*c).cmsg_type = libc::SCM_RIGHTS;
        (*c).cmsg_len = libc::CMSG_LEN(fd_size) as _;
        std::ptr::write_unaligned(libc::CMSG_DATA(c).cast(), file.as_raw_fd());
        libc::sendmsg(stream.as_raw_fd(), &msg, libc::MSG_NOSIGNAL)
    };
    ensure!(
        sent > 0,
        "could not pass the interface descriptor: {}",
        std::io::Error::last_os_error()
    );
    // The small request normally fits one send; finish any remainder.
    write_bounded(stream, &payload[sent as usize..], timeout)
}

#[cfg(unix)]
pub fn request(dir: &DataDir, command: &Request) -> Result<Reply> {
    request_with_timeout(dir, command, Duration::from_secs(35))
}

#[cfg(target_os = "linux")]
fn connect_control(dir: &DataDir, until: Instant) -> Result<UnixStream> {
    use std::os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::ffi::OsStrExt,
    };
    // A blocking Unix connect can hang on a full service backlog before socket
    // read/write timeouts apply. Poll it within the same request deadline.
    let raw = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if raw < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: the newly created descriptor is owned only by this guard.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    address.sun_family = libc::AF_UNIX as _;
    let socket = dir.socket();
    let path = socket.as_os_str().as_bytes();
    ensure!(
        path.len() < address.sun_path.len(),
        "control socket path is too long"
    );
    for (target, byte) in address.sun_path.iter_mut().zip(path) {
        *target = *byte as _;
    }
    loop {
        ensure!(Instant::now() < until, "service request timed out");
        // SAFETY: pointer/size describe the initialized sockaddr_un; the path
        // fits its zero-terminated field and the fd stays owned above.
        let result = unsafe {
            libc::connect(
                fd.as_raw_fd(),
                (&address as *const libc::sockaddr_un).cast(),
                std::mem::size_of_val(&address) as _,
            )
        };
        if result == 0 {
            break;
        }
        let error = std::io::Error::last_os_error();
        match error.raw_os_error() {
            Some(libc::EISCONN) => break,
            // AF_UNIX reports a full listen backlog as EAGAIN, without queuing
            // the connect. Retrying here cannot duplicate an accepted request.
            Some(libc::EAGAIN | libc::EINTR) => {
                thread::sleep(
                    until
                        .saturating_duration_since(Instant::now())
                        .min(Duration::from_millis(10)),
                );
            }
            Some(libc::EINPROGRESS | libc::EALREADY) => {
                let mut poll = libc::pollfd {
                    fd: fd.as_raw_fd(),
                    events: libc::POLLOUT,
                    revents: 0,
                };
                let millis = until
                    .saturating_duration_since(Instant::now())
                    .as_millis()
                    .clamp(1, 50) as i32;
                let result = unsafe { libc::poll(&mut poll, 1, millis) };
                if result < 0
                    && std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted
                {
                    return Err(std::io::Error::last_os_error().into());
                }
            }
            _ => return Err(error.into()),
        }
    }
    let stream = UnixStream::from(fd);
    stream.set_nonblocking(false)?;
    Ok(stream)
}

#[cfg(all(unix, not(target_os = "linux")))]
fn connect_control(dir: &DataDir, _until: Instant) -> Result<UnixStream> {
    Ok(UnixStream::connect(dir.socket())?)
}

#[cfg(unix)]
pub fn request_with_timeout(dir: &DataDir, command: &Request, timeout: Duration) -> Result<Reply> {
    ensure!(!timeout.is_zero(), "service request timed out");
    let until = Instant::now() + timeout;
    let mut stream =
        connect_control(dir, until).context("Service is stopped. Run `openrad start` first")?;
    stream.set_read_timeout(Some(timeout))?;
    let payload = zeroize::Zeroizing::new(serde_json::to_vec(command)?);
    ensure!(
        payload.len() as u64 <= REQUEST_LIMIT,
        "local control message too large"
    );
    write_bounded(
        &mut stream,
        &payload,
        until
            .saturating_duration_since(Instant::now())
            .min(Duration::from_secs(5)),
    )?;
    stream.shutdown(std::net::Shutdown::Write)?;
    let mut bytes = Vec::new();
    let mut buffer = [0; 8192];
    loop {
        let remaining = until.saturating_duration_since(Instant::now());
        ensure!(!remaining.is_zero(), "service request timed out");
        limit_read(&stream, remaining)?;
        let length = stream.read(&mut buffer)?;
        if length == 0 {
            break;
        }
        bytes.extend_from_slice(&buffer[..length]);
        ensure!(
            bytes.len() as u64 <= REPLY_LIMIT,
            "local control message too large"
        );
    }
    ensure!(!bytes.is_empty(), "service closed the control connection");
    Ok(serde_json::from_slice(&bytes)?)
}

#[cfg(windows)]
pub fn request(dir: &DataDir, command: &Request) -> Result<Reply> {
    request_with_timeout(dir, command, Duration::from_secs(35))
}

#[cfg(windows)]
pub fn request_with_timeout(dir: &DataDir, command: &Request, timeout: Duration) -> Result<Reply> {
    let until = Instant::now() + timeout;
    let mut stream =
        windows_pipe::Connection::connect_timeout(&dir.path, timeout.min(Duration::from_secs(5)))
            .context("Service is stopped. Run `openrad start` first")?;
    let payload = zeroize::Zeroizing::new(serde_json::to_vec(command)?);
    ensure!(
        payload.len() as u64 <= REQUEST_LIMIT,
        "local control message too large"
    );
    stream.write_message(
        &payload,
        until
            .saturating_duration_since(Instant::now())
            .min(Duration::from_secs(5)),
    )?;
    let bytes =
        stream.read_message(REPLY_LIMIT, until.saturating_duration_since(Instant::now()))?;
    stream.acknowledge()?;
    Ok(serde_json::from_slice(&bytes)?)
}

// The public Reply remains a JSON Value for API callers. IPC can serialize
// this owned capture directly, without building an intermediate Value tree.
#[derive(Serialize)]
struct StatusSnapshot {
    phase: &'static str,
    rid: u64,
    node_name: Option<String>,
    process_id: u32,
    preferences: ServicePreferences,
    interface_disabled: bool,
    error: Option<String>,
    #[serde(serialize_with = "serialize_status_snapshot")]
    snapshot: Option<Arc<Snapshot>>,
}
fn serialize_status_snapshot<S>(
    snapshot: &Option<Arc<Snapshot>>,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    snapshot.as_deref().serialize(serializer)
}
#[derive(Serialize)]
struct StatusReply<'a> {
    ok: bool,
    message: &'static str,
    data: &'a StatusSnapshot,
}

struct State {
    identity: Option<Identity>,
    preferences: ServicePreferences,
    broadcast_policy: runtime::BroadcastPolicy,
    block_policy: runtime::BlockPolicy,
    restart: bool,
    phase: &'static str,
    error: Option<String>,
    snapshot: Option<Arc<Snapshot>>,
    sender: Option<SyncSender<Command>>,
    session_stop: Option<Arc<AtomicBool>>,
    pending: BTreeMap<u64, Sender<Reply>>,
}
struct Shared {
    state: Mutex<State>,
    /// Serializes read-modify-write changes to persisted settings and identity.
    /// They hit the disk or credential store, which can be slow or wait on the
    /// user; `state` must stay free for the engine, which publishes through it.
    config: Mutex<()>,
    shutdown: AtomicBool,
    next_id: AtomicU64,
    rid: u64,
    directory: Option<DataDir>,
    disable_interface: bool,
    /// One-shot: the first session waits for a terminal-authorized interface.
    await_interface: AtomicBool,
}
impl Shared {
    fn new(id: &Identity, disable_interface: bool) -> Self {
        Self {
            state: Mutex::new(State {
                identity: Some(id.clone()),
                preferences: ServicePreferences::default(),
                broadcast_policy: runtime::BroadcastPolicy::default(),
                block_policy: runtime::BlockPolicy::default(),
                restart: false,
                phase: "connecting",
                error: None,
                snapshot: None,
                sender: None,
                session_stop: None,
                pending: BTreeMap::new(),
            }),
            config: Mutex::new(()),
            shutdown: AtomicBool::new(false),
            next_id: AtomicU64::new(1),
            rid: id.rid,
            directory: None,
            disable_interface,
            await_interface: AtomicBool::new(false),
        }
    }
    /// A panic on another thread must not turn every later request, and the
    /// engine's own status updates, into panics. The state is plain data whose
    /// fields are each valid on their own.
    fn lock_state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
    fn lock_config(&self) -> MutexGuard<'_, ()> {
        self.config.lock().unwrap_or_else(PoisonError::into_inner)
    }
    fn stop(&self) {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(stop) = &self.lock_state().session_stop {
            stop.store(true, Ordering::Relaxed);
        }
    }
    fn publish_session(
        &self,
        sender: SyncSender<Command>,
        session_stop: Arc<AtomicBool>,
        fallback: &Identity,
    ) -> Option<(Identity, ServicePreferences)> {
        let mut state = self.lock_state();
        // Stop may race with the supervisor's outer loop check. Serialize the
        // final check with publication so Stop either prevents this session or
        // observes and cancels its flag.
        if self.shutdown.load(Ordering::Relaxed) {
            return None;
        }
        state.phase = "connecting";
        state.sender = Some(sender);
        state.session_stop = Some(session_stop);
        state.restart = false;
        state.snapshot = None;
        state
            .broadcast_policy
            .set_selection(state.preferences.broadcast_selection());
        state
            .block_policy
            .set_list(state.preferences.blocked.clone());
        Some((
            state.identity.clone().unwrap_or_else(|| fallback.clone()),
            state.preferences.clone(),
        ))
    }
    fn update(&self, update: Update) {
        match update {
            Update::Ping {
                peer,
                id: Some(id),
                rtt_ms,
                error,
            } => {
                if let Some(waiter) = self.lock_state().pending.remove(&id) {
                    let _ = waiter.send(Reply {
                        ok: error.is_none(),
                        message: error.unwrap_or_else(|| "Peer RTT measured".into()),
                        data: json!({"peer": peer, "rtt_ms": rtt_ms}),
                    });
                }
            }
            Update::Ping { .. } => {}
            Update::State(snapshot) => {
                let mut state = self.lock_state();
                state.phase = "connected";
                state.error = None;
                state.snapshot = Some(Arc::new(snapshot));
            }
            Update::CommandResult {
                id,
                message,
                error,
                catalog,
            } => {
                let waiter = self.lock_state().pending.remove(&id);
                if let Some(waiter) = waiter {
                    let data = catalog
                        .map(|(networks, cursor)| json!({"networks":networks,"cursor":cursor}))
                        .unwrap_or(Value::Null);
                    let _ = waiter.send(Reply {
                        ok: !error,
                        message,
                        data,
                    });
                }
            }
            Update::Operation { .. } | Update::Catalog { .. } => {}
        }
    }
    fn disconnected(&self, error: String) {
        let pending = {
            let mut state = self.lock_state();
            state.phase = "reconnecting";
            state.error = Some(error.clone());
            state.sender = None;
            state.session_stop = None;
            state.snapshot = None;
            std::mem::take(&mut state.pending)
        };
        for (_, waiter) in pending {
            let _ = waiter.send(Reply::error(format!(
                "Service connection lost; membership will reload: {error}"
            )));
        }
    }
    fn status_snapshot(&self) -> StatusSnapshot {
        // Capture owned metadata and one immutable snapshot reference, then let
        // both reply paths serialize after releasing the engine state lock.
        let state = self.lock_state();
        StatusSnapshot {
            phase: state.phase,
            rid: self.rid,
            node_name: state.identity.as_ref().map(|id| id.node_name.clone()),
            process_id: std::process::id(),
            preferences: state.preferences.clone(),
            interface_disabled: self.disable_interface,
            error: state.error.clone(),
            snapshot: state.snapshot.clone(),
        }
    }
    fn status(&self) -> Reply {
        let status = self.status_snapshot();
        Reply::ok(status.phase, json!(status))
    }
    fn status_payload(&self) -> Result<Vec<u8>> {
        let status = self.status_snapshot();
        Ok(serde_json::to_vec(&StatusReply {
            ok: true,
            message: status.phase,
            data: &status,
        })?)
    }
    fn reply_payload(&self, command: Request) -> Result<Vec<u8>> {
        if matches!(&command, Request::Status) {
            self.status_payload()
        } else {
            Ok(serde_json::to_vec(&self.handle(command))?)
        }
    }
    fn command(&self, command: Command) -> Reply {
        let ping = match &command {
            Command::Ping { peer } => Some(*peer),
            _ => None,
        };
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel();
        let sender = {
            let mut state = self.lock_state();
            if state.phase != "connected" && state.phase != "connecting" {
                return Reply::error(
                    "Service is reconnecting; run `openrad status` and retry shortly",
                );
            }
            let Some(sender) = state.sender.clone() else {
                return Reply::error("Service connection is unavailable");
            };
            state.pending.insert(id, tx);
            sender
        };
        if let Err(error) = sender.try_send(Command::Tagged {
            id,
            command: Box::new(command),
        }) {
            self.lock_state().pending.remove(&id);
            return Reply::error(match error {
                mpsc::TrySendError::Full(_) => "Service command queue is full; retry shortly",
                mpsc::TrySendError::Disconnected(_) => "Service connection is unavailable",
            });
        }
        match rx.recv_timeout(if ping.is_some() {
            runtime::PING_TIMEOUT
        } else {
            Duration::from_secs(27)
        }) {
            Ok(reply) => reply,
            Err(_) => {
                self.lock_state().pending.remove(&id);
                if let Some(peer) = ping {
                    Reply {
                        ok: false,
                        message: runtime::PING_TIMEOUT_MESSAGE.into(),
                        data: json!({"peer": peer, "rtt_ms": null}),
                    }
                } else {
                    Reply::error(
                        "Network command timed out; check `openrad status` before retrying",
                    )
                }
            }
        }
    }
    fn queue(&self, command: Command) -> Reply {
        let sender = {
            let state = self.lock_state();
            if state.phase != "connected" {
                return Reply::error("Service is reconnecting; retry shortly");
            }
            state.sender.clone()
        };
        match sender.map(|sender| sender.try_send(command)) {
            Some(Ok(())) => Reply::ok("Requested", Value::Null),
            Some(Err(mpsc::TrySendError::Full(_))) => {
                Reply::error("Service command queue is full; retry shortly")
            }
            _ => Reply::error("Service connection is unavailable"),
        }
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn attach_interface(&self, file: File) -> Reply {
        if self.disable_interface {
            return Reply::error("Interface setup is disabled for this service");
        }
        self.queue(Command::AttachInterface(runtime::InterfaceDescriptor::new(
            file,
        )))
    }
    fn resolve_network(&self, name: &str) -> Result<String> {
        let state = self.lock_state();
        ensure!(
            state.phase == "connected",
            "Service is reconnecting; retry shortly"
        );
        let snapshot = state
            .snapshot
            .as_ref()
            .context("Membership is not loaded yet")?;
        let matches: Vec<_> = snapshot
            .networks
            .iter()
            .filter(|network| network.name == name || network.network_id == name)
            .collect();
        ensure!(
            matches.len() == 1,
            "network not found or ambiguous; use its ID from `openrad networks`"
        );
        Ok(matches[0].network_id.clone())
    }
    fn handle(&self, command: Request) -> Reply {
        match self.handle_result(command) {
            Ok(reply) => reply,
            Err(error) => Reply::error(format!("{error:#}")),
        }
    }
    fn edit_blocks(&self, change: BlockChange) -> Result<Reply> {
        let _serial = self.lock_config();
        let mut preferences = self.lock_state().preferences.clone();
        apply_block_change(&mut preferences.blocked, &change)?;
        self.directory
            .as_ref()
            .context("Profile is unavailable")?
            .save_preferences(&preferences)?;
        // Publish only after the save; the engine picks it up without
        // reconnecting or touching any channel.
        let mut state = self.lock_state();
        state.block_policy.set_list(preferences.blocked.clone());
        state.preferences = preferences;
        Ok(block_reply(&state.preferences.blocked))
    }
    fn handle_result(&self, command: Request) -> Result<Reply> {
        Ok(match command {
            Request::Status => self.status(),
            Request::Networks => {
                let snapshot = self
                    .lock_state()
                    .snapshot
                    .clone()
                    .context("Membership is not loaded yet; run `openrad status`")?;
                let networks: Vec<_> = snapshot.networks.iter().map(|n| json!({
                    "name":n.name,"id":n.network_id,
                    "role": snapshot.roles.get(&n.network_id).and_then(|roles| roles.get(&self.rid)).copied(),
                })).collect();
                Reply::ok(
                    format!("{} networks", networks.len()),
                    Value::Array(networks),
                )
            }
            Request::Peers => {
                // Serializing a large roster must not hold up engine updates.
                let snapshot = self
                    .lock_state()
                    .snapshot
                    .clone()
                    .context("Membership is not loaded yet; run `openrad status`")?;
                Reply::ok(
                    format!("{} peers", snapshot.peers.len()),
                    json!(snapshot.peers),
                )
            }
            Request::Search { query, cursor } => self.command(Command::Search { query, cursor }),
            Request::Join { name, password } => {
                {
                    let state = self.lock_state();
                    if let Some(network) = state.snapshot.as_ref().and_then(|snapshot| {
                        snapshot
                            .networks
                            .iter()
                            .find(|network| network.name == name)
                    }) {
                        let role = state
                            .snapshot
                            .as_ref()
                            .and_then(|snapshot| snapshot.roles.get(&network.network_id))
                            .and_then(|roles| roles.get(&self.rid))
                            .copied();
                        return Ok(Reply::ok(
                            if role == Some(0) {
                                "Membership is pending administrator approval"
                            } else {
                                "Already joined"
                            },
                            json!({"name":network.name,"id":network.network_id,"role":role}),
                        ));
                    }
                }
                self.command(Command::Network(NetworkRequest::Join { name, password }))
            }
            Request::Create { name, password } => {
                self.command(Command::Network(NetworkRequest::Create { name, password }))
            }
            Request::Leave { network } => {
                let network = self.resolve_network(&network)?;
                self.command(Command::Network(NetworkRequest::Leave { network }))
            }
            Request::Delete { network } => {
                let network = self.resolve_network(&network)?;
                self.command(Command::Network(NetworkRequest::Delete { network }))
            }
            Request::Member {
                network,
                member,
                action,
            } => {
                ensure!(member != 0, "member RID must be nonzero");
                let network = self.resolve_network(&network)?;
                self.command(Command::Network(NetworkRequest::Member {
                    network,
                    member,
                    action: action.into(),
                }))
            }
            Request::RetryPeers => self.queue(Command::RetryPeers),
            Request::RetryInterface => self.queue(Command::RetryInterface),
            Request::AttachInterface => {
                Reply::error("interface attachment requires a descriptor from a local terminal")
            }
            Request::Enable { network, enabled } => {
                self.command(Command::Network(NetworkRequest::Enable { network, enabled }))
            }
            Request::Update { network, name, allow_without_password, block_new_members, password } => {
                self.command(Command::Network(NetworkRequest::Update {
                    network,
                    name,
                    allow_without_password,
                    block_new_members,
                    password,
                }))
            }
            Request::Chat { record } => self.queue(Command::Chat(record)),
            Request::Ping { peer } => self.command(Command::Ping { peer }),
            Request::BroadcastPeer { target } => {
                return self.handle_result(Request::BroadcastPeers {
                    targets: target.map(|target| vec![target]),
                    exclude: false,
                });
            }
            Request::BroadcastPeers { targets, exclude } => {
                let _serial = self.lock_config();
                if let Some(targets) = targets {
                    let (snapshot, mut preferences) = {
                        let state = self.lock_state();
                        (state.snapshot.clone(), state.preferences.clone())
                    };
                    let selection = resolve_broadcast_selection(
                        &targets,
                        exclude,
                        self.rid,
                        snapshot.as_deref(),
                    )?;
                    preferences.set_broadcast_selection(selection.clone());
                    self.directory
                        .as_ref()
                        .context("Profile is unavailable")?
                        .save_preferences(&preferences)?;
                    // Publish only after the save: a failed save never applies.
                    let mut state = self.lock_state();
                    state.preferences = preferences;
                    state.broadcast_policy.set_selection(selection);
                } else {
                    ensure!(
                        !exclude,
                        "Specify peers to exclude from outgoing broadcasts"
                    );
                }
                broadcast_peer_reply(self.lock_state().preferences.broadcast_selection())
            }
            Request::Block { address, direction } => {
                self.edit_blocks((address, Some(direction)))?
            }
            Request::Unblock { address } => self.edit_blocks((address, None))?,
            Request::BlockList => block_reply(&self.lock_state().preferences.blocked),
            Request::Rename { node_name } => {
                crate::protocol::validate_node_name(&node_name)?;
                let _serial = self.lock_config();
                let mut identity = self
                    .lock_state()
                    .identity
                    .clone()
                    .context("No identity loaded")?;
                identity.node_name = node_name;
                // A credential store may wait for the user to unlock it.
                self.directory
                    .as_ref()
                    .context("Profile is unavailable")?
                    .save_identity(&identity)?;
                let mut state = self.lock_state();
                state.identity = Some(identity);
                state.restart = true;
                if let Some(stop) = &state.session_stop {
                    stop.store(true, Ordering::Relaxed);
                }
                Reply::ok(
                    "Device name saved. Reconnecting with the same identity…",
                    Value::Null,
                )
            }
            Request::Configure { preferences } => {
                let _serial = self.lock_config();
                // Broadcast selection has its own command; stale frontend
                // settings must not overwrite a concurrent selection. Every
                // writer of the preferences holds `config`, so what is read
                // here is still current when the new value is published.
                let mut preferences = preferences;
                {
                    let state = self.lock_state();
                    preferences.broadcast_peer = state.preferences.broadcast_peer;
                    preferences.broadcast_peers = state.preferences.broadcast_peers.clone();
                    preferences.blocked = state.preferences.blocked.clone();
                }
                preferences.validate()?;
                self.directory
                    .as_ref()
                    .context("Profile is unavailable")?
                    .save_preferences(&preferences)?;
                let mut state = self.lock_state();
                let restart = preferences.force_relay != state.preferences.force_relay
                    || preferences.traffic_peers != state.preferences.traffic_peers
                    || preferences.interface_name != state.preferences.interface_name;
                state.preferences = preferences;
                if restart {
                    state.restart = true;
                    if let Some(stop) = &state.session_stop {
                        stop.store(true, Ordering::Relaxed);
                    }
                }
                Reply::ok("Settings saved", Value::Null)
            }
            #[cfg(target_os = "linux")]
            Request::SetInterfaceName { name } => {
                crate::tap::validate_linux_interface_name(&name)?;
                let _serial = self.lock_config();
                let mut preferences = self.lock_state().preferences.clone();
                if preferences.interface_name == name {
                    Reply::ok(
                        "Interface name is already selected",
                        json!({"interface_name": name}),
                    )
                } else {
                    preferences.interface_name = name.clone();
                    self.directory
                        .as_ref()
                        .context("Profile is unavailable")?
                        .save_preferences(&preferences)?;
                    let mut state = self.lock_state();
                    state.preferences = preferences;
                    state.restart = true;
                    if let Some(stop) = &state.session_stop {
                        stop.store(true, Ordering::Relaxed);
                    }
                    Reply::ok(
                        "Interface name saved. Reconnecting to apply it.",
                        json!({"interface_name": name}),
                    )
                }
            }
            Request::Reconnect => {
                let mut state = self.lock_state();
                state.restart = true;
                if let Some(stop) = &state.session_stop {
                    stop.store(true, Ordering::Relaxed);
                }
                Reply::ok("Reconnecting with the same identity…", Value::Null)
            }
            Request::Stop => Reply::ok("Service stopping", Value::Null),
        })
    }
}

fn supervisor(
    shared: Arc<Shared>,
    identity: Identity,
    modulus: Vec<u8>,
    dir: DataDir,
    disable_interface: bool,
) {
    let diagnostics = Diagnostics::open(&dir.path.join("diagnostics")).unwrap_or_default();
    early_log::checkpoint(Stage::SessionStarting);
    let mut failures = 0u32;
    while !shared.shutdown.load(Ordering::Relaxed) {
        let (tx, rx) = mpsc::sync_channel(COMMAND_QUEUE_LIMIT);
        let session_stop = Arc::new(AtomicBool::new(false));
        let Some((identity, preferences)) =
            shared.publish_session(tx, session_stop.clone(), &identity)
        else {
            break;
        };
        let shared_updates = shared.clone();
        // One guard: two `lock_state()` temporaries in one expression would deadlock.
        let (broadcast_policy, block_policy) = {
            let state = shared.lock_state();
            (state.broadcast_policy.clone(), state.block_policy.clone())
        };
        let options = runtime::Options {
            helper: std::env::current_exe().ok(),
            interface_name: Some(preferences.interface_name.clone()),
            disable_interface,
            // Linmin: every session, not only the first. The descriptor goes with
            // the session, and only the supervisor can hand over a new one.
            await_interface: shared.await_interface.load(Ordering::Relaxed),
            diagnostics: diagnostics.clone(),
            force_relay: preferences.force_relay,
            traffic_peers: preferences.traffic_peers.clone(),
            broadcast_policy,
            block_policy,
        };
        let started = Instant::now();
        // An internal panic must reconnect like any other engine failure. If it
        // killed this thread instead, the control socket would keep answering
        // for an engine that no longer exists. `run` finishes its own teardown
        // (stops and joins workers) even when its main loop panics.
        let outcome = runtime::contain_panic(|| {
            runtime::run(
                identity.clone(),
                modulus.clone(),
                options,
                rx,
                session_stop,
                move |update| shared_updates.update(update),
            )
        });
        // The finished engine just freed its whole roster and peer state.
        #[cfg(unix)]
        crate::resource_limits::release_free_memory();
        if shared.shutdown.load(Ordering::Relaxed) {
            break;
        }
        if shared.lock_state().restart {
            failures = 0;
            shared.disconnected("Reconnecting with the same identity…".into());
            continue;
        }
        if let Err(error) = &outcome {
            early_log::fatal_error(error);
        }
        let error = outcome
            .err()
            .map(|e| format!("{e:#}"))
            .unwrap_or_else(|| "VPN engine stopped unexpectedly".into());
        shared.disconnected(error);
        if started.elapsed() >= Duration::from_secs(60) {
            failures = 0;
        }
        failures = failures.saturating_add(1);
        // Linmin: never give up. A laptop that slept or a long outage
        // would leave the VPN dead until someone turned it off and on.
        if !preferences.auto_reconnect {
            shared.lock_state().phase = "error";
            while !shared.shutdown.load(Ordering::Relaxed) && !shared.lock_state().restart {
                thread::sleep(Duration::from_millis(50));
            }
            continue;
        }
        let delay = Duration::from_secs(
            preferences
                .reconnect_base_delay_seconds
                .saturating_mul(1u64 << failures.saturating_sub(1).min(9))
                .min(30),
        );
        let until = Instant::now() + delay;
        while !shared.shutdown.load(Ordering::Relaxed)
            && !shared.lock_state().restart
            && Instant::now() < until
        {
            thread::sleep(Duration::from_millis(100));
        }
    }
    shared.disconnected("Service stopped".into());
}

#[cfg(unix)]
fn serve_connection(mut stream: UnixStream, shared: Arc<Shared>) -> Result<()> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let (bytes, descriptor) =
        read_bounded_with_descriptor(&mut stream, REQUEST_LIMIT, Duration::from_secs(5))?;
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let bytes = read_bounded(&mut stream, REQUEST_LIMIT, Duration::from_secs(5))?;
    ensure!(!bytes.is_empty(), "empty control request");
    let command: Request = serde_json::from_slice(&bytes)?;
    let stopping = matches!(&command, Request::Stop);
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let payload = match (&command, descriptor) {
        (Request::AttachInterface, Some(descriptor)) => {
            serde_json::to_vec(&shared.attach_interface(File::from(descriptor)))?
        }
        // Any descriptor sent with another request is closed here.
        _ => shared.reply_payload(command)?,
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let payload = shared.reply_payload(command)?;
    ensure!(
        payload.len() as u64 <= REPLY_LIMIT,
        "control reply too large"
    );
    let written = write_bounded(&mut stream, &payload, Duration::from_secs(5));
    if stopping {
        shared.stop();
    }
    written?;
    Ok(())
}

#[cfg(unix)]
type ControlConnection = UnixStream;
#[cfg(windows)]
type ControlConnection = windows_pipe::Connection;

fn reap_control_workers(workers: &mut Vec<thread::JoinHandle<()>>) {
    let mut index = 0;
    while index < workers.len() {
        if workers[index].is_finished() {
            let _ = workers.swap_remove(index).join();
        } else {
            index += 1;
        }
    }
}

fn dispatch_control_connection(
    stream: ControlConnection,
    shared: Arc<Shared>,
    workers: &mut Vec<thread::JoinHandle<()>>,
) -> std::io::Result<()> {
    if workers.len() >= CONTROL_CONNECTION_LIMIT {
        return Err(std::io::ErrorKind::WouldBlock.into());
    }
    workers.push(
        thread::Builder::new()
            .name("openrad-control".into())
            .spawn(move || {
                let _ = serve_connection(stream, shared);
            })?,
    );
    Ok(())
}

#[cfg(unix)]
pub fn run(dir: DataDir, disable_interface: bool) -> Result<()> {
    run_with(dir, disable_interface, false)
}
/// `await_interface`: leave the first interface setup to a terminal frontend.
#[cfg(unix)]
pub fn run_with(dir: DataDir, disable_interface: bool, await_interface: bool) -> Result<()> {
    early_log::checkpoint(Stage::ServiceProfileLoading);
    let profile_lock = dir.profile_lock()?;
    let identity = dir.load_identity()?;
    let modulus = dir.use_server()?.modulus;
    early_log::checkpoint(Stage::ServiceLock);
    let _lock = dir.lock()?;
    let socket = dir.socket();
    match fs::symlink_metadata(&socket) {
        Ok(meta) if meta.file_type().is_socket() => fs::remove_file(&socket)?,
        Ok(_) => bail!("refusing to replace non-socket at {}", socket.display()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let listener = UnixListener::bind(&socket)?;
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;
    drop(profile_lock);
    let mut shared = Shared::new(&identity, disable_interface);
    shared.directory = Some(dir.clone());
    shared.await_interface = AtomicBool::new(await_interface && !disable_interface);
    shared
        .state
        .get_mut()
        .unwrap_or_else(PoisonError::into_inner)
        .preferences = dir.preferences()?;
    let shared = Arc::new(shared);
    // Linmin: the host process owns signals and stops the service with a request,
    // and a second handler could not be set for the next session.
    let worker_shared = shared.clone();
    let worker =
        thread::spawn(move || supervisor(worker_shared, identity, modulus, dir, disable_interface));
    let mut control_workers = Vec::new();
    while !shared.shutdown.load(Ordering::Relaxed) {
        // The supervisor only returns after shutdown is requested. If it ended
        // earlier it panicked; stop serving rather than answer for a dead engine.
        if worker.is_finished() {
            shared.stop();
            break;
        }
        reap_control_workers(&mut control_workers);
        // Leave excess clients in the bounded OS backlog. The Windows listener
        // also needs room for its next instance to keep the pipe name occupied.
        if control_workers.len() >= CONTROL_CONNECTION_LIMIT {
            thread::sleep(Duration::from_millis(50));
            continue;
        }
        match listener.accept() {
            Ok((stream, _)) => {
                if let Err(error) =
                    dispatch_control_connection(stream, shared.clone(), &mut control_workers)
                {
                    shared.stop();
                    let _ = worker.join();
                    let _ = fs::remove_file(&socket);
                    return Err(error.into());
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(50))
            }
            Err(error) => {
                shared.stop();
                let _ = worker.join();
                let _ = fs::remove_file(&socket);
                return Err(error.into());
            }
        }
    }
    worker
        .join()
        .map_err(|_| anyhow!("service supervisor panicked"))?;
    drop(listener);
    fs::remove_file(&socket)?;
    Ok(())
}

#[cfg(windows)]
fn serve_connection(mut stream: windows_pipe::Connection, shared: Arc<Shared>) -> Result<()> {
    let bytes =
        zeroize::Zeroizing::new(stream.read_message(REQUEST_LIMIT, Duration::from_secs(5))?);
    let command: Request = serde_json::from_slice(&bytes)?;
    let stopping = matches!(&command, Request::Stop);
    let payload = shared.reply_payload(command)?;
    ensure!(
        payload.len() as u64 <= REPLY_LIMIT,
        "control reply too large"
    );
    // A fully received Stop remains effective if the frontend closes before
    // reading its reply. Preserve reply/ack ordering when it stays connected.
    let acknowledged = stream
        .write_message(&payload, Duration::from_secs(5))
        .and_then(|()| stream.wait_for_acknowledgement());
    if stopping {
        shared.stop();
    }
    acknowledged?;
    Ok(())
}

#[cfg(windows)]
pub fn run(dir: DataDir, disable_interface: bool) -> Result<()> {
    early_log::checkpoint(Stage::ServiceProfileLoading);
    let profile_lock = dir.profile_lock()?;
    let identity = dir.load_identity()?;
    let modulus = dir.use_server()?.modulus;
    early_log::checkpoint(Stage::ServiceLock);
    let _lock = dir.lock()?;
    let mut listener = windows_pipe::Listener::bind(&dir.path)?;
    drop(profile_lock);
    early_log::checkpoint(Stage::ServiceListening);
    let mut shared = Shared::new(&identity, disable_interface);
    shared.directory = Some(dir.clone());
    shared
        .state
        .get_mut()
        .unwrap_or_else(PoisonError::into_inner)
        .preferences = dir.preferences()?;
    let shared = Arc::new(shared);
    let worker_shared = shared.clone();
    let worker =
        thread::spawn(move || supervisor(worker_shared, identity, modulus, dir, disable_interface));
    let mut control_workers = Vec::new();
    let result = (|| -> Result<()> {
        while !shared.shutdown.load(Ordering::Relaxed) {
            if worker.is_finished() {
                break;
            }
            reap_control_workers(&mut control_workers);
            if control_workers.len() >= CONTROL_CONNECTION_LIMIT {
                thread::sleep(Duration::from_millis(50));
                continue;
            }
            if let Some(stream) = listener.accept()? {
                dispatch_control_connection(stream, shared.clone(), &mut control_workers)?;
            } else {
                thread::sleep(Duration::from_millis(50));
            }
        }
        Ok(())
    })();
    shared.stop();
    worker
        .join()
        .map_err(|_| anyhow!("service supervisor panicked"))?;
    result
}

pub fn spawn(dir: &DataDir, disable_interface: bool) -> Result<bool> {
    spawn_with_executable(dir, disable_interface, &std::env::current_exe()?)
}
/// Start the service for a terminal that will ask for sudo itself and attach
/// the interface with `attach_interface`; the service skips its own prompt once.
#[cfg(target_os = "linux")]
pub fn spawn_awaiting_interface(dir: &DataDir) -> Result<bool> {
    spawn_inner(dir, false, true, &std::env::current_exe()?)
}
/// Launch the background VPN service without inheriting CLI output handles.
///
/// Returns whether this call started a new daemon; it reports early exits.
pub fn spawn_with_executable(
    dir: &DataDir,
    disable_interface: bool,
    executable: &std::path::Path,
) -> Result<bool> {
    spawn_inner(dir, disable_interface, false, executable)
}
fn spawn_inner(
    dir: &DataDir,
    disable_interface: bool,
    await_interface: bool,
    executable: &std::path::Path,
) -> Result<bool> {
    early_log::checkpoint(Stage::ServiceStarting);
    if request(dir, &Request::Status).is_ok() {
        return Ok(false);
    }
    dir.load_identity()?;
    let _startup_lock = {
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        let lock = options.open(dir.path.join("startup.lock"))?;
        lock.lock()?;
        lock
    };
    if request(dir, &Request::Status).is_ok() {
        return Ok(false);
    }
    #[cfg(unix)]
    let mut child = {
        let mut options = OpenOptions::new();
        options
            .create(true)
            .append(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        let log = options.open(dir.path.join("service.log"))?;
        let mut command = ProcessCommand::new(executable);
        command.arg("--data-dir").arg(&dir.path).arg("__daemon");
        if disable_interface {
            command.arg("--no-tap");
        } else if await_interface {
            command.arg("--await-interface");
        }
        use std::os::unix::process::CommandExt;
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(log))
            .spawn()?
    };
    #[cfg(windows)]
    let child = {
        let _ = await_interface;
        windows_spawn::spawn(executable, &dir.path, disable_interface)?
    };
    #[cfg(unix)]
    let diagnostic_log = dir.path.join("service.log");
    #[cfg(windows)]
    let diagnostic_log = early_log::path().with_file_name("cli-daemon-startup.log");
    early_log::child_started(child.id());
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        if request(dir, &Request::Status).is_ok() {
            early_log::checkpoint(Stage::ServiceReady);
            return Ok(true);
        }
        #[cfg(unix)]
        let exit_status = child.try_wait()?.map(|status| status.to_string());
        #[cfg(windows)]
        let exit_status = child.try_exit_code()?.map(|code| code.to_string());
        if let Some(status) = exit_status {
            early_log::checkpoint(Stage::ServiceExited);
            early_log::child_exited(&status);
            bail!(
                "service exited with {status}; see {}",
                diagnostic_log.display()
            );
        }
        if Instant::now() >= until {
            early_log::checkpoint(Stage::ServiceTimeout);
        }
        ensure!(
            Instant::now() < until,
            "service did not create its control socket; see {}",
            diagnostic_log.display()
        );
        thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[cfg(target_os = "linux")]
    #[test]
    fn control_requests_carry_one_descriptor_and_close_unused_ones() {
        use std::os::fd::AsRawFd;
        let timeout = Duration::from_secs(5);
        // The descriptor arrives with the request bytes; observing EOF on the
        // passed socket's peer proves the received copy was closed on drop.
        let (mut client, mut server) = UnixStream::pair().unwrap();
        let (passed, mut observer) = UnixStream::pair().unwrap();
        let payload = serde_json::to_vec(&Request::AttachInterface).unwrap();
        send_with_descriptor(
            &mut client,
            &payload,
            &File::from(std::os::fd::OwnedFd::from(passed)),
            timeout,
        )
        .unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        let (bytes, descriptor) =
            read_bounded_with_descriptor(&mut server, REQUEST_LIMIT, timeout).unwrap();
        assert!(matches!(
            serde_json::from_slice::<Request>(&bytes).unwrap(),
            Request::AttachInterface
        ));
        let descriptor = descriptor.expect("descriptor delivered");
        assert!(descriptor.as_raw_fd() >= 0);
        drop(descriptor);
        observer.set_read_timeout(Some(timeout)).unwrap();
        assert_eq!(observer.read(&mut [0]).unwrap(), 0);

        // Plain requests still parse and carry no descriptor.
        let (mut client, mut server) = UnixStream::pair().unwrap();
        client
            .write_all(&serde_json::to_vec(&Request::Status).unwrap())
            .unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        let (bytes, descriptor) =
            read_bounded_with_descriptor(&mut server, REQUEST_LIMIT, timeout).unwrap();
        assert!(matches!(
            serde_json::from_slice::<Request>(&bytes).unwrap(),
            Request::Status
        ));
        assert!(descriptor.is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn attach_request_without_descriptor_is_refused() {
        let shared = shared();
        let reply: Reply =
            serde_json::from_slice(&shared.reply_payload(Request::AttachInterface).unwrap())
                .unwrap();
        assert!(!reply.ok);
    }

    fn shared() -> Shared {
        let id = Identity::from_secret(br#"{"format":"openrad-identity-v1","rid":123,"vip":"26.0.0.5","node_name":"test","address":"00000000000000000000000000000000","credential":"010203040506","server_address":"192.0.2.1"}"#).unwrap();
        Shared::new(&id, false)
    }

    #[test]
    fn direct_status_payload_preserves_the_public_json_contract() {
        let shared = shared();
        let verify = || {
            let expected = serde_json::to_value(shared.handle(Request::Status)).unwrap();
            let actual: Value =
                serde_json::from_slice(&shared.reply_payload(Request::Status).unwrap()).unwrap();
            assert_eq!(actual, expected);
            assert_eq!(actual["ok"], true);
        };
        verify();
        {
            let mut state = shared.lock_state();
            state.phase = "connected";
            state.error = Some("reconexão temporária".into());
            state.identity.as_mut().unwrap().node_name = "OpenRad Café".into();
            let mut snapshot = Snapshot::default();
            snapshot.peers.insert(
                2,
                runtime::PeerView {
                    peer: crate::protocol::Peer {
                        rid: 2,
                        name: "peer coração".into(),
                        vip: Ipv4Addr::new(26, 0, 0, 2),
                        server: None,
                        state: 0,
                        network_ids: Default::default(),
                    },
                    status: runtime::PeerState::Offline,
                    detail: "details".into(),
                    transport: None,
                    endpoint: None,
                },
            );
            state.snapshot = Some(Arc::new(snapshot));
        }
        verify();
        {
            let mut state = shared.lock_state();
            state.snapshot = None;
            state.phase = "reconnecting";
            state.error = None;
        }
        verify();
    }

    #[test]
    fn stopping_before_session_publication_cannot_start_an_uncancelled_engine() {
        let shared = shared();
        let identity = shared.lock_state().identity.clone().unwrap();
        // The supervisor may have passed its outer loop check before Stop.
        assert!(!shared.shutdown.load(Ordering::Relaxed));
        shared.stop();
        let (sender, _receiver) = mpsc::sync_channel(1);
        let stop = Arc::new(AtomicBool::new(false));
        let published = shared.publish_session(sender, stop.clone(), &identity);
        assert!(
            published.is_none() || stop.load(Ordering::Relaxed),
            "Stop must not be lost between the supervisor check and publication"
        );
    }
    #[test]
    fn stopping_after_session_publication_cancels_the_published_engine() {
        let shared = shared();
        let identity = shared.lock_state().identity.clone().unwrap();
        let (sender, _receiver) = mpsc::sync_channel(1);
        let stop = Arc::new(AtomicBool::new(false));
        assert!(shared
            .publish_session(sender, stop.clone(), &identity)
            .is_some());
        shared.stop();
        assert!(stop.load(Ordering::Relaxed));
    }
    #[cfg(unix)]
    #[test]
    fn a_reply_is_read_whole_after_the_service_closed() {
        let (mut client, mut server) = UnixStream::pair().unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        // Has to fit in the socket: macOS holds 8192 bytes and nobody reads yet.
        server.write_all(&[7; 8000]).unwrap();
        drop(server);
        let reply = read_bounded(&mut client, REPLY_LIMIT, Duration::from_secs(5)).unwrap();
        assert_eq!(reply.len(), 8000);
    }
    #[cfg(unix)]
    #[test]
    fn a_received_stop_survives_a_closed_control_client() {
        let shared = Arc::new(shared());
        let (mut client, server) = UnixStream::pair().unwrap();
        client
            .write_all(&serde_json::to_vec(&Request::Stop).unwrap())
            .unwrap();
        client.shutdown(std::net::Shutdown::Both).unwrap();
        drop(client);
        assert!(serve_connection(server, shared.clone()).is_err());
        assert!(shared.shutdown.load(Ordering::Relaxed));
    }
    #[cfg(windows)]
    #[test]
    fn a_received_stop_survives_a_closed_control_client() {
        let shared = Arc::new(shared());
        let path = std::env::temp_dir().join(format!(
            "openrad-stop-pipe-test-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let mut listener = windows_pipe::Listener::bind(&path).unwrap();
        let mut client = windows_pipe::Connection::connect(&path).unwrap();
        let until = Instant::now() + Duration::from_secs(2);
        let server = loop {
            if let Some(server) = listener.accept().unwrap() {
                break server;
            }
            assert!(Instant::now() < until);
            thread::yield_now();
        };
        client
            .write_message(
                &serde_json::to_vec(&Request::Stop).unwrap(),
                Duration::from_secs(2),
            )
            .unwrap();
        drop(client);
        assert!(serve_connection(server, shared.clone()).is_err());
        assert!(shared.shutdown.load(Ordering::Relaxed));
    }
    #[test]
    fn a_panic_while_holding_the_state_lock_does_not_disable_the_service() {
        let shared = Arc::new(shared());
        let poisoner = shared.clone();
        let result = thread::spawn(move || {
            let _guard = poisoner.state.lock().unwrap();
            panic!("synthetic fault while holding the service state");
        })
        .join();
        assert!(result.is_err());
        assert!(shared.state.is_poisoned());
        // Status, commands, restart requests and shutdown all keep working.
        let status = shared.handle(Request::Status);
        assert!(status.ok);
        assert_eq!(status.data["phase"], "connecting");
        assert!(!shared.handle(Request::Peers).ok);
        assert!(shared.handle(Request::Reconnect).ok);
        assert!(shared.lock_state().restart);
        shared.update(Update::Operation {
            message: "ignored".into(),
            error: false,
        });
        shared.disconnected("synthetic".into());
        assert_eq!(shared.lock_state().phase, "reconnecting");
        shared.stop();
        assert!(shared.shutdown.load(Ordering::Relaxed));
    }

    #[test]
    fn broadcast_targets_resolve_by_rid_name_or_ip_and_reject_ambiguous_matches() {
        let mut snapshot = Snapshot::default();
        for rid in [2, 3] {
            snapshot.peers.insert(
                rid,
                runtime::PeerView {
                    peer: crate::protocol::Peer {
                        rid,
                        name: format!("peer-{rid}"),
                        vip: std::net::Ipv4Addr::new(26, 0, 0, rid as u8),
                        server: None,
                        state: 0,
                        network_ids: Default::default(),
                    },
                    status: runtime::PeerState::Offline,
                    detail: String::new(),
                    transport: None,
                    endpoint: None,
                },
            );
        }
        for target in ["2", "peer-2", "26.0.0.2"] {
            assert_eq!(
                resolve_broadcast_peer(target, 123, Some(&snapshot)).unwrap(),
                Some(2)
            );
        }
        assert_eq!(resolve_broadcast_peer("0.0.0.0", 123, None).unwrap(), None);
        assert_eq!(resolve_broadcast_peer("2", 123, None).unwrap(), Some(2));
        for target in ["0", "123", "missing", "26.0.0.99"] {
            assert!(resolve_broadcast_peer(target, 123, Some(&snapshot)).is_err());
        }
        assert!(resolve_broadcast_peer("peer-2", 123, None).is_err());
        snapshot.peers.get_mut(&3).unwrap().peer.name = "peer-2".into();
        snapshot.peers.get_mut(&3).unwrap().peer.vip = "26.0.0.2".parse().unwrap();
        assert!(resolve_broadcast_peer("peer-2", 123, Some(&snapshot)).is_err());
        assert!(resolve_broadcast_peer("26.0.0.2", 123, Some(&snapshot)).is_err());
        assert_eq!(
            resolve_broadcast_peer("2", 123, Some(&snapshot)).unwrap(),
            Some(2)
        );
    }
    #[test]
    fn stealth_block_is_saved_applied_live_and_preserved_by_other_frontend_settings() {
        let path = std::env::temp_dir().join(format!(
            "openrad-stealth-block-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let directory = DataDir::open(Some(path)).unwrap();
        let mut shared = shared();
        shared.directory = Some(directory.clone());
        let address = std::net::Ipv4Addr::new(26, 1, 2, 3);
        let block = |direction| Request::Block {
            address: " 26.1.2.3 ".into(),
            direction,
        };
        let reply = shared.handle(block(BlockDirection::Incoming));
        assert!(reply.ok, "{}", reply.message);
        assert_eq!(reply.data["blocked"]["26.1.2.3"], "incoming");
        assert_eq!(
            directory.preferences().unwrap().blocked,
            BlockList::from([(address, BlockDirection::Incoming)])
        );
        {
            let state = shared.state.lock().unwrap();
            assert_eq!(
                state.block_policy.snapshot().1[&address],
                BlockDirection::Incoming
            );
            assert!(!state.restart, "a block never reconnects");
        }
        assert!(shared.handle(block(BlockDirection::Both)).ok);
        assert!(
            shared
                .handle(Request::Configure {
                    preferences: ServicePreferences::default()
                })
                .ok
        );
        assert_eq!(
            directory.preferences().unwrap().blocked[&address],
            BlockDirection::Both,
            "stale frontend settings cannot clear the list"
        );
        for invalid in [
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.1",
            "127.0.0.1",
            "26.1.2",
            "name",
        ] {
            let reply = shared.handle(Request::Block {
                address: invalid.into(),
                direction: BlockDirection::Both,
            });
            assert!(!reply.ok, "{invalid}");
        }
        assert!(
            !shared
                .handle(Request::Unblock {
                    address: "26.9.9.9".into()
                })
                .ok
        );
        assert_eq!(
            shared.handle(Request::BlockList).data["blocked"]["26.1.2.3"],
            "both"
        );
        assert!(
            shared
                .handle(Request::Unblock {
                    address: "26.1.2.3".into()
                })
                .ok
        );
        assert!(directory.preferences().unwrap().blocked.is_empty());
        assert!(shared
            .state
            .lock()
            .unwrap()
            .block_policy
            .snapshot()
            .1
            .is_empty());
        std::fs::remove_dir_all(&directory.path).unwrap();
    }

    #[test]
    fn broadcast_policy_is_saved_applied_live_and_preserved_by_other_frontend_settings() {
        let path = std::env::temp_dir().join(format!(
            "openrad-broadcast-policy-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let directory = DataDir::open(Some(path)).unwrap();
        let mut shared = shared();
        shared.directory = Some(directory.clone());
        assert!(
            shared
                .handle(Request::BroadcastPeer {
                    target: Some("2".into())
                })
                .ok
        );
        assert_eq!(directory.preferences().unwrap().broadcast_peer, Some(2));
        {
            let state = shared.state.lock().unwrap();
            assert_eq!(
                state.broadcast_policy.snapshot().1,
                BroadcastSelection::Include(std::collections::BTreeSet::from([2]))
            );
            assert!(!state.restart);
        }
        assert!(
            shared
                .handle(Request::Configure {
                    preferences: ServicePreferences::default()
                })
                .ok
        );
        assert_eq!(directory.preferences().unwrap().broadcast_peer, Some(2));
        assert_eq!(
            shared.handle(Request::BroadcastPeer { target: None }).data["broadcast_peer"],
            2
        );
        assert!(
            !shared
                .handle(Request::BroadcastPeer {
                    target: Some("0".into())
                })
                .ok
        );
        assert_eq!(directory.preferences().unwrap().broadcast_peer, Some(2));
        assert!(
            shared
                .handle(Request::BroadcastPeer {
                    target: Some("0.0.0.0".into())
                })
                .ok
        );
        assert_eq!(directory.preferences().unwrap().broadcast_peer, None);
        assert_eq!(
            shared.state.lock().unwrap().broadcast_policy.snapshot().1,
            BroadcastSelection::All
        );
        let mut legacy: ServicePreferences = serde_json::from_str("{}").unwrap();
        assert_eq!(
            legacy.interface_name,
            crate::tap::DEFAULT_LINUX_INTERFACE_NAME
        );
        assert_eq!(legacy.broadcast_peer, None);
        legacy.broadcast_peer = Some(0);
        assert!(legacy.validate().is_err());
        fs::remove_dir_all(directory.path).unwrap();
    }
    #[test]
    fn interface_names_have_backward_compatible_defaults_and_validation() {
        let mut preferences: ServicePreferences = serde_json::from_str("{}").unwrap();
        assert_eq!(
            preferences.interface_name,
            crate::tap::DEFAULT_LINUX_INTERFACE_NAME
        );
        assert!(preferences.validate().is_ok());
        preferences.interface_name = "minecraft0".into();
        assert!(preferences.validate().is_ok());
        assert_eq!(
            serde_json::from_str::<ServicePreferences>(
                &serde_json::to_string(&preferences).unwrap()
            )
            .unwrap()
            .interface_name,
            "minecraft0"
        );
        for invalid in ["", "a/b", "vpn name", "a123456789012345"] {
            preferences.interface_name = invalid.into();
            assert!(preferences.validate().is_err(), "{invalid}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn live_interface_name_changes_are_persisted_and_idempotent() {
        let directory = DataDir::open(Some(std::env::temp_dir().join(format!(
            "openrad-interface-name-test-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ))))
        .unwrap();
        let mut shared = shared();
        shared.directory = Some(directory.clone());
        let request = || Request::SetInterfaceName {
            name: "vpn-lucas".into(),
        };
        assert!(shared.handle(request()).ok);
        assert_eq!(directory.preferences().unwrap().interface_name, "vpn-lucas");
        assert!(shared.lock_state().restart);
        shared.lock_state().restart = false;
        assert!(shared.handle(request()).ok);
        assert!(!shared.lock_state().restart);
        assert!(
            !shared
                .handle(Request::SetInterfaceName {
                    name: "../bad".into()
                })
                .ok
        );
        assert_eq!(directory.preferences().unwrap().interface_name, "vpn-lucas");
        fs::remove_dir_all(directory.path).unwrap();
    }

    #[test]
    fn multiple_broadcast_targets_are_atomic_bounded_and_preserved_by_stale_settings() {
        use std::collections::BTreeSet;
        let path = std::env::temp_dir().join(format!(
            "openrad-broadcast-multi-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let directory = DataDir::open(Some(path)).unwrap();
        let mut shared = shared();
        shared.directory = Some(directory.clone());
        for exclude in [false, true] {
            let reply = shared.handle(Request::BroadcastPeers {
                targets: Some(vec!["3".into(), "2".into(), "2".into()]),
                exclude,
            });
            assert!(reply.ok);
            let selection = if exclude {
                BroadcastSelection::Exclude(BTreeSet::from([2, 3]))
            } else {
                BroadcastSelection::Include(BTreeSet::from([2, 3]))
            };
            assert_eq!(
                directory.preferences().unwrap().broadcast_selection(),
                selection
            );
            assert_eq!(
                shared.state.lock().unwrap().broadcast_policy.snapshot().1,
                selection
            );
            assert!(!shared.state.lock().unwrap().restart);
            assert!(
                shared
                    .handle(Request::Configure {
                        preferences: ServicePreferences::default()
                    })
                    .ok
            );
            assert_eq!(
                directory.preferences().unwrap().broadcast_selection(),
                selection
            );
            for targets in [
                vec!["2".into(), "0".into()],
                vec!["2".into(), "123".into()],
                vec!["0.0.0.0".into(), "2".into()],
                vec!["2".into(); 1025],
                vec!["x".repeat(257)],
            ] {
                assert!(
                    !shared
                        .handle(Request::BroadcastPeers {
                            targets: Some(targets),
                            exclude
                        })
                        .ok
                );
                assert_eq!(
                    directory.preferences().unwrap().broadcast_selection(),
                    selection
                );
                assert_eq!(
                    shared.state.lock().unwrap().broadcast_policy.snapshot().1,
                    selection
                );
            }
        }
        // A failed save never publishes a policy that was not persisted.
        let saved = directory.preferences().unwrap();
        fs::rename(
            directory.path.join("service.json"),
            directory.path.join("saved.json"),
        )
        .unwrap();
        fs::create_dir(directory.path.join("service.json")).unwrap();
        assert!(
            !shared
                .handle(Request::BroadcastPeers {
                    targets: Some(vec!["4".into()]),
                    exclude: false
                })
                .ok
        );
        assert_eq!(shared.state.lock().unwrap().preferences, saved);
        let mut legacy: ServicePreferences =
            serde_json::from_str(r#"{"broadcast_peer":2}"#).unwrap();
        assert_eq!(
            legacy.broadcast_selection(),
            BroadcastSelection::Include(BTreeSet::from([2]))
        );
        legacy.set_broadcast_selection(BroadcastSelection::All);
        assert_eq!(
            serde_json::from_str::<ServicePreferences>(&serde_json::to_string(&legacy).unwrap())
                .unwrap()
                .broadcast_selection(),
            BroadcastSelection::All
        );
        fs::remove_dir_all(directory.path).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_broken_identity_link_does_not_switch_to_credential_storage() {
        let path = std::env::temp_dir().join(format!(
            "openrad-identity-link-test-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let directory = DataDir::open(Some(path)).unwrap();
        assert!(!directory.identity_file_present());
        fs::create_dir(directory.path.join("profile")).unwrap();
        assert!(directory.identity_file_present());
        assert!(directory
            .load_identity()
            .err()
            .unwrap()
            .to_string()
            .starts_with("No saved identity at "));
        std::os::unix::fs::symlink(
            directory.path.join("missing-identity"),
            directory.identity(),
        )
        .unwrap();
        assert!(directory.identity_file_present());
        let error = directory.load_identity().err().unwrap();
        assert!(error.to_string().starts_with("No saved identity at "));
        assert!(fs::symlink_metadata(directory.identity())
            .unwrap()
            .file_type()
            .is_symlink());
        fs::remove_dir_all(directory.path).unwrap();
    }
    #[test]
    fn switching_servers_keeps_each_servers_identity_and_validates_input() {
        let path = std::env::temp_dir().join(format!(
            "openrad-server-switch-test-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let identity = |rid: u64| {
            Identity::from_secret(format!(r#"{{"format":"openrad-identity-v1","rid":{rid},"vip":"26.0.0.5","node_name":"test","address":"00000000000000000000000000000000","credential":"010203040506","server_address":"192.0.2.1"}}"#).as_bytes()).unwrap()
        };
        let directory = DataDir::open(Some(path.clone())).unwrap();
        fs::create_dir(directory.path.join("profile")).unwrap();
        directory.save_identity(&identity(1)).unwrap();
        let official = directory.identity();

        assert!(CustomServer::new(Ipv4Addr::UNSPECIFIED, 18301).is_err());
        assert!(CustomServer::new(Ipv4Addr::BROADCAST, 18301).is_err());
        assert!(CustomServer::new(Ipv4Addr::new(192, 0, 2, 10), 0).is_err());
        let server = CustomServer::new(Ipv4Addr::new(192, 0, 2, 10), 18301).unwrap();
        // A first switch needs a valid modulus; nothing is saved otherwise.
        assert!(directory.set_server(Some((server.clone(), None))).is_err());
        assert!(directory
            .set_server(Some((server.clone(), Some(vec![1, 2, 3]))))
            .is_err());
        assert!(directory.server().is_none());
        assert!(!directory.path.join(SERVER_FILE).exists());
        let modulus_file = directory.path.join("synthetic-modulus.bin");
        fs::write(&modulus_file, []).unwrap();
        assert!(read_modulus_file(&modulus_file).is_err());
        fs::write(&modulus_file, crate::SERVER_MODULUS).unwrap();

        directory
            .set_server(Some((
                server.clone(),
                Some(read_modulus_file(&modulus_file).unwrap()),
            )))
            .unwrap();
        assert_eq!(directory.server(), Some(server.clone()));
        assert_eq!(
            directory.identity_root(),
            directory.path.join("servers/192.0.2.10-18301")
        );
        // The new server has no identity yet; the official one is untouched.
        assert!(!directory.identity_file_present());
        assert_ne!(directory.identity(), official);
        assert_eq!(Identity::load(&official).unwrap().rid, 1);
        let endpoint = directory.use_server().unwrap();
        assert_eq!(
            (endpoint.host.as_str(), endpoint.port, crate::control_port()),
            ("192.0.2.10", 18301, 18301)
        );
        assert_eq!(endpoint.modulus, crate::SERVER_MODULUS);
        crate::set_control_port(0);
        fs::create_dir(directory.identity_root().join("profile")).unwrap();
        directory.save_identity(&identity(2)).unwrap();

        // Back to the official server, and to the custom one without a modulus.
        directory.set_server(None).unwrap();
        assert!(directory.server().is_none());
        assert_eq!(directory.load_identity().unwrap().rid, 1);
        assert_eq!(
            directory.use_server().unwrap().port,
            crate::DEFAULT_CONTROL_PORT
        );
        directory.set_server(Some((server.clone(), None))).unwrap();
        assert_eq!(directory.load_identity().unwrap().rid, 2);
        crate::set_control_port(0);

        // Another frontend's switch is seen when the profile lock is taken.
        let other = DataDir::open(Some(path.clone())).unwrap();
        other.set_server(None).unwrap();
        assert_eq!(directory.server(), Some(server));
        drop(directory.try_profile_lock().unwrap());
        assert!(directory.server().is_none());

        // Corrupt server settings fail visibly instead of using another slot.
        fs::write(directory.path.join(SERVER_FILE), b"{").unwrap();
        assert!(DataDir::open(Some(path.clone())).is_err());
        assert!(directory.profile_lock().is_err());
        fs::remove_dir_all(path).unwrap();
    }
    #[test]
    fn private_control_commands_preserve_the_wire_format_and_validate_passwords() {
        let request = Request::from_runtime(Command::Network(NetworkRequest::Create {
            name: "Synthetic LAN".into(),
            password: NetworkPassword::new("synthetic-password".into()).unwrap(),
        }))
        .unwrap();
        let json = zeroize::Zeroizing::new(serde_json::to_vec(&request).unwrap());
        let Request::Create { name, password } = serde_json::from_slice::<Request>(&json).unwrap()
        else {
            panic!("expected a create command");
        };
        assert_eq!(name, "Synthetic LAN");
        assert_eq!(password.as_str(), "synthetic-password");
        assert_eq!(format!("{password:?}"), "NetworkPassword([redacted])");
        assert!(serde_json::from_slice::<Request>(
            br#"{"command":"create","name":"Synthetic LAN","password":"short"}"#
        )
        .is_err());
    }
    #[test]
    fn full_service_command_queue_rejects_work_without_leaking_waiters() {
        let shared = shared();
        let (tx, rx) = mpsc::sync_channel(2);
        {
            let mut state = shared.state.lock().unwrap();
            state.phase = "connected";
            state.sender = Some(tx);
        }
        assert!(shared.queue(Command::RetryPeers).ok);
        assert!(shared.queue(Command::RetryInterface).ok);
        let rejected = shared.command(Command::Search {
            query: "synthetic".into(),
            cursor: 0,
        });
        assert!(!rejected.ok);
        assert!(rejected.message.contains("queue is full"));
        assert!(shared.state.lock().unwrap().pending.is_empty());
        assert!(!shared.queue(Command::RetryPeers).ok);
        assert!(matches!(rx.try_recv().unwrap(), Command::RetryPeers));
        assert!(shared.queue(Command::RetryPeers).ok);
        drop(rx);
        assert!(!shared.queue(Command::RetryPeers).ok);
    }

    #[cfg(unix)]
    #[test]
    fn slowly_dripped_control_requests_cannot_extend_the_read_deadline() {
        let (mut server, mut client) = UnixStream::pair().unwrap();
        client.write_all(b"{").unwrap();
        let writer = thread::spawn(move || {
            for _ in 0..50 {
                thread::sleep(Duration::from_millis(20));
                if client.write_all(b" ").is_err() {
                    break;
                }
            }
        });
        let started = Instant::now();
        assert!(read_bounded(&mut server, REQUEST_LIMIT, Duration::from_millis(100)).is_err());
        assert!(started.elapsed() < Duration::from_secs(1));
        drop(server);
        writer.join().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn control_reads_accept_the_limit_and_reject_an_extra_byte() {
        for length in [32, 33] {
            let (mut server, mut client) = UnixStream::pair().unwrap();
            client.write_all(&vec![b' '; length]).unwrap();
            client.shutdown(std::net::Shutdown::Write).unwrap();
            let result = read_bounded(&mut server, 32, Duration::from_secs(1));
            assert_eq!(result.is_ok(), length == 32);
        }
    }

    #[cfg(unix)]
    #[test]
    fn nonreading_control_clients_cannot_extend_the_write_deadline() {
        let (mut server, _client) = UnixStream::pair().unwrap();
        let payload = vec![0; REPLY_LIMIT as usize];
        let started = Instant::now();
        assert!(write_bounded(&mut server, &payload, Duration::from_millis(100)).is_err());
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[cfg(unix)]
    #[test]
    fn idle_control_clients_have_a_fixed_worker_limit() {
        let shared = Arc::new(shared());
        let mut workers = Vec::new();
        let mut clients = Vec::new();
        for _ in 0..CONTROL_CONNECTION_LIMIT {
            let (server, client) = UnixStream::pair().unwrap();
            dispatch_control_connection(server, shared.clone(), &mut workers).unwrap();
            clients.push(client);
        }
        let (server, _client) = UnixStream::pair().unwrap();
        assert_eq!(
            dispatch_control_connection(server, shared, &mut workers)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert_eq!(workers.len(), CONTROL_CONNECTION_LIMIT);
        drop(clients);
        for worker in workers.drain(..) {
            worker.join().unwrap();
        }
        workers.push(thread::spawn(|| {}));
        let until = Instant::now() + Duration::from_secs(2);
        while !workers[0].is_finished() {
            assert!(Instant::now() < until, "control worker did not finish");
            thread::yield_now();
        }
        reap_control_workers(&mut workers);
        assert!(workers.is_empty());
    }

    #[test]
    fn commands_fail_while_reconnecting_without_queuing() {
        let shared = shared();
        assert!(
            !shared
                .handle(Request::Join {
                    name: "Example".into(),
                    password: None
                })
                .ok
        );
        assert!(shared.state.lock().unwrap().pending.is_empty());
    }
    #[test]
    fn network_names_must_resolve_unambiguously() {
        let shared = shared();
        {
            let mut state = shared.state.lock().unwrap();
            state.phase = "connected";
            state.snapshot = Some(Arc::new(Snapshot {
                vip: Some(Ipv4Addr::new(26, 0, 0, 5)),
                networks: vec![
                    crate::protocol::Network {
                        name: "Same".into(),
                        network_id: "a".into(),
                        ..Default::default()
                    },
                    crate::protocol::Network {
                        name: "Same".into(),
                        network_id: "b".into(),
                        ..Default::default()
                    },
                ],
                ..Default::default()
            }));
        }
        assert!(shared.resolve_network("Same").is_err());
        assert_eq!(shared.resolve_network("a").unwrap(), "a");
    }
    #[test]
    fn joining_an_existing_network_is_idempotent() {
        let shared = shared();
        {
            let mut state = shared.state.lock().unwrap();
            state.phase = "connected";
            state.snapshot = Some(Arc::new(Snapshot {
                networks: vec![crate::protocol::Network {
                    name: "Friends".into(),
                    network_id: "a".into(),
                    ..Default::default()
                }],
                roles: BTreeMap::from([("a".into(), BTreeMap::from([(123, 2)]))]),
                ..Default::default()
            }));
        }
        let reply = shared.handle(Request::Join {
            name: "Friends".into(),
            password: None,
        });
        assert!(reply.ok);
        assert_eq!(reply.message, "Already joined");
        assert!(shared.state.lock().unwrap().pending.is_empty());
    }
    #[test]
    fn status_payload_matches_public_reply_after_all_status_inputs_change() {
        let shared = shared();
        let assert_matches = || {
            let payload = shared.reply_payload(Request::Status).unwrap();
            let actual: Value = serde_json::from_slice(&payload).unwrap();
            let expected = serde_json::to_value(shared.handle(Request::Status)).unwrap();
            assert_eq!(actual, expected);
            assert!(actual["data"]["snapshot"].is_null() || actual["data"]["snapshot"].is_object());
            actual
        };
        let connecting = assert_matches();
        assert_eq!(connecting["data"]["phase"], "connecting");
        assert!(connecting["data"]["error"].is_null());
        assert!(connecting["data"]["snapshot"].is_null());
        {
            let mut state = shared.lock_state();
            state.identity.as_mut().unwrap().node_name = "Renamed 漢字".into();
            state.preferences.force_relay = true;
            state.preferences.traffic_peers = Some([2, 20].into_iter().collect());
            state.preferences.broadcast_peers =
                Some(BroadcastSelection::Exclude([20].into_iter().collect()));
            state
                .preferences
                .blocked
                .insert("26.0.0.20".parse().unwrap(), BlockDirection::Both);
        }
        let renamed = assert_matches();
        assert_eq!(renamed["data"]["node_name"], "Renamed 漢字");
        assert_eq!(renamed["data"]["preferences"]["force_relay"], true);
        shared.update(Update::State(Snapshot {
            elapsed_secs: 42,
            traffic: runtime::Traffic {
                sent_bytes: 4321,
                ..Default::default()
            },
            ..Default::default()
        }));
        let connected = assert_matches();
        assert_eq!(connected["data"]["snapshot"]["elapsed_secs"], 42);
        assert_eq!(connected["data"]["snapshot"]["traffic"]["sent_bytes"], 4321);
        shared.disconnected("Synthetic reconnect reason".into());
        let reconnecting = assert_matches();
        assert_eq!(reconnecting["data"]["phase"], "reconnecting");
        assert_eq!(reconnecting["data"]["error"], "Synthetic reconnect reason");
        assert!(reconnecting["data"]["snapshot"].is_null());
        shared.lock_state().identity = None;
        assert!(assert_matches()["data"]["node_name"].is_null());
        let payload = shared.reply_payload(Request::BlockList).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&payload).unwrap(),
            serde_json::to_value(shared.handle(Request::BlockList)).unwrap()
        );
    }

    #[test]
    fn status_capture_releases_state_lock_and_retains_previous_snapshot() {
        let shared = shared();
        shared.update(Update::State(Snapshot {
            elapsed_secs: 42,
            ..Default::default()
        }));
        let captured = shared.status_snapshot();
        assert!(shared.state.try_lock().is_ok());
        shared.update(Update::State(Snapshot {
            elapsed_secs: 43,
            ..Default::default()
        }));
        shared.disconnected("Synthetic disconnect".into());
        let previous = serde_json::to_value(&captured).unwrap();
        assert_eq!(previous["phase"], "connected");
        assert_eq!(previous["snapshot"]["elapsed_secs"], 42);
        assert!(previous["error"].is_null());
        let current: Value = serde_json::from_slice(&shared.status_payload().unwrap()).unwrap();
        assert_eq!(current["data"]["phase"], "reconnecting");
        assert!(current["data"]["snapshot"].is_null());
    }

    #[test]
    fn status_preserves_snapshot_json_and_previous_snapshot_ownership() {
        let shared = shared();
        let snapshot = Snapshot {
            vip: Some(Ipv4Addr::new(26, 0, 0, 5)),
            networks: vec![crate::protocol::Network {
                name: "Synthetic LAN".into(),
                network_id: "synthetic-id".into(),
                ..Default::default()
            }],
            roles: BTreeMap::from([("synthetic-id".into(), BTreeMap::from([(123, 2)]))]),
            peers: BTreeMap::from([(
                2,
                runtime::PeerView {
                    peer: crate::protocol::Peer {
                        rid: 2,
                        name: "Synthetic peer".into(),
                        vip: "26.0.0.2".parse().unwrap(),
                        server: None,
                        state: 1,
                        network_ids: ["synthetic-id".into()].into_iter().collect(),
                    },
                    status: runtime::PeerState::Connected,
                    detail: String::new(),
                    transport: Some(crate::peer::TransportPath::DirectUdp),
                    endpoint: Some("192.0.2.20:12345".parse().unwrap()),
                },
            )]),
            ..Default::default()
        };
        let expected = serde_json::to_value(&snapshot).unwrap();
        shared.update(Update::State(snapshot));
        let previous = shared.state.lock().unwrap().snapshot.clone().unwrap();
        let reply = shared.status();
        assert!(reply.ok);
        assert_eq!(reply.message, "connected");
        assert_eq!(reply.data["snapshot"], expected);
        assert_eq!(reply.data["rid"], 123);
        assert_eq!(reply.data["phase"], "connected");
        assert_eq!(
            serde_json::from_slice::<Value>(&shared.status_payload().unwrap()).unwrap(),
            serde_json::to_value(&reply).unwrap()
        );
        let restored: Snapshot = serde_json::from_value(reply.data["snapshot"].clone()).unwrap();
        assert_eq!(
            restored.peers[&2].endpoint,
            Some("192.0.2.20:12345".parse().unwrap())
        );
        let mut legacy = reply.data["snapshot"].clone();
        legacy["peers"]["2"]
            .as_object_mut()
            .unwrap()
            .remove("endpoint");
        let restored: Snapshot = serde_json::from_value(legacy).unwrap();
        assert_eq!(restored.peers[&2].endpoint, None);
        shared.update(Update::State(Snapshot::default()));
        assert_eq!(serde_json::to_value(previous.as_ref()).unwrap(), expected);
        assert!(shared.status().data["snapshot"]["networks"]
            .as_array()
            .unwrap()
            .is_empty());
    }

    #[test]
    fn tagged_result_reaches_only_its_waiter() {
        let shared = shared();
        let (tx, rx) = mpsc::channel();
        shared.state.lock().unwrap().pending.insert(7, tx);
        shared.update(Update::CommandResult {
            id: 8,
            message: "other".into(),
            error: false,
            catalog: None,
        });
        assert!(rx.try_recv().is_err());
        shared.update(Update::CommandResult {
            id: 7,
            message: "done".into(),
            error: false,
            catalog: None,
        });
        assert_eq!(rx.recv().unwrap().message, "done");
    }
}
