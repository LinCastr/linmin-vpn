//! The native engine: openrad speaks Radmin's protocol, no Wine.

use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::fs::{self, File};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use linmin_ipc::{self as ipc, ChatWith, Fault, FaultCode, Phase, Request, Response, Snapshot, Step};
use openrad::daemon::{self, DataDir, MemberActionWire, Request as Rad};
use openrad::runtime::{BlockDirection, PeerState, Snapshot as RadSnapshot};

use crate::net::{NetOp, Tuning};
use crate::{health, net};
use crate::probe::{Latencies, Pinger};

const IDLE_EXIT: Duration = Duration::from_secs(60);
/// How long a start may take to connect and take over the interface.
const START_PATIENCE: Duration = Duration::from_secs(60);
const CONTROL_TIMEOUT: Duration = Duration::from_secs(1);
/// How long failed status calls may continue before the session is failed.
const STATUS_GRACE: Duration = Duration::from_secs(5);
/// Says that a reset asked for a new identity.
const NEW_IDENTITY: &str = "new-identity";
const LATENCY_PERIOD: Duration = Duration::from_secs(5);

/// What was said since this service started.
#[derive(Default)]
struct Chats {
    messages: HashMap<u64, Vec<ipc::Message>>,
    unread: HashMap<u64, u32>,
    /// The private chat with each person.
    private: HashMap<u64, u64>,
    /// Who each request to open a private chat was for.
    opening: HashMap<u64, u64>,
    /// Chats whose earlier messages were asked for.
    loaded: HashSet<u64>,
    sent: u32,
}

impl Chats {
    fn receive(&mut self, event: openrad::chat::Event, own: u64, alias: &str, live: Option<&RadSnapshot>) {
        // The server sends back what this machine says, too.
        let mine = event.author == own;
        let network = live.is_some_and(|l| l.networks.iter().any(|n| n.chat == Some(event.chat)));
        if !network && !mine {
            self.private.insert(event.author, event.chat);
        }
        let messages = self.messages.entry(event.chat).or_default();
        if messages.iter().any(|m| m.id == event.id) {
            return;
        }
        let author = if mine {
            alias.into()
        } else {
            live.and_then(|l| l.peers.get(&event.author)).map_or_else(String::new, |p| p.peer.name.clone())
        };
        messages.push(ipc::Message { id: event.id, author, mine, time: if event.history { 0 } else { now() }, text: event.text });
        messages.sort_by_key(|m| m.id);
        if !mine && !event.history {
            *self.unread.entry(event.chat).or_default() += 1;
        }
    }

    fn unread(&self, chat: Option<u64>) -> u32 {
        chat.and_then(|c| self.unread.get(&c)).copied().unwrap_or(0)
    }
}

pub struct Native {
    inner: Mutex<Inner>,
    /// Serializes interface setup, attachment and teardown without locking snapshots.
    interface: Mutex<()>,
    poll: Mutex<()>,
    configure: Mutex<()>,
}

#[derive(Default)]
struct AppliedOptions {
    firewall: ipc::Extra,
    lan_broadcast: ipc::Extra,
    blocked: ipc::Extra,
    blocked_peers: ipc::Extra,
}

impl AppliedOptions {
    fn pending() -> Self {
        Self {
            firewall: ipc::Extra::Working,
            lan_broadcast: ipc::Extra::Working,
            blocked: ipc::Extra::Working,
            blocked_peers: ipc::Extra::Working,
        }
    }

    fn apply(
        options: &ipc::Options,
        firewall: impl FnOnce(bool) -> Result<String, Fault>,
        broadcast: impl FnOnce(bool) -> Result<(), Fault>,
        ports: impl FnOnce(&[u16]) -> Result<(), Fault>,
        peers: impl FnOnce(&[Ipv4Addr]) -> Result<(), Fault>,
    ) -> Self {
        let state = |enabled, result: Result<String, Fault>| match result {
            Ok(text) if enabled => ipc::Extra::Active(text),
            Ok(_) => ipc::Extra::Off,
            Err(f) => ipc::Extra::Failed(f),
        };
        Self {
            firewall: state(options.firewall, firewall(options.firewall)),
            lan_broadcast: state(options.lan_broadcast, broadcast(options.lan_broadcast).map(|()| String::new())),
            blocked: state(!options.blocked_ports.is_empty(), ports(&options.blocked_ports).map(|()| options.blocked_ports.len().to_string())),
            blocked_peers: state(!options.blocked_peers.is_empty(), peers(&options.blocked_peers).map(|()| options.blocked_peers.len().to_string())),
        }
    }

    fn result(&self) -> Result<(), Fault> {
        let mut failures = [
            ("Firewall", &self.firewall),
            ("LAN searches", &self.lan_broadcast),
            ("Blocked ports", &self.blocked),
            ("Blocked peers", &self.blocked_peers),
        ].into_iter().filter_map(|(name, state)| match state {
            ipc::Extra::Failed(fault) => Some((fault.code, format!("{name}: {}", fault.message))),
            _ => None,
        });
        if let Some((code, first)) = failures.next() {
            let message = std::iter::once(first).chain(failures.map(|(_, message)| message)).collect::<Vec<_>>().join("\n");
            Err(Fault::new(code, message))
        } else {
            Ok(())
        }
    }
}

fn selected_server() -> Option<ipc::Server> {
    let custom = if data_path().try_exists().ok()? { data_dir().ok()?.server() } else { None };
    Some(match custom {
        Some(c) => ipc::Server { custom: true, endpoint: std::net::SocketAddrV4::new(c.host, c.port) },
        None => ipc::Server {
            custom: false,
            endpoint: std::net::SocketAddrV4::new(openrad::DEFAULT_BOOTSTRAP_HOST.parse().ok()?, openrad::DEFAULT_CONTROL_PORT),
        },
    })
}

struct Inner {
    server: Option<ipc::Server>,
    phase: Phase,
    /// Bumped by every start and stop, so a late start knows it was overtaken.
    generation: u64,
    started: Instant,
    status_failed_since: Option<Instant>,
    cleaning_up: bool,
    daemon: Option<Arc<net::Net>>,
    service: Option<JoinHandle<()>>,
    pending_tap: Option<File>,
    rid: u64,
    address: Option<Ipv4Addr>,
    alias: String,
    live: Option<RadSnapshot>,
    latencies: HashMap<Ipv4Addr, u32>,
    chats: Chats,
    hosts: ipc::Extra,
    #[cfg(target_os = "linux")]
    host_entries: std::collections::BTreeMap<String, Ipv4Addr>,
    options: ipc::Options,
    applied: AppliedOptions,
    last_request: Instant,
    shutdown: bool,
    /// Was on, lost the servers, and the engine is getting them back.
    reconnecting: bool,
}

fn data_path() -> PathBuf {
    std::env::var_os("LINMIN_NATIVE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| crate::data_home().join("linmin-vpn/native"))
}

fn data_dir() -> Result<DataDir> {
    DataDir::open(Some(data_path()))
}

/// Registers this machine with the Radmin servers, once.
fn register(dir: &DataDir) -> Result<()> {
    let _lock = dir.profile_lock()?;
    if dir.identity_file_present() {
        return Ok(());
    }
    let server = dir.use_server()?;
    let profile = dir.identity_root().join("profile");
    if dir.server().is_some() {
        // A failed bootstrap must not leave an empty profile that prevents retries.
        let staged = profile_staging(&profile);
        let reports = openrad::output::ReportDirectory::new(&staged)?;
        let result = openrad::session::Session::provision(&server.modulus, &hostname(), &server.host, &reports)
            .and_then(|_| Ok(move_profile(&staged, &profile)?));
        if result.is_err() {
            let _ = fs::remove_dir_all(staged);
        }
        return result;
    }
    let reports = openrad::output::ReportDirectory::new(&profile)?;
    // Keep the address and networks this machine had under Wine.
    let hive = std::fs::read_to_string(crate::import::hive_path()).unwrap_or_default();
    if !data_path().join(NEW_IDENTITY).exists()
        && let Some(record) = crate::import::identity(&hive)
    {
        openrad::protocol::Identity::from_secret(record.as_bytes())?.save(&reports)?;
        return Ok(());
    }
    openrad::session::Session::provision(&server.modulus, &hostname(), &server.host, &reports)?;
    Ok(())
}

/// The name of this computer, as friends will see it.
fn hostname() -> String {
    let mut name = [0u8; 256];
    // SAFETY: the pointer and length are those of a live buffer. Its last byte
    // stays 0 whatever happens.
    unsafe { libc::gethostname(name.as_mut_ptr().cast(), name.len() - 1) };
    let name = std::ffi::CStr::from_bytes_until_nul(&name).unwrap_or_default().to_string_lossy();
    // macOS adds the suffix it announces itself with.
    match name.trim().trim_end_matches(".local") {
        "" => std::env::consts::OS.into(),
        name => name.into(),
    }
}

/// Give the worker time to listen and exit. Keep the handle if it is still running.
fn stop_service(service: JoinHandle<()>) -> Option<JoinHandle<()>> {
    if service.is_finished() {
        let _ = service.join();
        return None;
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    let dir = data_dir().ok();
    let mut acknowledged = false;
    while !service.is_finished() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Some(service);
        }
        if !acknowledged && let Some(dir) = &dir {
            acknowledged = daemon::request_with_timeout(dir, &Rad::Stop, CONTROL_TIMEOUT.min(remaining))
                .is_ok_and(|reply| reply.ok);
        }
        std::thread::sleep(Duration::from_millis(100).min(remaining));
    }
    let _ = service.join();
    None
}

fn give_interface(tap: File) -> Result<()> {
    let reply = daemon::attach_interface(&data_dir()?, tap)?;
    if !reply.ok {
        bail!("the service refused the interface: {}", reply.message);
    }
    Ok(())
}

fn service_status() -> Option<serde_json::Value> {
    let reply = daemon::request_with_timeout(&data_dir().ok()?, &Rad::Status, CONTROL_TIMEOUT).ok()?;
    reply.ok.then_some(reply.data)
}

fn command(request: Rad) -> Result<serde_json::Value, Fault> {
    let internal = |e: anyhow::Error| Fault::new(FaultCode::Internal, format!("{e:#}"));
    let dir = data_dir().map_err(internal)?;
    // No service answering: the VPN is off.
    let result = match &request {
        // These are local control operations under the interface lock.
        Rad::RetryPeers | Rad::Reconnect | Rad::BroadcastPeers { .. } | Rad::Configure { .. } | Rad::Block { .. } | Rad::Unblock { .. } | Rad::BlockList =>
            daemon::request_with_timeout(&dir, &request, CONTROL_TIMEOUT),
        _ => daemon::request(&dir, &request),
    };
    let reply = result.map_err(|_| Fault::new(FaultCode::NotConnected, "the VPN is off"))?;
    if reply.ok { Ok(reply.data) } else { Err(Fault::new(FaultCode::Internal, reply.message)) }
}

/// Where a reset puts what it replaces.
fn aside() -> PathBuf {
    data_path().with_extension("before-reset")
}

fn profile_staging(path: &Path) -> PathBuf {
    path.with_extension(format!("reset-{}-{}", std::process::id(), sequence()))
}

fn move_profile(from: &Path, to: &Path) -> io::Result<()> {
    let from = CString::new(from.as_os_str().as_bytes())?;
    let to = CString::new(to.as_os_str().as_bytes())?;
    // Both paths are NUL-terminated. A competing destination is left in place.
    #[cfg(target_os = "linux")]
    let result = unsafe {
        // musl does not export a renameat2 wrapper.
        libc::syscall(libc::SYS_renameat2, libc::AT_FDCWD, from.as_ptr(), libc::AT_FDCWD, to.as_ptr(), libc::RENAME_NOREPLACE)
    };
    #[cfg(target_os = "macos")]
    let result = unsafe { libc::renamex_np(from.as_ptr(), to.as_ptr(), libc::RENAME_EXCL) };
    if result == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

fn restore_profile(
    active: &Path,
    saved: &Path,
    displaced: &Path,
    rename: impl Fn(&Path, &Path) -> io::Result<()>,
) -> io::Result<bool> {
    let moved = match rename(active, displaced) {
        Ok(()) => true,
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => return Err(e),
    };
    if let Err(e) = rename(saved, active) {
        if moved {
            // If putting it back also fails, it remains recoverable at displaced.
            if let Err(rollback) = rename(displaced, active) {
                return Err(io::Error::other(format!(
                    "{e}. Current data remains at {} ({rollback})", displaced.display()
                )));
            }
        }
        return Err(e);
    }
    Ok(moved)
}

/// The logs of this engine, each with its end if it is long.
fn logs() -> Vec<ipc::Log> {
    fn walk(dir: &std::path::Path, depth: u8, out: &mut Vec<ipc::Log>) {
        for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let path = entry.path();
            let Ok(kind) = entry.file_type() else { continue };
            if kind.is_dir() && depth < 3 {
                walk(&path, depth + 1, out);
            } else if kind.is_file() && path.extension().is_some_and(|e| e == "log" || e == "jsonl") {
                // Diagnostics polls this endpoint. Never re-read the entire log.
                use std::io::{Read, Seek, SeekFrom};
                let Ok(mut file) = File::open(&path) else { continue };
                let Ok(len) = file.seek(SeekFrom::End(0)) else { continue };
                let mut tail = Vec::new();
                if file.seek(SeekFrom::Start(len.saturating_sub(120_000))).is_err()
                    || file.take(120_000).read_to_end(&mut tail).is_err()
                {
                    continue;
                }
                out.push(ipc::Log {
                    name: entry.file_name().to_string_lossy().into_owned(),
                    text: String::from_utf8_lossy(&tail).into_owned(),
                });
            }
        }
    }
    let mut out = Vec::new();
    walk(&data_path(), 0, &mut out);
    // The desktop shows a limited number of lines. Prefer current logs to rotations.
    out.sort_by_key(|log| !matches!(log.name.as_str(), "connection.jsonl" | "service.log"));
    out
}

impl Native {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(Inner {
                server: selected_server(),
                phase: Phase::Off,
                generation: 0,
                started: Instant::now(),
                status_failed_since: None,
                cleaning_up: false,
                daemon: None,
                service: None,
                pending_tap: None,
                rid: 0,
                address: None,
                alias: String::new(),
                live: None,
                latencies: HashMap::new(),
                chats: Chats::default(),
                hosts: ipc::Extra::Off,
                #[cfg(target_os = "linux")]
                host_entries: Default::default(),
                options: ipc::Options::default(),
                applied: AppliedOptions::default(),
                last_request: Instant::now(),
                shutdown: false,
                reconnecting: false,
            }),
            interface: Mutex::new(()),
            poll: Mutex::new(()),
            configure: Mutex::new(()),
        }
    }

    pub fn finished(&self) -> bool {
        let s = self.inner.lock().unwrap();
        let idle = matches!(s.phase, Phase::Off | Phase::Failed(_)) && s.last_request.elapsed() > IDLE_EXIT;
        s.shutdown || idle
    }

    pub fn close(&self) {
        self.stop_session(None, Phase::Off);
    }

    fn fail(&self, generation: u64, fault: Fault) {
        self.stop_session(Some(generation), Phase::Failed(fault));
    }

    fn stop_session(&self, expected: Option<u64>, phase: Phase) {
        let (generation, daemon, service, tap) = {
            let mut s = self.inner.lock().unwrap();
            if s.cleaning_up || expected.is_some_and(|generation| generation != s.generation) {
                return;
            }
            s.generation += 1;
            s.cleaning_up = true;
            s.phase = if phase == Phase::Off { Phase::Stopping } else { phase.clone() };
            s.address = None;
            s.live = None;
            s.latencies.clear();
            s.reconnecting = false;
            s.status_failed_since = None;
            s.hosts = ipc::Extra::Off;
            #[cfg(target_os = "linux")]
            s.host_entries.clear();
            s.applied = AppliedOptions::default();
            (s.generation, s.daemon.take(), s.service.take(), s.pending_tap.take())
        };
        let _interface = self.interface.lock().unwrap();
        drop(tap);
        let service = service.and_then(stop_service);
        if let Some(daemon) = daemon {
            daemon.close();
        }
        let mut s = self.inner.lock().unwrap();
        if s.generation == generation {
            s.service = service;
            s.cleaning_up = false;
            if s.phase == Phase::Stopping {
                s.phase = phase;
            }
        }
    }

    fn start(self: &Arc<Self>, options: ipc::Options) -> Result<(), Fault> {
        options.hosts.validate()?;
        options.broadcast_peers.validate(None)?;
        let generation = {
            let mut s = self.inner.lock().unwrap();
            if s.cleaning_up {
                return Err(Fault::new(FaultCode::BadRequest, "the previous VPN session is still stopping"));
            }
            if !matches!(s.phase, Phase::Off | Phase::Failed(_)) {
                return Ok(());
            }
            if s.service.as_ref().is_some_and(|service| !service.is_finished()) {
                return Err(Fault::new(FaultCode::ServiceExited, "the previous protocol service is still stopping"));
            }
            s.service = None;
            openrad::portmap::set_enabled(options.port_mapping);
            s.options = options;
            s.generation += 1;
            s.phase = Phase::Starting(Step::Connecting);
            s.started = Instant::now();
            s.generation
        };
        let me = Arc::clone(self);
        std::thread::spawn(move || {
            if let Err(e) = me.bring_up(generation) {
                me.fail(generation, Fault::new(FaultCode::NetworkFailed, format!("{e:#}")));
            }
        });
        Ok(())
    }

    fn step(&self, generation: u64, step: Step) -> Result<()> {
        let mut s = self.inner.lock().unwrap();
        if s.generation != generation {
            bail!("stopped");
        }
        s.phase = Phase::Starting(step);
        Ok(())
    }

    fn make_interface(&self, generation: u64, vip: Ipv4Addr) -> Result<File> {
        let [a, b, c, d] = vip.octets();
        self.step(generation, Step::CreatingInterface)?;
        let daemon = Arc::new(net::Net::connect()?);
        daemon.apply(&NetOp::Open { mac: [0x02, 0x1a, a, b, c, d] })?;
        {
            let mut s = self.inner.lock().unwrap();
            if s.generation != generation {
                drop(s);
                daemon.close();
                bail!("stopped");
            }
            s.daemon = Some(Arc::clone(&daemon));
        }
        daemon.apply(&NetOp::AddV4(vip))?;
        let v6 = Ipv6Addr::new(0xfdfd, 0, 0, 0, 0, 0, u16::from_be_bytes([a, b]), u16::from_be_bytes([c, d]));
        daemon.apply(&NetOp::AddV6(v6))?;
        daemon.open_tap()
    }

    fn bring_up(&self, generation: u64) -> Result<()> {
        let _interface = self.interface.lock().unwrap();
        self.step(generation, Step::Connecting)?;
        let dir = data_dir()?;
        register(&dir)?;
        let identity = dir.load_identity()?;
        let vip = identity.vip;

        {
            let mut s = self.inner.lock().unwrap();
            if s.generation != generation {
                bail!("stopped");
            }
            (s.rid, s.address, s.alias) = (identity.rid, Some(vip), identity.node_name.clone());
        }
        let tap = if no_tap() { None } else { Some(self.make_interface(generation, vip)?) };

        self.step(generation, Step::StartingService)?;
        let mut s = self.inner.lock().unwrap();
        if s.generation != generation {
            bail!("stopped");
        }
        // Apply relay policy before the first connection attempt. Preserve all
        // profile-owned settings, including the engine's directional blocks.
        {
            let _profile = dir.try_profile_lock()?;
            let _stopped = dir.stopped_lock()?;
            let mut preferences = dir.preferences()?;
            use openrad::runtime::BroadcastSelection;
            s.options.broadcast_peers.validate(Some(identity.rid))?;
            let selection = match &s.options.broadcast_peers {
                ipc::BroadcastPeers::All => BroadcastSelection::All,
                ipc::BroadcastPeers::Include(ids) => BroadcastSelection::Include(ids.clone()),
                ipc::BroadcastPeers::Exclude(ids) => BroadcastSelection::Exclude(ids.clone()),
            };
            if preferences.force_relay != s.options.force_relay || preferences.broadcast_selection() != selection {
                preferences.set_broadcast_selection(selection);
                preferences.force_relay = s.options.force_relay;
                dir.save_preferences(&preferences)?;
            }
        }
        s.pending_tap = tap;
        s.started = Instant::now();
        s.phase = Phase::Starting(Step::Connecting);
        s.service = Some(std::thread::spawn(move || {
            if let Err(e) = daemon::run_with(dir, no_tap(), !no_tap()) {
                eprintln!("linmin-supervisor: openrad: {e:#}");
            }
        }));
        Ok(())
    }

    fn apply_options(&self, expected: Option<u64>, desired: Option<ipc::Options>) -> Result<(), Fault> {
        let _configure = self.configure.lock().unwrap();
        let (generation, daemon, options, configure_relay, broadcast) = {
            let mut s = self.inner.lock().unwrap();
            if expected.is_some_and(|generation| generation != s.generation) {
                return Err(Fault::new(FaultCode::NotConnected, "the VPN session changed"));
            }
            let configure_relay = matches!(s.phase, Phase::On | Phase::Starting(_))
                && s.service.is_some()
                && desired.as_ref().is_some_and(|o| {
                    o.force_relay != s.options.force_relay
                        || s.live.as_ref().is_some_and(|live| live.force_relay != o.force_relay)
                });
            let mut broadcast = None;
            if let Some(options) = &desired {
                options.hosts.validate()?;
                if s.options.hosts != options.hosts && matches!(s.hosts, ipc::Extra::Failed(_)) {
                    s.hosts = ipc::Extra::Off;
                }
                let active = matches!(s.phase, Phase::On | Phase::Starting(_)) && s.service.is_some();
                options.broadcast_peers.validate(active.then_some(s.rid))?;
                if active && options.broadcast_peers != s.options.broadcast_peers {
                    broadcast = Some(s.options.broadcast_peers.clone());
                }
            }
            if let Some(options) = desired {
                openrad::portmap::set_enabled(options.port_mapping);
                s.options = options;
            }
            if s.daemon.is_some() {
                s.applied = AppliedOptions::pending();
            }
            (s.generation, s.daemon.clone(), s.options.clone(), configure_relay, broadcast)
        };
        let selection = if let Some(previous) = broadcast {
            let targets = options.broadcast_peers.selected().into_iter().flatten().map(u64::to_string).collect();
            let exclude = matches!(options.broadcast_peers, ipc::BroadcastPeers::Exclude(_));
            if let Err(e) = self.with_service(generation, || command(Rad::BroadcastPeers { targets: Some(targets), exclude })) {
                let mut s = self.inner.lock().unwrap();
                if s.generation == generation {
                    s.options.broadcast_peers = previous;
                }
                Err(e)
            } else {
                Ok(())
            }
        } else {
            Ok(())
        };
        let relay = if configure_relay {
            self.with_service(generation, || {
                let mut preferences = data_dir().and_then(|dir| dir.preferences())
                    .map_err(|e| Fault::new(FaultCode::Internal, format!("{e:#}")))?;
                preferences.force_relay = options.force_relay;
                command(Rad::Configure { preferences }).map(|_| ())
            })
        } else {
            Ok(())
        };
        let Some(daemon) = daemon else { return selection.and(relay) };
        let applied = AppliedOptions::apply(
            &options,
            |on| daemon.set_firewall(on),
            |on| daemon.tune(Tuning::LanBroadcast(on)),
            |ports| daemon.block_ports(ports),
            |peers| daemon.block_peers(peers),
        );
        let mut s = self.inner.lock().unwrap();
        if s.generation != generation {
            return Err(Fault::new(FaultCode::NotConnected, "the VPN session changed"));
        }
        let result = applied.result();
        s.applied = applied;
        selection.and(result).and(relay)
    }

    /// Teardown and replacement cannot reuse the socket during the request.
    fn with_service<T>(&self, generation: u64, call: impl FnOnce() -> Result<T, Fault>) -> Result<T, Fault> {
        let _interface = self.interface.lock().unwrap();
        {
            let s = self.inner.lock().unwrap();
            if generation != s.generation || s.cleaning_up || s.service.as_ref().is_none_or(JoinHandle::is_finished) {
                return Err(Fault::new(FaultCode::NotConnected, "the VPN session changed"));
            }
        }
        call()
    }

    fn session_command(&self, request: Rad) -> Result<(), Fault> {
        let generation = {
            let s = self.inner.lock().unwrap();
            if s.phase != Phase::On || s.reconnecting || s.status_failed_since.is_some() {
                return Err(Fault::new(FaultCode::NotConnected, "the VPN is not connected"));
            }
            s.generation
        };
        self.with_service(generation, || command(request).map(|_| ()))
    }

    fn stealth(&self, change: Option<daemon::BlockChange>) -> Result<Response, Fault> {
        let s = self.inner.lock().unwrap();
        let mut data = if s.phase == Phase::On {
            let generation = s.generation;
            drop(s);
            let request = match change {
                Some((address, Some(direction))) => Rad::Block { address, direction },
                Some((address, None)) => Rad::Unblock { address },
                None => Rad::BlockList,
            };
            self.with_service(generation, || command(request))?
        } else {
            // Keep reset/start from replacing the profile during an offline edit.
            Self::off(&s)?;
            let reply = data_dir().and_then(|dir| daemon::stealth_block(&dir, change))
                .map_err(|e| Fault::new(FaultCode::Internal, format!("{e:#}")))?;
            if !reply.ok {
                return Err(Fault::new(FaultCode::BadRequest, reply.message));
            }
            reply.data
        };
        serde_json::from_value(data["blocked"].take()).map(Response::BlockList)
            .map_err(|e| Fault::new(FaultCode::Internal, e.to_string()))
    }

    fn send_chat(self: &Arc<Self>, with: ChatWith, text: String) -> Result<(), Fault> {
        let mut chat = chat_of(&self.inner.lock().unwrap(), with);
        if let (None, ChatWith::Node(node)) = (chat, with) {
            let request = sequence();
            self.inner.lock().unwrap().chats.opening.insert(request, node);
            command(Rad::Chat { record: openrad::chat::start(request, node) })?;
            let deadline = Instant::now() + Duration::from_secs(5);
            while chat.is_none() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(100));
                self.tick();
                chat = chat_of(&self.inner.lock().unwrap(), with);
            }
        }
        let chat = chat.ok_or_else(|| Fault::new(FaultCode::Timeout, "the chat did not open"))?;
        let local = {
            let mut s = self.inner.lock().unwrap();
            s.chats.sent += 1;
            s.chats.sent
        };
        command(Rad::Chat { record: openrad::chat::post(sequence(), chat, local, &text) })?;
        Ok(())
    }

    fn check(&self) -> ipc::Health {
        let snapshot = self.snapshot();
        
        if snapshot.phase == Phase::On {
            let blocked = self.inner.lock().unwrap().options.blocked_ports.clone();
            health::check_on(&snapshot, !snapshot.reconnecting, None, &blocked)
        } else {
            health::check_off()
        }
    }

    /// Changes this session only.
    fn tune(&self) -> Result<ipc::Health, Fault> {
        let daemon = self.inner.lock().unwrap().daemon.clone();
        let daemon = daemon.ok_or_else(|| Fault::new(FaultCode::NotConnected, "the VPN is off"))?;
        let found = self.check();
        if found.findings.iter().any(|f| matches!(f, ipc::Finding::Route { elsewhere: Some(_) })) {
            daemon.tune(Tuning::RoutePriority(true))?;
        }
        if let Some(mtu) = found.better_mtu() {
            daemon.tune(Tuning::Mtu(mtu))?;
        }
        self.apply_options(None, None)?;
        Ok(self.check())
    }

    fn off(s: &Inner) -> Result<(), Fault> {
        if matches!(s.phase, Phase::Off | Phase::Failed(_))
            && !s.cleaning_up
            && s.service.as_ref().is_none_or(JoinHandle::is_finished)
        {
            Ok(())
        } else {
            Err(Fault::new(FaultCode::BadRequest, "the VPN is on or still stopping"))
        }
    }

    fn set_server(&self, choice: Option<ipc::CustomServer>) -> Result<(), Fault> {
        let mut s = self.inner.lock().unwrap();
        Self::off(&s)?;
        let change = || -> Result<()> {
            let dir = data_dir()?;
            let _profile = dir.try_profile_lock()?;
            let _stopped = dir.stopped_lock()?;
            let selected = match choice {
                None => None,
                Some(c) => {
                    anyhow::ensure!(c.modulus.is_absolute(), "Choose an absolute modulus path");
                    Some((daemon::CustomServer::new(c.host, c.port)?, Some(daemon::read_modulus_file(&c.modulus)?)))
                }
            };
            dir.set_server(selected)
        };
        change().map_err(|e| Fault::new(FaultCode::BadRequest, format!("{e:#}")))?;
        s.server = selected_server();
        s.chats = Chats::default();
        s.alias.clear();
        s.rid = 0;
        s.phase = Phase::Off;
        Ok(())
    }

    fn reset(&self, keep_identity: bool) -> Result<(), Fault> {
        let mut s = self.inner.lock().unwrap();
        Self::off(&s)?;
        if keep_identity {
            return Ok(());
        }
        let io = |e: io::Error| Fault::new(FaultCode::Internal, format!("reset: {e}"));
        let (active, saved) = (data_path(), aside());
        match fs::symlink_metadata(&saved) {
            Ok(_) => return Err(Fault::new(FaultCode::BadRequest, "restore the previous data before resetting again")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(io(e)),
        }
        let staged = profile_staging(&active);
        if let Some(parent) = staged.parent().filter(|path| !path.as_os_str().is_empty()) {
            fs::DirBuilder::new().recursive(true).mode(0o700).create(parent).map_err(io)?;
        }
        fs::DirBuilder::new().mode(0o700).create(&staged).map_err(io)?;
        let reset = (|| {
            // Prepare the new identity marker before touching the current profile.
            fs::write(staged.join(NEW_IDENTITY), "")?;
            match move_profile(&active, &saved) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
            move_profile(&staged, &active)
        })();
        if let Err(e) = reset {
            let _ = fs::remove_dir_all(&staged);
            return Err(io(e));
        }
        s.server = selected_server();
        s.chats = Chats::default();
        Ok(())
    }

    fn undo_reset(&self) -> Result<(), Fault> {
        let mut s = self.inner.lock().unwrap();
        Self::off(&s)?;
        let io = |e: io::Error| Fault::new(FaultCode::Internal, format!("undo reset: {e}"));
        let (active, saved) = (data_path(), aside());
        match fs::symlink_metadata(&saved) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound =>
                return Err(Fault::new(FaultCode::BadRequest, "there is nothing to bring back")),
            Err(e) => return Err(io(e)),
        }
        let displaced = profile_staging(&active);
        let moved = restore_profile(&active, &saved, &displaced, move_profile).map_err(io)?;
        s.server = selected_server();
        s.chats = Chats::default();
        drop(s);
        if moved && let Err(e) = fs::remove_dir_all(&displaced) {
            eprintln!("linmin-supervisor: restored the profile. Could not remove {}: {e}", displaced.display());
        }
        Ok(())
    }

    /// Follows the service.
    pub fn tick(self: &Arc<Self>) {
        self.poll_status(service_status, Instant::now);
        #[cfg(target_os = "linux")]
        self.sync_hosts();
    }

    /// One outstanding operation at most. Consent can take arbitrarily long,
    /// so never block the status loop or hold a supervisor lock across D-Bus.
    #[cfg(target_os = "linux")]
    fn sync_hosts(self: &Arc<Self>) {
        let mut s = self.inner.lock().unwrap();
        let Some(daemon) = s.daemon.clone() else { return };
        if matches!(s.hosts, ipc::Extra::Working | ipc::Extra::Failed(_)) {
            return;
        }
        let entries = if s.options.hosts.enabled && s.phase == Phase::On && !s.reconnecting
            && s.status_failed_since.is_none() && let Some(live) = &s.live
        {
            let nets = networks(live, s.rid, &s.latencies, &s.chats);
            s.options.hosts.preview(&nets, Some(s.rid))
        } else {
            Default::default()
        };
        if entries == s.host_entries {
            return;
        }
        let generation = s.generation;
        let requested = s.options.hosts.clone();
        s.hosts = ipc::Extra::Working;
        let me = Arc::clone(self);
        std::thread::spawn(move || {
            let result = daemon.set_hosts(&entries);
            let mut s = me.inner.lock().unwrap();
            if s.generation != generation {
                return;
            }
            s.hosts = match result {
                Ok(()) => {
                    s.host_entries = entries;
                    if s.host_entries.is_empty() {
                        ipc::Extra::Off
                    } else {
                        ipc::Extra::Active(s.host_entries.len().to_string())
                    }
                }
                Err(e) if requested == s.options.hosts => ipc::Extra::Failed(e),
                Err(_) => ipc::Extra::Off,
            };
        });
    }

    fn poll_status(
        self: &Arc<Self>,
        status: impl FnOnce() -> Option<serde_json::Value>,
        clock: impl FnOnce() -> Instant,
    ) {
        // Chat requests also poll. Keep replies ordered within a session.
        let Ok(_poll) = self.poll.try_lock() else { return };
        let generation = {
            let s = self.inner.lock().unwrap();
            if !matches!(s.phase, Phase::Starting(_) | Phase::On) {
                return;
            }
            let Some(service) = &s.service else { return };
            let generation = s.generation;
            if service.is_finished() {
                drop(s);
                self.fail(generation, Fault::new(FaultCode::ServiceExited, "the protocol service stopped"));
                return;
            }
            generation
        };
        let data = status();
        let now = clock();
        let mut s = self.inner.lock().unwrap();
        if s.generation != generation {
            return;
        }
        if s.service.as_ref().is_some_and(JoinHandle::is_finished) {
            drop(s);
            self.fail(generation, Fault::new(FaultCode::ServiceExited, "the protocol service stopped"));
            return;
        }
        let startup_expired = matches!(s.phase, Phase::Starting(_))
            && now.duration_since(s.started) >= START_PATIENCE;
        let Some(mut data) = data else {
            let since = *s.status_failed_since.get_or_insert(now);
            s.reconnecting = s.phase == Phase::On;
            if startup_expired || now.duration_since(since) >= STATUS_GRACE {
                drop(s);
                self.fail(generation, Fault::new(FaultCode::Timeout, "the protocol service stopped answering status requests"));
            }
            return;
        };
        s.status_failed_since = None;
        let connected = data["phase"] == "connected";
        let live = serde_json::from_value::<Option<RadSnapshot>>(data["snapshot"].take()).ok().flatten();
        if let Some(name) = data["node_name"].as_str() {
            s.alias = name.into();
        }
        let (own, alias) = (s.rid, s.alias.clone());
        for (request, chat) in openrad::chat::take_opened() {
            if let Some(person) = s.chats.opening.remove(&request) {
                s.chats.private.insert(person, chat);
            }
        }
        for event in openrad::chat::take() {
            s.chats.receive(event, own, &alias, live.as_ref());
        }
        let ready = s.pending_tap.is_none() && (no_tap() || live.as_ref().is_some_and(|l| l.interface_ready));
        // The service reports an interface error until it takes over ours, so
        // only one that outlasts the start is a failure.
        let error = live.as_ref().and_then(|l| l.interface_error.clone());
        if startup_expired {
            let why = error.or_else(|| data["error"].as_str().map(Into::into));
            let why = why.unwrap_or_else(|| "timed out connecting to the Radmin servers".into());
            drop(s);
            self.fail(generation, Fault::new(FaultCode::Timeout, why));
            return;
        } else if connected && ready {
            // What was said during the gap is asked for again.
            if std::mem::take(&mut s.reconnecting) {
                s.chats.loaded.clear();
            }
            s.phase = Phase::On;
        } else if s.phase == Phase::On {
            s.reconnecting = true;
        }
        let initial_attach = s.pending_tap.is_some();
        let attach = connected && !ready && (initial_attach || (s.phase == Phase::On && s.daemon.is_some()));
        s.live = live;
        drop(s);
        if attach && let Err(e) = self.attach_session(generation) {
            if initial_attach {
                self.fail(generation, Fault::new(FaultCode::NetworkFailed, format!("{e:#}")));
            } else {
                eprintln!("linmin-supervisor: {e:#}");
            }
        }
    }

    fn attach_session(self: &Arc<Self>, generation: u64) -> Result<()> {
        let _interface = self.interface.lock().unwrap();
        let (tap, daemon) = {
            let mut s = self.inner.lock().unwrap();
            if s.generation != generation {
                return Ok(());
            }
            (s.pending_tap.take(), s.daemon.clone())
        };
        if let Some(tap) = tap {
            give_interface(tap)?;
            let me = Arc::clone(self);
            std::thread::spawn(move || {
                let _ = me.apply_options(Some(generation), None);
                // Only now that this version works.
                crate::remove_old_runtime();
            });
        } else if let Some(daemon) = daemon {
            // A session that came back after a drop starts without the interface.
            give_interface(daemon.open_tap()?)?;
        }
        Ok(())
    }

    pub fn follow_latencies(&self) {
        let mut latencies = Latencies::default();
        loop {
            std::thread::sleep(LATENCY_PERIOD);
            let (generation, peers) = {
                let s = self.inner.lock().unwrap();
                let peers: Vec<Ipv4Addr> = s.live
                    .iter()
                    .flat_map(|l| l.peers.values())
                    .filter(|p| p.status == PeerState::Connected)
                    .map(|p| p.peer.vip)
                    .collect();
                (s.generation, peers)
            };
            let _ = latencies.measure(&peers, Duration::from_secs(1));
            let mut s = self.inner.lock().unwrap();
            if s.generation == generation {
                s.latencies = latencies.current();
            }
        }
    }

    fn snapshot(&self) -> Snapshot {
        let s = self.inner.lock().unwrap();
        let on = s.phase == Phase::On;
        let status_available = on && s.status_failed_since.is_none();
        let live = s.live.as_ref().filter(|_| status_available);
        let traffic = live.map(|l| &l.traffic);
        Snapshot {
            underlay: live.and_then(underlay),
            server: s.server.clone(),
            phase: s.phase.clone(),
            firewall: s.applied.firewall.clone(),
            hosts: s.hosts.clone(),
            broadcast_peers: s.options.broadcast_peers.clone(),
            lan_broadcast: Some(s.applied.lan_broadcast.clone()),
            blocked: s.applied.blocked.clone(),
            blocked_peers: s.applied.blocked_peers.clone(),
            can_undo_reset: aside().exists(),
            reconnecting: on && s.reconnecting,
            ip: s.address.filter(|_| status_available),
            alias: s.alias.clone(),
            rid: status_available.then_some(s.rid),
            sent_bytes: traffic.map_or(0, |t| t.sent_bytes),
            received_bytes: traffic.map_or(0, |t| t.received_bytes),
            sent_frames: traffic.map_or(0, |t| t.sent_frames),
            received_frames: traffic.map_or(0, |t| t.received_frames),
            dropped: traffic.map_or(0, |t| t.dropped),
            elapsed_secs: live.map_or(0, |l| l.elapsed_secs),
            latency_ms: live.map_or(0, |l| l.latency_ms),
            restricted_traffic: live.is_some_and(|l| l.restricted_traffic),
            retry_queued: live.map_or(0, |l| l.retry_queued),
            retry_active: live.map_or(0, |l| l.retry_active),
            force_relay: live.is_some_and(|l| l.force_relay),
            interface_ready: live.is_some_and(|l| l.interface_ready),
            interface_error: live.and_then(|l| l.interface_error.clone()),
            networks: live.map(|l| networks(l, s.rid, &s.latencies, &s.chats)),
            seen: vec![],
            log: data_path().join("service.log").to_string_lossy().into_owned(),
        }
    }

    pub fn handle(self: &Arc<Self>, req: Request) -> Result<Response, Fault> {
        self.inner.lock().unwrap().last_request = Instant::now();
        match req {
            Request::Hello => {
                return Ok(Response::Hello { version: env!("CARGO_PKG_VERSION").into() });
            }
            Request::Snapshot => return Ok(Response::Snapshot(Box::new(self.snapshot()))),
            Request::SetServer(choice) => self.set_server(choice)?,
            Request::Start(options) => self.start(options)?,
            Request::Configure(options) => {
                self.apply_options(None, Some(options))?;
                #[cfg(target_os = "linux")]
                self.sync_hosts();
            }
            Request::Stop => self.close(),
            Request::RetryPeers => self.session_command(Rad::RetryPeers)?,
            Request::Reconnect => self.session_command(Rad::Reconnect)?,
            Request::Block { ip, direction } => {
                let direction = match direction {
                    ipc::BlockDirection::Incoming => BlockDirection::Incoming,
                    ipc::BlockDirection::Outgoing => BlockDirection::Outgoing,
                    ipc::BlockDirection::Both => BlockDirection::Both,
                };
                return self.stealth(Some((ip.to_string(), Some(direction))));
            }
            Request::Unblock { ip } => return self.stealth(Some((ip.to_string(), None))),
            Request::BlockList => return self.stealth(None),
            Request::ClearFailure => {
                let mut s = self.inner.lock().unwrap();
                if matches!(s.phase, Phase::Failed(_)) {
                    s.phase = Phase::Off;
                }
            }
            Request::Shutdown => {
                let mut s = self.inner.lock().unwrap();
                if !matches!(s.phase, Phase::Off | Phase::Failed(_)) {
                    return Err(Fault::new(FaultCode::BadRequest, "the VPN is on"));
                }
                s.shutdown = true;
            }
            Request::Ping { ip } => {
                let mut pinger = Pinger::new(ip)
                    .map_err(|e| Fault::new(FaultCode::Internal, format!("this system does not allow pings: {e}")))?;
                return Ok(Response::Ping(pinger.ping()));
            }
            Request::Chat { with } => {
                let mut s = self.inner.lock().unwrap();
                if s.phase != Phase::On {
                    return Err(Fault::new(FaultCode::NotConnected, "the VPN is off"));
                }
                let Some(chat) = chat_of(&s, with) else { return Ok(Response::Chat(vec![])) };
                if s.chats.loaded.insert(chat) {
                    drop(s);
                    command(Rad::Chat { record: openrad::chat::history(sequence(), chat) })?;
                    // The next look has it, if this wait is too short.
                    std::thread::sleep(Duration::from_millis(700));
                    self.tick();
                    s = self.inner.lock().unwrap();
                }
                s.chats.unread.remove(&chat);
                return Ok(Response::Chat(s.chats.messages.get(&chat).cloned().unwrap_or_default()));
            }
            Request::SendChat { with, text } => self.send_chat(with, text)?,
            Request::ApproveJoin { id, node } => member(id, node, MemberActionWire::Approve)?,
            Request::UpdateNetwork { id, name, allow_without_password, block_new_members, new_password } => {
                command(Rad::Update {
                    network: id.to_string(),
                    name,
                    allow_without_password,
                    block_new_members,
                    password: new_password.map(secret).transpose()?,
                })?;
            }
            Request::PublicNetworks { filter } => {
                let data = command(Rad::Search { query: filter, cursor: 0 })?;
                let found = data["networks"].as_array().into_iter().flatten();
                return Ok(Response::PublicNetworks(
                    found
                        .filter_map(|n| {
                            Some(ipc::PublicNetwork {
                                name: n["name"].as_str()?.into(),
                                members: n["reported_count"].as_u64()? as u32,
                            })
                        })
                        .collect(),
                ));
            }
            Request::CreateNetwork { name, password, .. } => {
                command(Rad::Create { name, password: secret(password)? })?;
            }
            Request::JoinNetwork { name, password, public } => {
                let password = if public || password.is_empty() { None } else { Some(secret(password)?) };
                command(Rad::Join { name, password })?;
            }
            Request::LeaveNetwork { id } => {
                command(Rad::Leave { network: id.to_string() })?;
            }
            Request::DeleteNetwork { id } => {
                command(Rad::Delete { network: id.to_string() })?;
            }
            Request::KickMember { id, node } => member(id, node, MemberActionWire::Kick)?,
            Request::SetAdmin { id, node, admin } => {
                let action = if admin { MemberActionWire::GrantAdmin } else { MemberActionWire::RevokeAdmin };
                member(id, node, action)?;
            }
            Request::Rename { alias } => {
                command(Rad::Rename { node_name: alias })?;
            }
            Request::SetNetworkEnabled { id, enabled } => {
                command(Rad::Enable { network: id.to_string(), enabled })?;
            }
            Request::CheckHealth => return Ok(Response::Health(self.check())),
            Request::Tune => return Ok(Response::Health(self.tune()?)),
            Request::Logs => return Ok(Response::Logs(logs())),
            // There is no installation to start over: what is left is who this machine is.
            Request::ResetRadmin { keep_identity } => self.reset(keep_identity)?,
            Request::UndoReset => self.undo_reset()?,
        }
        Ok(Response::Done)
    }
}

fn chat_of(s: &Inner, with: ChatWith) -> Option<u64> {
    match with {
        ChatWith::Node(node) => s.chats.private.get(&node).copied(),
        ChatWith::Network(id) => {
            let id = id.to_string();
            s.live.as_ref()?.networks.iter().find(|n| n.network_id == id)?.chat
        }
    }
}

/// Seconds since 1970. The server does not say when an earlier message was sent.
fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

/// A request number no earlier one of this process had.
fn sequence() -> u64 {
    // The server keeps only the low 32 bits.
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// For tests next to another client, which holds the only interface.
fn no_tap() -> bool {
    std::env::var_os("LINMIN_NATIVE_NO_TAP").is_some()
}

fn secret(password: String) -> Result<openrad::network::NetworkPassword, Fault> {
    openrad::network::NetworkPassword::new(password).map_err(|e| Fault::new(FaultCode::Internal, format!("{e:#}")))
}

fn member(id: ipc::NetworkId, member: u64, action: MemberActionWire) -> Result<(), Fault> {
    command(Rad::Member { network: id.to_string(), member, action }).map(|_| ())
}

fn underlay(live: &RadSnapshot) -> Option<std::collections::BTreeSet<Ipv4Addr>> {
    let mut endpoints = live.control_endpoints.clone()?;
    for peer in live.peers.values() {
        if let Some(server) = &peer.peer.server {
            endpoints.insert(server.parse().ok()?);
        }
        // Native IPv6 is outside the IPv4 plan.
        if peer.status == PeerState::Connected
            && let std::net::IpAddr::V4(ip) = peer.endpoint?.ip().to_canonical()
        {
            endpoints.insert(ip);
        }
    }
    Some(endpoints)
}

/// openrad's roles: 0 waits for approval, 1 member, 2 administrator.
fn networks(live: &RadSnapshot, own: u64, latencies: &HashMap<Ipv4Addr, u32>, chats: &Chats) -> Vec<ipc::Network> {
    live.networks
        .iter()
        .filter_map(|n| {
            let roles = live.roles.get(&n.network_id);
            let role = |rid: u64| roles.and_then(|r| r.get(&rid).copied());
            let admins: HashSet<u64> = roles.into_iter().flatten().filter(|r| *r.1 == 2).map(|r| *r.0).collect();
            let admin = admins.contains(&own);
            let nodes = live
                .peers
                .values()
                .filter(|p| p.peer.rid != own && p.peer.network_ids.contains(&n.network_id))
                .map(|p| {
                    let online = p.status != PeerState::Offline;
                    ipc::Node {
                        id: p.peer.rid,
                        alias: p.peer.name.clone(),
                        ip: Some(p.peer.vip),
                        online,
                        state: Some(match p.status {
                            PeerState::Offline => ipc::PeerState::Offline,
                            PeerState::Online => ipc::PeerState::OnlineQueued,
                            PeerState::Connecting => ipc::PeerState::Connecting,
                            PeerState::Connected => ipc::PeerState::Connected,
                            PeerState::Refused => ipc::PeerState::Refused,
                            PeerState::Failed => ipc::PeerState::Failed,
                            PeerState::Unavailable => ipc::PeerState::Unavailable,
                        }),
                        detail: p.detail.clone(),
                        endpoint: p.endpoint,
                        transport: p.transport.map(|t| match t {
                            openrad::peer::TransportPath::DirectUdp => ipc::Transport::DirectUdp,
                            openrad::peer::TransportPath::DirectTcp => ipc::Transport::DirectTcp,
                            openrad::peer::TransportPath::Relay => ipc::Transport::Relay,
                        }),
                        rtt_ms: latencies.get(&p.peer.vip).copied().filter(|_| online),
                        channel: p.transport.map(|t| match t {
                            openrad::peer::TransportPath::Relay => ipc::Channel::Relay,
                            _ => ipc::Channel::Direct,
                        }),
                        applicant: role(p.peer.rid) == Some(0),
                        admin: admins.contains(&p.peer.rid),
                        unread: chats.unread(chats.private.get(&p.peer.rid).copied()),
                    }
                })
                .collect();
            Some(ipc::Network {
                id: n.network_id.parse().ok()?,
                name: n.name.clone(),
                allow_without_password: n.allow_without_password,
                block_new_members: n.block_new_members,
                props_known: true,
                can_delete: admin,
                last_admin: admin && admins.len() == 1,
                admin,
                disabled: n.disabled,
                chat: n.chat.is_some(),
                unread: chats.unread(n.chat),
                nodes,
            })
        })
        .collect()
}

#[cfg(test)]
mod fork_regressions {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::sync::mpsc;

    // Each child gets its own profile and control socket for the fake worker.
    fn isolated(case: &str, check: fn()) {
        if let Some(parent) = std::env::var_os("LINMIN_QA_PARENT") {
            let path = PathBuf::from(parent);
            assert_eq!(data_path(), path.join("native"));
            assert!(path.join("fixture").is_file());
            check();
            std::fs::write(path.join("passed"), case).unwrap();
            return;
        }
        let root = std::env::temp_dir().join(format!(
            "linmin-qa-{}-{}", std::process::id(), sequence()
        ));
        std::fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        std::fs::write(root.join("fixture"), b"").unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &format!("native::fork_regressions::{case}"), "--nocapture"])
            .env("LINMIN_QA_PARENT", &root)
            .env("LINMIN_NATIVE_DIR", root.join("native"))
            .env("LINMIN_NATIVE_NO_TAP", "1")
            .env("HOME", &root)
            .status().unwrap();
        let passed = std::fs::read_to_string(root.join("passed")).ok();
        std::fs::remove_dir_all(root).unwrap();
        assert!(status.success(), "isolated {case} failed");
        assert_eq!(passed.as_deref(), Some(case), "child test did not run");
    }

    fn install_worker(n: &Native, phase: Phase, now: Instant, on_stop: impl FnOnce() + Send + 'static) -> u64 {
        let path = data_dir().unwrap().socket();
        let listener = UnixListener::bind(&path).unwrap();
        let worker = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let request: Rad = serde_json::from_reader(&stream).unwrap();
            assert!(matches!(request, Rad::Stop));
            on_stop();
            serde_json::to_writer(&stream, &daemon::Reply {
                ok: true, message: "stopped".into(), data: serde_json::Value::Null,
            }).unwrap();
            std::fs::remove_file(path).unwrap();
        });
        let mut s = n.inner.lock().unwrap();
        assert!(s.service.is_none());
        s.generation += 1;
        s.phase = phase;
        s.started = now;
        s.address = Some([26, 1, 2, 3].into());
        s.service = Some(worker);
        s.generation
    }

    #[test]
    fn detailed_peers_keep_legacy_online_and_channel_fields() {
        let id = ipc::NetworkId([1; 16]).to_string();
        let peer = openrad::protocol::Peer {
            rid: 7, name: String::new(), vip: [192, 0, 2, 1].into(),
            server: None, state: 0, network_ids: [id.clone()].into(),
        };
        let view = openrad::runtime::PeerView {
            peer, status: PeerState::Connected, detail: "ready".into(),
            transport: Some(openrad::peer::TransportPath::DirectUdp),
            endpoint: Some(([192, 0, 2, 2], 4096).into()),
        };
        let live = RadSnapshot {
            networks: vec![serde_json::from_value(serde_json::json!({"network_id": id, "name": ""})).unwrap()],
            peers: [(7, view)].into(), ..Default::default()
        };
        let rows = networks(&live, 1, &HashMap::new(), &Chats::default());
        let node = &rows[0].nodes[0];
        assert!(node.online);
        assert_eq!(node.state, Some(ipc::PeerState::Connected));
        assert_eq!(node.channel, Some(ipc::Channel::Direct));
        assert_eq!(node.transport, Some(ipc::Transport::DirectUdp));
        assert_eq!(node.endpoint, live.peers[&7].endpoint);
        assert_eq!(node.detail, "ready");
    }

    #[test]
    fn underlay_includes_home_coordination_and_peer_or_relay() {
        let mut live = RadSnapshot {
            control_endpoints: Some([[192, 0, 2, 1].into()].into()),
            ..Default::default()
        };
        live.peers.insert(2, openrad::runtime::PeerView {
            peer: openrad::protocol::Peer {
                rid: 2, name: String::new(), vip: [26, 0, 0, 2].into(), server: Some("192.0.2.2".into()),
                state: 1, network_ids: Default::default(),
            },
            status: PeerState::Connected, detail: String::new(),
            transport: Some(openrad::peer::TransportPath::Relay), endpoint: None,
        });
        assert_eq!(underlay(&live), None);
        live.peers.get_mut(&2).unwrap().endpoint = Some(([192, 0, 2, 3], 4096).into());
        assert_eq!(underlay(&live), Some([[192,0,2,1].into(), [192,0,2,2].into(), [192,0,2,3].into()].into()));
    }

    #[test]
    fn session_controls_reach_the_current_service_and_preserve_preferences() {
        isolated("session_controls_reach_the_current_service_and_preserve_preferences", || {
            let n = Arc::new(Native::new());
            let dir = data_dir().unwrap();
            let saved = daemon::ServicePreferences { reconnect_attempts: 7, ..Default::default() };
            dir.save_preferences(&saved).unwrap();
            let listener = UnixListener::bind(dir.socket()).unwrap();
            let worker = std::thread::spawn(move || {
                for expected in ["retry_peers", "reconnect", "broadcast_peers", "configure", "stop"] {
                    let (stream, _) = listener.accept().unwrap();
                    let request: serde_json::Value = serde_json::from_reader(&stream).unwrap();
                    assert_eq!(request["command"], expected);
                    if expected == "broadcast_peers" {
                        assert_eq!(request["targets"], serde_json::json!(["2", "3"]));
                        assert_eq!(request["exclude"], true);
                    }
                    if expected == "configure" {
                        assert_eq!(request["preferences"]["force_relay"], true);
                        assert_eq!(request["preferences"]["reconnect_attempts"], 7);
                    }
                    serde_json::to_writer(&stream, &daemon::Reply {
                        ok: true, message: String::new(), data: serde_json::Value::Null,
                    }).unwrap();
                }
            });
            {
                let mut s = n.inner.lock().unwrap();
                s.phase = Phase::On;
                s.service = Some(worker);
            }
            n.handle(Request::RetryPeers).unwrap();
            n.handle(Request::Reconnect).unwrap();
            n.handle(Request::Configure(ipc::Options {
                force_relay: true, broadcast_peers: ipc::BroadcastPeers::Exclude([2, 3].into()), ..Default::default()
            })).unwrap();
            n.close();
        });
    }

    #[test]
    fn server_switch_is_offline_and_preserves_profiles() {
        isolated("server_switch_is_offline_and_preserves_profiles", || {
            let n = Arc::new(Native::new());
            let original = data_dir().unwrap().identity();
            fs::create_dir(original.parent().unwrap()).unwrap();
            fs::write(&original, b"fixture").unwrap();
            let modulus = data_path().join("public.bin");
            let select = || Request::SetServer(Some(ipc::CustomServer {
                host: [192, 0, 2, 7].into(), port: 18301, modulus: modulus.clone(),
            }));
            fs::write(&modulus, b"invalid").unwrap();
            assert!(n.handle(select()).is_err());
            assert!(!n.snapshot().server.unwrap().custom);
            fs::write(&modulus, openrad::SERVER_MODULUS).unwrap();
            let lock = data_dir().unwrap().stopped_lock().unwrap();
            assert!(n.handle(select()).is_err());
            drop(lock);
            n.handle(select()).unwrap();
            assert_eq!(n.snapshot().server.unwrap().endpoint.to_string(), "192.0.2.7:18301");
            assert!(!data_dir().unwrap().identity_file_present());
            n.inner.lock().unwrap().phase = Phase::On;
            assert!(n.handle(Request::SetServer(None)).is_err());
            n.inner.lock().unwrap().phase = Phase::Off;
            n.handle(Request::SetServer(None)).unwrap();
            assert_eq!(fs::read(data_dir().unwrap().identity()).unwrap(), b"fixture");
        });
    }

    #[test]
    fn offline_stealth_is_independent_of_firewall_and_session_commands() {
        isolated("offline_stealth_is_independent_of_firewall_and_session_commands", || {
            let n = Arc::new(Native::new());
            let ip = [192, 0, 2, 9].into();
            for request in [Request::Reconnect, Request::RetryPeers] {
                assert_eq!(n.handle(request).unwrap_err().code, FaultCode::NotConnected);
            }
            for direction in [ipc::BlockDirection::Incoming, ipc::BlockDirection::Outgoing, ipc::BlockDirection::Both] {
                n.handle(Request::Block { ip, direction }).unwrap();
                assert_eq!(n.handle(Request::BlockList).unwrap(), Response::BlockList([(ip, direction)].into()));
                assert!(n.inner.lock().unwrap().options.blocked_peers.is_empty());
            }
            assert_eq!(n.handle(Request::Unblock { ip }).unwrap(), Response::BlockList(Default::default()));
        });
    }

    #[test]
    fn stopped_engine_is_not_online() {
        isolated("stopped_engine_is_not_online", || {
            let n = Arc::new(Native::new());
            let worker = std::thread::spawn(|| {});
            while !worker.is_finished() {
                std::thread::yield_now();
            }
            {
                let mut s = n.inner.lock().unwrap();
                s.phase = Phase::On;
                s.address = Some([26, 1, 2, 3].into());
                s.live = Some(RadSnapshot::default());
                s.service = Some(worker);
            }
            assert!(command(Rad::Status).is_err());
            n.tick();
            let snap = n.snapshot();
            assert!(matches!(snap.phase, Phase::Failed(f) if f.code == FaultCode::ServiceExited));
            assert_eq!(snap.ip, None);
            assert_eq!(snap.networks, None);
            assert!(!snap.reconnecting);
            let generation = n.inner.lock().unwrap().generation;
            n.tick();
            let s = n.inner.lock().unwrap();
            assert!(s.service.is_none());
            assert_eq!(s.generation, generation);
        });
    }

    #[test]
    fn repeated_reset_preserves_first_backup() {
        isolated("repeated_reset_preserves_first_backup", || {
            let n = Native::new();
            data_dir().unwrap();
            let marker = data_path().join("original");
            fs::write(&marker, b"test-only").unwrap();
            n.reset(false).unwrap();
            assert!(aside().join("original").is_file());
            assert_eq!(n.reset(false).unwrap_err().code, FaultCode::BadRequest);
            assert!(n.snapshot().can_undo_reset);
            n.undo_reset().unwrap();
            assert_eq!(fs::read(&marker).unwrap(), b"test-only");
            assert!(!n.snapshot().can_undo_reset);
        });
    }

    #[test]
    fn failed_restore_preserves_both_profiles() {
        isolated("failed_restore_preserves_both_profiles", || {
            let n = Native::new();
            data_dir().unwrap();
            let active = data_path();
            let saved = aside();
            fs::write(active.join("original"), b"original").unwrap();
            n.reset(false).unwrap();
            let moved = profile_staging(&active);
            let result = restore_profile(&active, &saved, &moved, |from, to| {
                if from == saved {
                    return Err(io::Error::from(io::ErrorKind::PermissionDenied));
                }
                move_profile(from, to)
            });
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
            assert!(active.join(NEW_IDENTITY).is_file());
            assert_eq!(fs::read(saved.join("original")).unwrap(), b"original");
        });
    }

    #[test]
    fn option_failures_preserve_other_applied_results_and_can_be_retried() {
        let wanted = ipc::Options {
            firewall: false,
            lan_broadcast: true,
            blocked_ports: vec![8080],
            ..Default::default()
        };
        let rejected = AppliedOptions::apply(
            &wanted,
            |on| {
                assert!(!on);
                Err(Fault::new(FaultCode::FirewallFailed, "disable rejected"))
            },
            |on| {
                assert!(on);
                Err(Fault::new(FaultCode::NetworkFailed, "broadcast rejected"))
            },
            |ports| { assert_eq!(ports, &[8080]); Ok(()) },
            |_| Ok(()),
        );
        assert!(matches!(rejected.firewall, ipc::Extra::Failed(_)));
        assert!(matches!(rejected.lan_broadcast, ipc::Extra::Failed(_)));
        assert_eq!(rejected.blocked, ipc::Extra::Active("1".into()));
        let fault = rejected.result().unwrap_err();
        assert!(fault.message.contains("disable rejected") && fault.message.contains("broadcast rejected"));
        let retried = AppliedOptions::apply(&wanted, |_| Ok(String::new()), |_| Ok(()), |_| Ok(()), |_| Ok(()));
        retried.result().unwrap();
        assert_eq!(retried.firewall, ipc::Extra::Off);
        assert!(matches!(retried.lan_broadcast, ipc::Extra::Active(_)));
    }

    #[test]
    fn configuring_offline_records_preferences_for_the_next_start() {
        let n = Arc::new(Native::new());
        let wanted = ipc::Options { lan_broadcast: true, force_relay: true, ..Default::default() };
        assert_eq!(n.handle(Request::Configure(wanted.clone())).unwrap(), Response::Done);
        assert_eq!(n.inner.lock().unwrap().options, wanted);
        assert_eq!(n.snapshot().lan_broadcast, Some(ipc::Extra::Off));
    }

    #[test]
    fn status_recovers_and_resets_the_grace_period() {
        isolated("status_recovers_and_resets_the_grace_period", || {
            let n = Arc::new(Native::new());
            let start = Instant::now();
            install_worker(&n, Phase::On, start, || {});
            n.poll_status(|| None, || start);
            let degraded = n.snapshot();
            assert_eq!(degraded.phase, Phase::On);
            assert!(degraded.reconnecting);
            assert_eq!(degraded.ip, None);

            assert_eq!(n.handle(Request::Reconnect).unwrap_err().code, FaultCode::NotConnected);
            assert_eq!(n.handle(Request::RetryPeers).unwrap_err().code, FaultCode::NotConnected);
            let live = RadSnapshot {
                elapsed_secs: 55, retry_queued: 3, interface_ready: true, force_relay: true,
                traffic: openrad::runtime::Traffic { sent_bytes: 1000, ..Default::default() },
                ..Default::default()
            };
            let status = || Some(serde_json::json!({"phase": "connected", "snapshot": live}));
            n.poll_status(status, || start + Duration::from_secs(1));
            let recovered = n.snapshot();
            assert_eq!(recovered.phase, Phase::On);
            assert!(!recovered.reconnecting);
            assert!(recovered.ip.is_some());
            assert!(recovered.networks.is_some());
            assert!(recovered.force_relay && recovered.interface_ready);
            assert_eq!((recovered.sent_bytes, recovered.elapsed_secs, recovered.retry_queued), (1000, 55, 3));

            let next_failure = start + STATUS_GRACE;
            n.poll_status(|| None, || next_failure);
            assert!(n.snapshot().reconnecting);
            assert_eq!(n.snapshot().sent_bytes, 0);
            assert!(!n.snapshot().interface_ready);
            n.poll_status(|| None, || next_failure + STATUS_GRACE);
            assert!(matches!(n.snapshot().phase, Phase::Failed(f) if f.code == FaultCode::Timeout));
            assert!(n.inner.lock().unwrap().service.is_none());
        });
    }

    #[test]
    fn status_failures_are_bounded_during_startup() {
        isolated("status_failures_are_bounded_during_startup", || {
            let n = Arc::new(Native::new());
            let start = Instant::now();
            let phase = Phase::Starting(Step::Connecting);
            for (first_failure, delay) in [
                (Duration::ZERO, STATUS_GRACE),
                (START_PATIENCE - Duration::from_secs(2), Duration::from_secs(2)),
            ] {
                install_worker(&n, phase.clone(), start, || {});
                n.poll_status(|| None, || start + first_failure);
                assert_eq!(n.snapshot().phase, phase);
                n.poll_status(|| None, || start + first_failure + delay);
                assert!(matches!(n.snapshot().phase, Phase::Failed(f) if f.code == FaultCode::Timeout));
                assert!(n.inner.lock().unwrap().service.is_none());
            }
        });
    }

    #[test]
    fn late_reply_and_cleanup_cannot_touch_the_next_session() {
        isolated("late_reply_and_cleanup_cannot_touch_the_next_session", || {
            let n = Arc::new(Native::new());
            let start = Instant::now();
            std::thread::scope(|scope| {
                let (stopping, wait_for_stop) = mpsc::channel();
                let (finish_stop, wait_to_finish) = mpsc::channel();
                let old = install_worker(&n, Phase::On, start, move || {
                    stopping.send(()).unwrap();
                    wait_to_finish.recv().unwrap();
                });
                let (reading, wait_for_read) = mpsc::channel();
                let (reply, wait_for_reply) = mpsc::channel();
                let native = &n;
                let poll = scope.spawn(move || {
                    native.poll_status(|| {
                        reading.send(()).unwrap();
                        wait_for_reply.recv().unwrap();
                        Some(serde_json::json!({"phase": "connected", "node_name": "old session"}))
                    }, || start);
                });
                wait_for_read.recv_timeout(CONTROL_TIMEOUT).unwrap();
                let stop = scope.spawn(|| n.close());
                wait_for_stop.recv_timeout(CONTROL_TIMEOUT).unwrap();
                let restart = n.start(ipc::Options::default());
                finish_stop.send(()).unwrap();
                assert_eq!(restart.unwrap_err().code, FaultCode::BadRequest);
                stop.join().unwrap();

                let starting = Phase::Starting(Step::Connecting);
                let next = install_worker(&n, starting.clone(), start, || {});
                n.fail(old, Fault::new(FaultCode::ServiceExited, "old failure"));
                reply.send(()).unwrap();
                poll.join().unwrap();
                let snap = n.snapshot();
                assert_eq!(snap.phase, starting);
                assert_ne!(snap.alias, "old session");
                {
                    let s = n.inner.lock().unwrap();
                    assert_eq!(s.generation, next);
                    assert!(!s.service.as_ref().unwrap().is_finished());
                }
                n.close();
            });
        });
    }
}
