//! The native engine: openrad speaks Radmin's protocol, no Wine.

use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use linmin_ipc::{self as ipc, ChatWith, Fault, FaultCode, Phase, Request, Response, Snapshot, Step};
use openrad::daemon::{self, DataDir, MemberActionWire, Request as Rad};
use openrad::runtime::{PeerState, Snapshot as RadSnapshot};

use crate::net::NetOp;
use crate::{health, net};
use crate::probe::{Latencies, Pinger};

const IDLE_EXIT: Duration = Duration::from_secs(60);
/// How long a start may take to connect and take over the interface.
const START_PATIENCE: Duration = Duration::from_secs(60);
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
}

struct Inner {
    phase: Phase,
    /// Bumped by every start and stop, so a late start knows it was overtaken.
    generation: u64,
    started: Instant,
    daemon: Option<Arc<net::Net>>,
    service: Option<JoinHandle<()>>,
    rid: u64,
    address: Option<Ipv4Addr>,
    alias: String,
    live: Option<RadSnapshot>,
    latencies: HashMap<Ipv4Addr, u32>,
    chats: Chats,
    options: ipc::Options,
    firewall: ipc::Extra,
    blocked: ipc::Extra,
    blocked_peers: ipc::Extra,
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
    let reports = openrad::output::ReportDirectory::new(&dir.identity_root().join("profile"))?;
    // Keep the address and networks this machine had under Wine.
    let hive = std::fs::read_to_string(crate::import::hive_path()).unwrap_or_default();
    if !data_path().join(NEW_IDENTITY).exists()
        && let Some(record) = crate::import::identity(&hive)
    {
        openrad::protocol::Identity::from_secret(record.as_bytes())?.save(&reports)?;
        return Ok(());
    }
    let name = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
    let name = match name.trim() {
        "" => "linux",
        name => name,
    };
    openrad::session::Session::provision(&server.modulus, name, &server.host, &reports)?;
    Ok(())
}

/// Attaches to the interface the privileged daemon made for this user.
fn open_tap() -> Result<File> {
    let file = OpenOptions::new().read(true).write(true).open("/dev/net/tun").context("open /dev/net/tun")?;
    // SAFETY: an ifreq with a NUL-terminated name, for TUNSETIFF.
    unsafe {
        let mut request: libc::ifreq = std::mem::zeroed();
        for (to, from) in request.ifr_name.iter_mut().zip(openrad::tap::DEFAULT_LINUX_INTERFACE_NAME.bytes()) {
            *to = from as libc::c_char;
        }
        request.ifr_ifru.ifru_flags = (libc::IFF_TAP | libc::IFF_NO_PI) as libc::c_short;
        if libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, &request) != 0 {
            bail!("attach to the interface: {}", std::io::Error::last_os_error());
        }
    }
    Ok(file)
}

/// It may not be listening yet, so this asks until it hears or ends.
fn stop_service(service: JoinHandle<()>) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !service.is_finished() && command(Rad::Stop).is_err() {
        if Instant::now() > deadline {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = service.join();
}

fn give_interface() -> Result<()> {
    let reply = daemon::attach_interface(&data_dir()?, open_tap()?)?;
    if !reply.ok {
        bail!("the service refused the interface: {}", reply.message);
    }
    Ok(())
}

fn command(request: Rad) -> Result<serde_json::Value, Fault> {
    let internal = |e: anyhow::Error| Fault::new(FaultCode::Internal, format!("{e:#}"));
    let dir = data_dir().map_err(internal)?;
    // No service answering: the VPN is off.
    let reply = daemon::request(&dir, &request).map_err(|_| Fault::new(FaultCode::NotConnected, "the VPN is off"))?;
    if reply.ok { Ok(reply.data) } else { Err(Fault::new(FaultCode::Internal, reply.message)) }
}

/// Where a reset puts what it replaces.
fn aside() -> PathBuf {
    data_path().with_extension("before-reset")
}

/// The logs of this engine, each with its end if it is long.
fn logs() -> Vec<ipc::Log> {
    fn walk(dir: &std::path::Path, depth: u8, out: &mut Vec<ipc::Log>) {
        for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() && depth < 3 {
                walk(&path, depth + 1, out);
            } else if path.extension().is_some_and(|e| e == "log" || e == "jsonl") {
                let bytes = std::fs::read(&path).unwrap_or_default();
                let tail = &bytes[bytes.len().saturating_sub(120_000)..];
                out.push(ipc::Log {
                    name: entry.file_name().to_string_lossy().into_owned(),
                    text: String::from_utf8_lossy(tail).into_owned(),
                });
            }
        }
    }
    let mut out = Vec::new();
    walk(&data_path(), 0, &mut out);
    out
}

impl Native {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(Inner {
                phase: Phase::Off,
                generation: 0,
                started: Instant::now(),
                daemon: None,
                service: None,
                rid: 0,
                address: None,
                alias: String::new(),
                live: None,
                latencies: HashMap::new(),
                chats: Chats::default(),
                options: ipc::Options::default(),
                firewall: ipc::Extra::Off,
                blocked: ipc::Extra::Off,
                blocked_peers: ipc::Extra::Off,
                last_request: Instant::now(),
                shutdown: false,
                reconnecting: false,
            }),
        }
    }

    pub fn finished(&self) -> bool {
        let s = self.inner.lock().unwrap();
        let idle = matches!(s.phase, Phase::Off | Phase::Failed(_)) && s.last_request.elapsed() > IDLE_EXIT;
        s.shutdown || idle
    }

    pub fn close(&self) {
        let (daemon, service) = {
            let mut s = self.inner.lock().unwrap();
            s.generation += 1;
            s.phase = Phase::Stopping;
            s.live = None;
            s.reconnecting = false;
            (s.daemon.take(), s.service.take())
        };
        if let Some(service) = service {
            stop_service(service);
        }
        if let Some(daemon) = daemon {
            daemon.close();
        }
        self.inner.lock().unwrap().phase = Phase::Off;
    }

    fn start(self: &Arc<Self>, options: ipc::Options) {
        let generation = {
            let mut s = self.inner.lock().unwrap();
            s.options = options;
            if !matches!(s.phase, Phase::Off | Phase::Failed(_)) {
                return;
            }
            s.generation += 1;
            s.phase = Phase::Starting(Step::Connecting);
            s.started = Instant::now();
            s.generation
        };
        let me = Arc::clone(self);
        std::thread::spawn(move || {
            if let Err(e) = me.bring_up(generation)
                && me.inner.lock().unwrap().generation == generation {
                    me.close();
                    me.inner.lock().unwrap().phase =
                        Phase::Failed(Fault::new(FaultCode::NetworkFailed, format!("{e:#}")));
                }
        });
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
        daemon.apply(&NetOp::Open { mac: format!("02:1a:{a:02x}:{b:02x}:{c:02x}:{d:02x}") })?;
        {
            let mut s = self.inner.lock().unwrap();
            if s.generation != generation {
                daemon.close();
                bail!("stopped");
            }
            s.daemon = Some(Arc::clone(&daemon));
        }
        daemon.apply(&NetOp::AddV4(vip))?;
        let v6 = Ipv6Addr::new(0xfdfd, 0, 0, 0, 0, 0, u16::from_be_bytes([a, b]), u16::from_be_bytes([c, d]));
        daemon.apply(&NetOp::AddV6(v6))?;
        open_tap()
    }

    fn bring_up(&self, generation: u64) -> Result<()> {
        let dir = data_dir()?;
        register(&dir)?;
        let identity = dir.load_identity()?;
        let vip = identity.vip;

        {
            let mut s = self.inner.lock().unwrap();
            (s.rid, s.address, s.alias) = (identity.rid, Some(vip), identity.node_name.clone());
        }
        let tap = if no_tap() { None } else { Some(self.make_interface(generation, vip)?) };

        self.step(generation, Step::StartingService)?;
        let service = std::thread::spawn(move || {
            if let Err(e) = data_dir().and_then(|dir| daemon::run_with(dir, no_tap(), !no_tap())) {
                eprintln!("linmin-supervisor: openrad: {e:#}");
            }
        });
        {
            let mut s = self.inner.lock().unwrap();
            // Turned off in the meantime: nobody else would stop this one.
            if s.generation != generation {
                drop(s);
                stop_service(service);
                bail!("stopped");
            }
            s.service = Some(service);
        }
        // It takes the interface only once it is connected.
        let deadline = Instant::now() + START_PATIENCE;
        loop {
            self.step(generation, Step::Connecting)?;
            if self.inner.lock().unwrap().service.as_ref().is_none_or(JoinHandle::is_finished) {
                bail!("the protocol service did not start");
            }
            let status = daemon::request(&dir, &Rad::Status).ok();
            if status.as_ref().is_some_and(|s| s.data["phase"] == "connected") {
                break;
            }
            if Instant::now() > deadline {
                let why = status.and_then(|s| s.data["error"].as_str().map(String::from));
                bail!("{}", why.unwrap_or_else(|| "timed out connecting to the Radmin servers".into()));
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        if let Some(tap) = tap {
            let reply = daemon::attach_interface(&dir, tap)?;
            if !reply.ok {
                bail!("the service refused the interface: {}", reply.message);
            }
        }
        self.apply_options();
        // Only now that this version works. Test instances leave it alone.
        if !no_tap() {
            std::thread::spawn(crate::remove_old_runtime);
        }
        Ok(())
    }

    fn apply_options(&self) {
        let (daemon, options) = {
            let s = self.inner.lock().unwrap();
            (s.daemon.clone(), s.options.clone())
        };
        let Some(daemon) = daemon else { return };
        let extra = |result: Result<String, Fault>| result.map_or_else(ipc::Extra::Failed, ipc::Extra::Active);
        let firewall = if options.firewall { extra(daemon.set_firewall(true)) } else {
            let _ = daemon.set_firewall(false);
            ipc::Extra::Off
        };
        let list = |n: usize, result: Result<(), Fault>| match result {
            Err(f) => ipc::Extra::Failed(f),
            Ok(()) if n == 0 => ipc::Extra::Off,
            Ok(()) => ipc::Extra::Active(n.to_string()),
        };
        let blocked = list(options.blocked_ports.len(), daemon.block_ports(&options.blocked_ports));
        let blocked_peers = list(options.blocked_peers.len(), daemon.block_peers(&options.blocked_peers));
        let _ = daemon.tune("lan_broadcast", options.lan_broadcast.into());
        let mut s = self.inner.lock().unwrap();
        (s.firewall, s.blocked, s.blocked_peers) = (firewall, blocked, blocked_peers);
    }

    fn send_chat(&self, with: ChatWith, text: String) -> Result<(), Fault> {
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
            daemon.tune("route_priority", true.into())?;
        }
        if let Some(mtu) = found.better_mtu() {
            daemon.tune("mtu", mtu.into())?;
        }
        self.apply_options();
        Ok(self.check())
    }

    fn off(&self) -> Result<(), Fault> {
        match self.inner.lock().unwrap().phase {
            Phase::Off | Phase::Failed(_) => Ok(()),
            _ => Err(Fault::new(FaultCode::BadRequest, "the VPN is on")),
        }
    }

    fn reset(&self, keep_identity: bool) -> Result<(), Fault> {
        self.off()?;
        if keep_identity {
            return Ok(());
        }
        let io = |e: std::io::Error| Fault::new(FaultCode::Internal, format!("reset: {e}"));
        if data_path().exists() {
            let _ = std::fs::remove_dir_all(aside());
            std::fs::rename(data_path(), aside()).map_err(io)?;
        }
        self.inner.lock().unwrap().chats = Chats::default();
        // A new identity, not the one an old installation still has.
        data_dir().map_err(|e| Fault::new(FaultCode::Internal, format!("{e:#}")))?;
        std::fs::write(data_path().join(NEW_IDENTITY), "").map_err(io)
    }

    fn undo_reset(&self) -> Result<(), Fault> {
        self.off()?;
        let io = |e: std::io::Error| Fault::new(FaultCode::Internal, format!("undo reset: {e}"));
        if !aside().exists() {
            return Err(Fault::new(FaultCode::BadRequest, "there is nothing to bring back"));
        }
        if data_path().exists() {
            std::fs::remove_dir_all(data_path()).map_err(io)?;
        }
        self.inner.lock().unwrap().chats = Chats::default();
        std::fs::rename(aside(), data_path()).map_err(io)
    }

    /// Follows the service.
    pub fn tick(&self) {
        let generation = {
            let s = self.inner.lock().unwrap();
            if s.service.is_none() {
                return;
            }
            s.generation
        };
        let Ok(mut data) = command(Rad::Status) else { return };
        let connected = data["phase"] == "connected";
        let live = serde_json::from_value::<Option<RadSnapshot>>(data["snapshot"].take()).ok().flatten();
        let mut s = self.inner.lock().unwrap();
        if s.generation != generation {
            return;
        }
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
        let ready = no_tap() || live.as_ref().is_some_and(|l| l.interface_ready);
        // The service reports an interface error until it takes over ours, so
        // only one that outlasts the start is a failure.
        let error = live.as_ref().and_then(|l| l.interface_error.clone());
        if connected && ready {
            // What was said during the gap is asked for again.
            if std::mem::take(&mut s.reconnecting) {
                s.chats.loaded.clear();
            }
            s.phase = Phase::On;
        } else if s.phase == Phase::On {
            s.reconnecting = true;
        } else if s.started.elapsed() > START_PATIENCE {
            let why = error.or_else(|| data["error"].as_str().map(Into::into));
            let why = why.unwrap_or_else(|| "timed out connecting to the Radmin servers".into());
            drop(s);
            self.close();
            self.inner.lock().unwrap().phase = Phase::Failed(Fault::new(FaultCode::Timeout, why));
            return;
        }
        // A session that came back after a drop starts without the interface.
        let lost = connected && !ready && s.phase == Phase::On && s.daemon.is_some();
        s.live = live;
        drop(s);
        if lost && let Err(e) = give_interface() {
            eprintln!("linmin-supervisor: {e:#}");
        }
    }

    pub fn follow_latencies(&self) {
        let mut latencies = Latencies::default();
        loop {
            std::thread::sleep(LATENCY_PERIOD);
            let peers: Vec<Ipv4Addr> = {
                let s = self.inner.lock().unwrap();
                s.live
                    .iter()
                    .flat_map(|l| l.peers.values())
                    .filter(|p| p.status == PeerState::Connected)
                    .map(|p| p.peer.vip)
                    .collect()
            };
            let _ = latencies.measure(&peers, Duration::from_secs(1));
            self.inner.lock().unwrap().latencies = latencies.current();
        }
    }

    fn snapshot(&self) -> Snapshot {
        let s = self.inner.lock().unwrap();
        let on = s.phase == Phase::On;
        Snapshot {
            phase: s.phase.clone(),
            firewall: s.firewall.clone(),
            blocked: s.blocked.clone(),
            blocked_peers: s.blocked_peers.clone(),
            can_undo_reset: aside().exists(),
            reconnecting: on && s.reconnecting,
            ip: s.address.filter(|_| on),
            alias: s.alias.clone(),
            networks: s.live.as_ref().filter(|_| on).map(|l| networks(l, s.rid, &s.latencies, &s.chats)),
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
            Request::Start(options) => self.start(options),
            Request::Configure(options) => {
                self.inner.lock().unwrap().options = options;
                self.apply_options();
            }
            Request::Stop => self.close(),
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
