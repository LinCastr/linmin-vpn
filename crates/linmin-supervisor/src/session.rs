//! The VPN session: what the front end sees, and what it may do.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use linmin_ipc::{self as ipc, ChatWith, Fault, FaultCode, Phase, Request, Response, Runtime, Snapshot, Step};

use crate::chat::Chats;
use crate::pipe::{Client, CommandError};
use crate::engine::{self, Engine};
use crate::sandbox::{Isolation, isolation};
use crate::host::prefix::Prefix;
use crate::probe::{Latencies, Pinger};
use crate::revive::{Keeper, Watch};
use crate::{health, net, pipe, ports, reset, runtime, state};

/// How long a pipe client may report no networks before it is reconnected.
const RESYNC_EMPTY: Duration = Duration::from_secs(4);
/// How long a pipe client may know that it does not have the whole picture.
const RESYNC_STALE: Duration = Duration::from_secs(2);
/// How often a healthy pipe client is reconnected to refresh the full state.
const RESYNC_PERIOD: Duration = Duration::from_secs(20);
/// How much longer it lives while a command waits for its reply.
const COMMAND_GRACE: Duration = Duration::from_secs(20);
/// A service that says nothing for this long, across reconnections, is stuck.
const SILENCE: Duration = Duration::from_secs(30);
/// How long the service stays switched off when it has to connect again.
const SWITCH: Duration = Duration::from_secs(1);
/// How long it gets to reach the servers after that, before it is restarted.
const RELINK: Duration = Duration::from_secs(30);
/// How often the connected peers are pinged, while somebody asks for snapshots.
const LATENCY_PERIOD: Duration = Duration::from_secs(5);
/// Longer than any delay a game is playable with.
const LATENCY_PATIENCE: Duration = Duration::from_secs(1);
/// Exit after this long with the VPN off and nobody asking.
const IDLE_EXIT: Duration = Duration::from_secs(60);

pub struct Session {
    inner: Mutex<Inner>,
}

struct Inner {
    /// The current session, or the last one while its failure is shown.
    engine: Option<Engine>,
    runtime: Runtime,
    client: Option<Arc<Client>>,
    /// Last state that had networks, shown while a new client syncs.
    last_live: Option<state::State>,
    chats: Arc<Mutex<Chats>>,
    /// How each peer is connected, and how long the service's log was then.
    channels: (u64, HashMap<u64, ipc::Channel>),
    /// The delay to the peers that answer pings, in milliseconds.
    latencies: HashMap<Ipv4Addr, u32>,
    last_snapshot: Option<Instant>,
    /// The current client replaced one that was only [`RESYNC_STALE`] old, or
    /// little more.
    hurried: bool,
    /// When the Radmin service last sent anything.
    last_heard: Option<Instant>,
    watch: Watch,
    /// Since the VPN came up.
    keeper: Option<Keeper>,
    relink: Option<Relink>,
    last_request: Instant,
    shutdown: bool,
}

/// The service was switched off and on, to connect again from the network this
/// machine is on now.
struct Relink {
    since: Instant,
    /// How often it had reached the servers before.
    before: usize,
    switched_on: bool,
}

impl Inner {
    fn phase(&self) -> Phase {
        if self.between_sessions() {
            return Phase::Starting(Step::Connecting);
        }
        self.engine.as_ref().map(Engine::phase).unwrap_or_default()
    }

    fn idle(&self) -> bool {
        self.engine.as_ref().is_none_or(Engine::over) && !self.between_sessions()
    }

    /// The last session is over and the next one is to come. One that just failed
    /// counts until [`revive`] has looked at it.
    fn between_sessions(&self) -> bool {
        let failed = || matches!(self.engine.as_ref().map(Engine::phase), Some(Phase::Failed(_)));
        self.keeper.as_ref().is_some_and(|keeper| keeper.waiting() || failed())
    }

    fn reconnecting(&self) -> bool {
        self.relink.is_some() || (self.keeper.as_ref().is_some_and(Keeper::reviving) && !self.idle())
    }

    /// Stops looking after the VPN, whatever it was doing about it.
    fn let_go(&mut self) {
        if self.between_sessions() && self.engine.as_ref().is_some_and(Engine::over) {
            self.engine = None;
        }
        (self.keeper, self.relink) = (None, None);
    }
}

impl Session {
    pub fn new() -> Self {
        // Off this thread: it is half a gigabyte in thousands of files.
        std::thread::spawn(runtime::remove_outdated);
        Self {
            inner: Mutex::new(Inner {
                engine: None,
                runtime: probe_runtime(),
                client: None,
                last_live: None,
                chats: Arc::default(),
                channels: Default::default(),
                latencies: HashMap::new(),
                last_snapshot: None,
                hurried: false,
                last_heard: None,
                watch: Watch::default(),
                keeper: None,
                relink: None,
                last_request: Instant::now(),
                shutdown: false,
            }),
        }
    }

    pub fn finished(&self) -> bool {
        let s = self.inner.lock().unwrap();
        let idle = s.idle()
            && !matches!(s.runtime, Runtime::Installing { .. })
            && s.last_request.elapsed() > IDLE_EXIT;
        s.shutdown || idle
    }

    /// Ends the VPN session before the process exits.
    pub fn close(&self) {
        let engine = {
            let mut s = self.inner.lock().unwrap();
            s.client = None;
            s.let_go();
            s.engine.clone()
        };
        let Some(engine) = engine else { return };
        engine.stop();
        while !engine.over() {
            engine.enforce_stop();
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    pub fn handle(self: &Arc<Self>, req: Request) -> Result<Response, Fault> {
        self.inner.lock().unwrap().last_request = Instant::now();
        match req {
            Request::Hello => {
                return Ok(Response::Hello { version: env!("CARGO_PKG_VERSION").into() });
            }
            Request::Snapshot => {
                self.inner.lock().unwrap().last_snapshot = Some(Instant::now());
                return Ok(Response::Snapshot(Box::new(self.snapshot())));
            }
            Request::CheckHealth => return Ok(Response::Health(self.check())),
            Request::Tune => return self.tune().map(Response::Health),
            Request::Ping { ip } => {
                let mut pinger = Pinger::new(ip)
                    .map_err(|e| Fault::new(FaultCode::Internal, format!("this system does not allow pings: {e}")))?;
                return Ok(Response::Ping(pinger.ping()));
            }
            Request::PublicNetworks { filter } => {
                return self.client()?.public_networks(&filter).map(Response::PublicNetworks).map_err(command_fault);
            }
            Request::Chat { with } => return self.chat(with).map(Response::Chat),
            Request::SendChat { with, text } => {
                let client = self.client()?;
                let chat = match with {
                    ChatWith::Network(id) => network_chat(&self.live(&client), id)?,
                    ChatWith::Node(node) => client.private_chat(node).map_err(command_fault)?,
                };
                client.chat_post(chat, &text).map_err(command_fault)?;
            }
            Request::Logs => return Ok(Response::Logs(logs())),
            Request::ResetRadmin { keep_identity } => {
                self.replace_prefix(|prefix| reset::reset(prefix, keep_identity))?;
            }
            Request::UndoReset => self.replace_prefix(reset::undo)?,
            Request::Start(options) => self.start(options)?,
            Request::Configure(options) => {
                if let Some(engine) = &self.inner.lock().unwrap().engine {
                    engine.configure(options);
                }
            }
            Request::Stop => {
                let mut s = self.inner.lock().unwrap();
                s.client = None;
                s.let_go();
                if let Some(engine) = &s.engine {
                    engine.stop();
                }
            }
            Request::ClearFailure => {
                let mut s = self.inner.lock().unwrap();
                if s.idle() {
                    s.engine = None;
                }
            }
            Request::InstallRuntime => self.install_runtime(),
            Request::OpenRadminWindow { display } => {
                if !Prefix(runtime::prefix()).has_window() {
                    return Err(Fault::new(FaultCode::WindowMissing, "Radmin's update removed its window"));
                }
                let mut s = self.inner.lock().unwrap();
                // The service takes one pipe client: ours stands down first.
                s.client = None;
                match &s.engine {
                    Some(engine) => engine.open_window(display)?,
                    None => return Err(Fault::new(FaultCode::NotConnected, "the VPN is off")),
                }
            }
            Request::Shutdown => {
                let mut s = self.inner.lock().unwrap();
                if !s.idle() {
                    return Err(Fault::new(FaultCode::BadRequest, "the VPN is on"));
                }
                s.shutdown = true;
            }
            network_command => self.command(network_command)?,
        }
        Ok(Response::Done)
    }

    fn start(&self, options: ipc::Options) -> Result<(), Fault> {
        let mut s = self.inner.lock().unwrap();
        if s.idle() {
            if !matches!(s.runtime, Runtime::Installing { .. }) {
                s.runtime = probe_runtime();
            }
            match &s.runtime {
                Runtime::Ready { .. } => s.engine = Some(Engine::start(options)),
                Runtime::Broken(f) => return Err(f.clone()),
                Runtime::Missing | Runtime::Installing { .. } => {
                    return Err(Fault::new(FaultCode::RuntimeMissing, "the Radmin runtime is not installed"));
                }
            }
        }
        Ok(())
    }

    /// Changes the prefix while nothing uses it.
    fn replace_prefix(&self, change: impl FnOnce(&Path) -> std::io::Result<()>) -> Result<(), Fault> {
        // Held throughout, so that nothing starts meanwhile.
        let mut s = self.inner.lock().unwrap();
        if !s.idle() || matches!(s.runtime, Runtime::Installing { .. }) {
            return Err(Fault::new(FaultCode::BadRequest, "the VPN is on"));
        }
        let prefix = runtime::prefix();
        // Another program may run Radmin there too.
        if net::busy() || !ports::wineservers(&prefix).is_empty() {
            return Err(Fault::new(FaultCode::InterfaceBusy, "Radmin is still running"));
        }
        s.engine = None;
        let result = change(&prefix);
        // It may take the installer again now.
        s.runtime = probe_runtime();
        drop(s);
        result.and_then(|()| reset::tidy(&prefix)).map_err(|e| Fault::new(FaultCode::Internal, format!("{}: {e}", prefix.display())))
    }

    /// A handle of its own: some commands wait seconds for their reply, and
    /// snapshots must keep flowing meanwhile.
    fn client(&self) -> Result<Arc<Client>, Fault> {
        let client = self.inner.lock().unwrap().client.clone();
        client.ok_or_else(|| Fault::new(FaultCode::NotConnected, "not connected to the Radmin service"))
    }

    /// The state to look things up in: a new client has none for a moment.
    fn live(&self, client: &Client) -> state::State {
        let live = client.snapshot();
        if !live.networks.is_empty() {
            return live;
        }
        self.inner.lock().unwrap().last_live.clone().unwrap_or(live)
    }

    fn chat(&self, with: ChatWith) -> Result<Vec<ipc::Message>, Fault> {
        let client = self.client()?;
        let chats = Arc::clone(&self.inner.lock().unwrap().chats);
        let chat = match with {
            ChatWith::Network(id) => network_chat(&self.live(&client), id)?,
            // Looking does not open one: the other side might notice.
            ChatWith::Node(node) => match chats.lock().unwrap().private(node) {
                Some(chat) => chat,
                None => return Ok(vec![]),
            },
        };
        if !chats.lock().unwrap().is_complete(chat) {
            client.chat_history(chat).map_err(command_fault)?;
        }
        let live = self.live(&client);
        let mut chats = chats.lock().unwrap();
        let messages = chats.read(chat);
        let author = |id: u64| {
            let member = live.networks.iter().flat_map(|n| &n.nodes).find(|n| n.id == id && !n.alias.is_empty());
            member.map(|n| n.alias.as_str()).or(chats.name(id)).unwrap_or_default().to_string()
        };
        Ok(messages
            .into_iter()
            .map(|(id, m)| {
                let mine = m.author == live.self_id;
                let author = if mine { live.self_alias.clone() } else { author(m.author) };
                ipc::Message { id, author, mine, time: m.time, text: m.text }
            })
            .collect())
    }

    fn command(&self, req: Request) -> Result<(), Fault> {
        let client = self.client()?;
        match req {
            Request::CreateNetwork { name, password, allow_without_password } => {
                client.create_network(&name, &password, allow_without_password)
            }
            Request::JoinNetwork { name, password, public } => client.join_network(&name, &password, public),
            Request::UpdateNetwork { id, name, allow_without_password, block_new_members, new_password } => {
                client.update_network(id.0, &name, allow_without_password, block_new_members, new_password.as_deref())
            }
            Request::LeaveNetwork { id } => client.leave_network(id.0),
            Request::DeleteNetwork { id } => client.delete_network(id.0),
            Request::ApproveJoin { id, node } => client.approve_join(id.0, node),
            Request::KickMember { id, node } => client.kick_node(id.0, node),
            Request::SetAdmin { id, node, admin } => client.set_admin(id.0, node, admin),
            Request::SetNetworkEnabled { id, enabled } => client.enable_network(id.0, enabled),
            Request::Rename { alias } => client.change_alias(&alias),
            other => unreachable!("not a network command: {other:?}"),
        }
        .map_err(command_fault)
    }

    fn check(&self) -> ipc::Health {
        let answers = || self.inner.lock().unwrap().last_heard.is_some_and(|t| t.elapsed() < SILENCE);
        // Right after the VPN turned on the service gets a moment.
        for _ in 0..50 {
            if self.inner.lock().unwrap().phase() != Phase::On || answers() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let (snapshot, answers) = (self.snapshot(), answers());
        let engine = self.inner.lock().unwrap().engine.clone();
        match engine.filter(|_| snapshot.phase == Phase::On) {
            Some(engine) => {
                health::check_on(&snapshot, answers, engine.extras().router, &engine.options().blocked_ports)
            }
            None => health::check_off(&snapshot),
        }
    }

    /// Changes this session only: the user's settings stay as they are.
    fn tune(&self) -> Result<ipc::Health, Fault> {
        let off = || Fault::new(FaultCode::NotConnected, "the VPN is off");
        let engine = self.inner.lock().unwrap().engine.clone().ok_or_else(off)?;
        let net = engine.net().ok_or_else(off)?;
        let found = self.check();
        if found.findings.iter().any(|f| matches!(f, ipc::Finding::Route { elsewhere: Some(_) })) {
            net.tune("route_priority", true.into())?;
        }
        if let Some(mtu) = found.better_mtu() {
            net.tune("mtu", mtu.into())?;
        }
        let settled = |e: &ipc::Extra| !matches!(e, ipc::Extra::Off | ipc::Extra::Working);
        let mut options = engine.options();
        if matches!(engine.extras().firewall, ipc::Extra::Failed(f) if f.code == FaultCode::NotAuthorized) {
            // Off first, or asking again would change nothing.
            options.firewall = false;
            engine.configure(options.clone());
            for _ in 0..50 {
                if engine.extras().firewall == ipc::Extra::Off {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
        let better = ipc::Options { firewall: true, port_mapping: true, ..options.clone() };
        if better != options {
            engine.configure(better);
            // The user may have to answer polkit.
            for _ in 0..300 {
                let now = engine.extras();
                if engine.over() || (settled(&now.firewall) && settled(&now.port_mapping)) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
        Ok(self.check())
    }

    /// Fetches the runtime on its own thread; the snapshot carries the progress.
    fn install_runtime(self: &Arc<Self>) {
        {
            let mut s = self.inner.lock().unwrap();
            if matches!(s.runtime, Runtime::Installing { .. }) {
                return;
            }
            s.runtime = Runtime::Installing { done: 0, total: 0 };
        }
        let me = Arc::clone(self);
        std::thread::spawn(move || {
            let result = runtime::install(&|done, total| {
                me.inner.lock().unwrap().runtime = Runtime::Installing { done, total };
            });
            me.inner.lock().unwrap().runtime = match result {
                Ok(()) => probe_runtime(),
                Err(e) => Runtime::Broken(Fault::new(FaultCode::InstallFailed, format!("{e:#}"))),
            };
        });
    }

    /// Measures the delay to the connected peers, one round after another, until
    /// the process ends. Radmin does too, but rarely says so.
    pub fn follow_latencies(&self) {
        let mut latencies = Latencies::default();
        loop {
            std::thread::sleep(LATENCY_PERIOD);
            let peers = {
                let s = self.inner.lock().unwrap();
                let watched = s.last_snapshot.is_some_and(|t| t.elapsed() < LATENCY_PERIOD);
                let live = s.last_live.as_ref().filter(|_| watched && s.phase() == Phase::On);
                live.map(connected_peers).unwrap_or_default()
            };
            // Some systems let nobody ping. What Radmin says has to do there.
            let _ = latencies.measure(&peers, LATENCY_PATIENCE);
            self.inner.lock().unwrap().latencies = latencies.current();
        }
    }

    /// Follows the session and keeps the pipe client in step with it.
    pub fn tick(&self) {
        let mut s = self.inner.lock().unwrap();
        let moved = s.watch.look();
        let Some(engine) = s.engine.clone() else { return };
        engine.enforce_stop();
        let phase = engine.phase();
        if phase != Phase::On {
            s.client = None;
            s.last_live = None;
            s.last_heard = None;
            s.relink = None;
            if engine.over() {
                revive(&mut s, &engine, &phase, moved);
            }
            return;
        }
        s.keeper.get_or_insert_default().is_up(Instant::now());
        let service = Prefix(runtime::prefix());
        let length = std::fs::metadata(service.service_log()).map_or(0, |m| m.len());
        if s.channels.0 != length {
            s.channels = (length, health::channels(&service.log_text()));
        }
        if engine.window_open() {
            s.client = None;
            // The service talks to that window now, not to us.
            s.last_heard = Some(Instant::now());
            return;
        }
        if s.client.as_ref().is_some_and(|c| !c.is_alive()) {
            s.client = None;
        }
        // The service sends its full state only right after a client connects.
        // Reconnecting gets a fresh one: soon when it came empty or something
        // changed that only a full state shows for sure, periodically otherwise.
        if let Some(c) = &s.client {
            let live = c.snapshot();
            let heard = c.heard();
            if live.power == Some(false) {
                let _ = c.switch_power(true);
            }
            let limit = if live.networks.is_empty() {
                RESYNC_EMPTY
            } else if live.stale && !s.hurried {
                // Once: if the news keeps coming, the periodic one has to do.
                RESYNC_STALE
            } else {
                RESYNC_PERIOD
            };
            // The heartbeat holds one for a moment; a command, until its reply.
            let busy = Arc::strong_count(c) > 1 && c.age() < limit + COMMAND_GRACE;
            let expired = c.age() >= limit && !busy;
            if heard {
                s.last_heard = Some(Instant::now());
            }
            if !live.networks.is_empty() {
                s.last_live = Some(live);
            }
            if expired {
                s.hurried = limit == RESYNC_STALE;
                s.client = None;
            }
        }
        if s.client.is_none() {
            match Client::connect(&engine::relay_socket(), Arc::clone(&s.chats), s.last_live.as_ref()) {
                Ok(c) => {
                    let c = Arc::new(c);
                    pipe::spawn_heartbeat(&c);
                    let _ = c.switch_power(true);
                    s.client = Some(c);
                }
                Err(e) => eprintln!("linmin-supervisor: relay: {e:#}"),
            }
        }
        if moved {
            eprintln!("linmin-supervisor: asleep or on another network: connecting again");
            engine.map_again();
            if let Some(c) = &s.client {
                let _ = c.switch_power(false);
            }
            s.relink = Some(Relink { since: Instant::now(), before: times_connected(), switched_on: false });
        }
        relink(&mut s, &engine);
    }

    fn snapshot(&self) -> Snapshot {
        let s = self.inner.lock().unwrap();
        let phase = s.phase();
        let on = phase == Phase::On;
        let reconnecting = s.reconnecting();
        // A fresh client has not received its state yet: keep showing the last
        // one instead of flashing the ARP fallback.
        let live = s.client.as_ref().map(|c| (c.snapshot(), c.age())).and_then(|(live, age)| {
            if live.networks.is_empty() && age < RESYNC_EMPTY {
                s.last_live.clone()
            } else {
                Some(live)
            }
        });
        let extras = s.engine.as_ref().map(Engine::extras).unwrap_or_default();
        Snapshot {
            phase,
            firewall: extras.firewall,
            port_mapping: extras.port_mapping,
            blocked: extras.blocked,
            blocked_peers: extras.blocked_peers,
            can_undo_reset: reset::can_undo(&runtime::prefix()),
            runtime: s.runtime.clone(),
            runtime_outdated: !matches!(s.runtime, Runtime::Ready { .. }) && runtime::outdated(),
            reconnecting,
            ip: on.then(net::address).flatten(),
            alias: live.as_ref().map(|l| l.self_alias.clone()).unwrap_or_default(),
            networks: live.map(|l| {
                let chats = s.chats.lock().unwrap();
                l.networks.iter().map(|n| to_ipc(n, &chats, &s.channels.1, &s.latencies)).collect()
            }),
            seen: if on { net::peers() } else { vec![] },
            notices: if isolation() == Isolation::None { vec![ipc::Notice::NoSandbox] } else { vec![] },
            log: engine::log_path().to_string_lossy().into_owned(),
        }
    }
}

/// Starts the VPN again after it ended by itself, when that may help.
fn revive(s: &mut Inner, engine: &Engine, phase: &Phase, moved: bool) {
    let now = Instant::now();
    let online = s.watch.online();
    let Some(keeper) = &mut s.keeper else { return };
    if !keeper.waiting() {
        let goes_on = match phase {
            Phase::Failed(fault) => keeper.failed(now, fault),
            _ => false,
        };
        if !goes_on {
            s.keeper = None;
        }
        return;
    }
    if moved {
        keeper.again_now(now);
    }
    // Without a network there is nobody to connect to: wait for one.
    if online && keeper.due(now) {
        eprintln!("linmin-supervisor: starting the VPN again");
        s.engine = Some(Engine::start(engine.options()));
    }
}

/// Follows the service while it connects again, and restarts everything if it
/// does not get there.
fn relink(s: &mut Inner, engine: &Engine) {
    let online = s.watch.online();
    let Some(relink) = &mut s.relink else { return };
    if !relink.switched_on && relink.since.elapsed() >= SWITCH {
        relink.switched_on = s.client.as_ref().is_some_and(|c| c.switch_power(true).is_ok());
    }
    if times_connected() > relink.before {
        s.relink = None;
    } else if !online {
        relink.since = Instant::now();
    } else if relink.since.elapsed() >= RELINK {
        eprintln!("linmin-supervisor: the service did not reach the servers: restarting it");
        (s.relink, s.client) = (None, None);
        engine.stop();
        s.keeper.get_or_insert_default().again_now(Instant::now());
    }
}

/// How often the service reached the Radmin servers in this session.
fn times_connected() -> usize {
    Prefix(runtime::prefix()).log_text().matches("Connected to server").count()
}

fn network_chat(live: &state::State, id: ipc::NetworkId) -> Result<u64, Fault> {
    let network = live.networks.iter().find(|n| n.guid == id.0);
    network.and_then(|n| n.chat).ok_or_else(|| Fault::new(FaultCode::NotConnected, "this network has no chat now"))
}

/// Whoever this machine has a tunnel to: a ping should not make Radmin open one.
fn connected_peers(live: &state::State) -> Vec<Ipv4Addr> {
    let nodes = live.networks.iter().flat_map(|n| &n.nodes);
    let mut peers: Vec<_> = nodes.filter(|n| n.connected && n.id != live.self_id).filter_map(|n| n.ipv4).collect();
    peers.sort();
    peers.dedup();
    peers
}

fn to_ipc(
    network: &state::Network,
    chats: &Chats,
    channels: &HashMap<u64, ipc::Channel>,
    latencies: &HashMap<Ipv4Addr, u32>,
) -> ipc::Network {
    let mut shown = network.to_ipc();
    shown.unread = network.chat.map_or(0, |chat| chats.unread(chat));
    for node in &mut shown.nodes {
        node.unread = chats.private(node.id).map_or(0, |chat| chats.unread(chat));
        let measured = node.ip.and_then(|ip| latencies.get(&ip)).copied();
        node.rtt_ms = measured.or(node.rtt_ms).filter(|_| node.online);
        node.channel = channels.get(&node.id).copied().filter(|_| node.online);
    }
    shown
}

/// Enough to see how a session went. The start matters most, so a long one loses
/// its middle.
fn logs() -> Vec<ipc::Log> {
    const PART: usize = 60_000;
    let part = |name: &str, text: String| {
        let text = if text.chars().count() > 2 * PART {
            let start: String = text.chars().take(PART).collect();
            let end = text.char_indices().rev().nth(PART).map_or(0, |(i, _)| i);
            format!("{start}\n[…]\n{}", &text[end..])
        } else {
            text
        };
        ipc::Log { name: name.into(), text }
    };
    let session = std::fs::read(engine::log_path()).unwrap_or_default();
    vec![
        part("session.log", String::from_utf8_lossy(&session).into_owned()),
        part("service.log", Prefix(runtime::prefix()).log_text()),
    ]
}

fn probe_runtime() -> Runtime {
    match runtime::ready() {
        Ok(_) => Runtime::Ready { version: runtime::version().into() },
        Err(f) if f.code == FaultCode::RuntimeMissing => Runtime::Missing,
        Err(f) => Runtime::Broken(f),
    }
}

fn command_fault(e: CommandError) -> Fault {
    let code = match &e {
        CommandError::Service(code) => FaultCode::Service(*code),
        CommandError::Timeout => FaultCode::Timeout,
        CommandError::Disconnected | CommandError::Io(_) => FaultCode::NotConnected,
    };
    Fault::new(code, e.to_string())
}
