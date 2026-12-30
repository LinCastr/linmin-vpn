//! linmin-vpn: a small native front end for Radmin VPN on Linux.
//!
//! This binary is only the interface: a window, a tray icon and a command line.
//! The Radmin protocol and the network belong to `linmin-supervisor`, which
//! it reaches through the typed requests in `linmin-ipc` and nothing else.

mod backend;
mod chat;
mod cli;
mod health;
mod i18n;
mod news;
mod notify;
mod ping;
mod report;
mod setup;
mod theme;
mod update;

use std::cell::RefCell;
use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::Ipv4Addr;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::rc::Rc;
use std::sync::{Arc, Mutex, mpsc};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use linmin_ipc::{Channel, Extra, Fault, FaultCode, Health, NetworkId, Phase, Request, Snapshot, Step, Verdict};
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};

slint::include_modules!();

pub fn home() -> PathBuf {
    std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/"))
}

/// Takes the single-instance lock, held for the life of the process. `None`
/// when another instance already holds it.
fn instance_lock() -> Option<std::fs::File> {
    use std::os::fd::AsRawFd;
    let path = socket_path().with_extension("lock");
    let f = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(path).ok()?;
    (unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0).then_some(f)
}

/// Asks the running instance to show its window. It may still be starting
/// (lock taken, socket not bound yet), so retry for a moment.
fn notify_running_instance(sock: &std::path::Path, tray_only: bool) {
    for _ in 0..20 {
        if let Ok(mut s) = UnixStream::connect(sock) {
            let _ = s.write_all(if tray_only { b"noop" } else { b"show" });
            return;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

fn socket_path() -> PathBuf {
    std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("linmin-vpn.sock")
}

/// Set once an update is in place: the new version takes over from this process.
static RESTARTING: AtomicBool = AtomicBool::new(false);
/// How the new version knows that it replaces a running one.
const UPDATED: &str = "--updated";

static QUITTING: AtomicBool = AtomicBool::new(false);
/// False while no tray host exists (stock GNOME, or a bar not up yet).
static TRAY_ONLINE: AtomicBool = AtomicBool::new(true);

// Tray -------------------------------------------------------------------------

struct Tray {
    ui: slint::Weak<AppWindow>,
    phase: Phase,
    ip: String,
}

impl Tray {
    fn on_ui(&self, f: impl FnOnce(AppWindow) + Send + 'static) {
        let ui = self.ui.clone();
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(ui) = ui.upgrade() {
                f(ui);
            }
        });
    }
}

pub const ICON_PNG: &[u8] = include_bytes!("../data/linmin-vpn.png");

fn load_tray_icon() -> Option<ksni::Icon> {
    let decoder = png::Decoder::new(ICON_PNG);
    let mut reader = decoder.read_info().ok()?;
    let mut buf = vec![0; reader.output_buffer_size()];
    let info = reader.next_frame(&mut buf).ok()?;
    // ksni expects ARGB32 in network byte order (A, R, G, B)
    let mut argb = Vec::with_capacity((info.width * info.height * 4) as usize);
    for chunk in buf[..info.buffer_size()].as_chunks::<4>().0 {
        argb.push(chunk[3]); // A
        argb.push(chunk[0]); // R
        argb.push(chunk[1]); // G
        argb.push(chunk[2]); // B
    }
    Some(ksni::Icon {
        width: info.width as i32,
        height: info.height as i32,
        data: argb,
    })
}

impl ksni::Tray for Tray {
    fn watcher_online(&self) {
        TRAY_ONLINE.store(true, Ordering::Relaxed);
    }
    fn watcher_offline(&self, _: ksni::OfflineReason) -> bool {
        TRAY_ONLINE.store(false, Ordering::Relaxed);
        true // keep waiting for a host
    }
    fn id(&self) -> String {
        "linmin-vpn".into()
    }
    fn title(&self) -> String {
        "Linmin VPN".into()
    }
    fn icon_name(&self) -> String {
        "linmin-vpn".into()
    }
    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        static ICON: std::sync::OnceLock<Option<ksni::Icon>> = std::sync::OnceLock::new();
        let icon = ICON.get_or_init(load_tray_icon);
        icon.clone().into_iter().collect()
    }
    fn tool_tip(&self) -> ksni::ToolTip {
        ksni::ToolTip {
            title: "Linmin VPN".into(),
            description: phase_text(&self.phase, &self.ip),
            ..Default::default()
        }
    }
    fn activate(&mut self, _x: i32, _y: i32) {
        self.on_ui(|ui| {
            let w = ui.window();
            if w.is_visible() {
                let _ = w.hide();
            } else {
                let _ = w.show();
            }
        });
    }
    fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
        use ksni::menu::*;
        let active = matches!(self.phase, Phase::On | Phase::Starting(_));
        let mut items: Vec<ksni::MenuItem<Self>> = vec![
            StandardItem {
                label: phase_text(&self.phase, &self.ip),
                enabled: false,
                ..Default::default()
            }
            .into(),
            MenuItem::Separator,
            StandardItem {
                label: if active { tr!("Turn off", "Desligar", "Apagar", "Выключить", "Désactiver", "Ausschalten") } else { tr!(
                    "Turn on",
                    "Ligar",
                    "Encender",
                    "Включить",
                    "Activer",
                    "Einschalten"
                ) },
                enabled: self.phase != Phase::Stopping,
                activate: Box::new(|t: &mut Self| t.on_ui(|ui| ui.invoke_toggle_vpn())),
                ..Default::default()
            }
            .into(),
        ];
        if !self.ip.is_empty() {
            let ip = self.ip.clone();
            items.push(
                StandardItem {
                    label: tr!(
                        "Copy address",
                        "Copiar endereço",
                        "Copiar dirección",
                        "Копировать адрес",
                        "Copier l'adresse",
                        "Adresse kopieren"
                    ),
                    activate: Box::new(move |_: &mut Self| {
                        copy_text(&ip);
                    }),
                    ..Default::default()
                }
                .into(),
            );
        }
        items.extend([
            StandardItem {
                label: tr!("Open window", "Abrir janela", "Abrir ventana", "Открыть окно", "Ouvrir la fenêtre", "Fenster öffnen"),
                activate: Box::new(|t: &mut Self| {
                    t.on_ui(|ui| {
                        let _ = ui.window().show();
                    })
                }),
                ..Default::default()
            }
            .into(),
            MenuItem::Separator,
            StandardItem {
                label: tr!("Quit", "Sair", "Salir", "Выйти", "Quitter", "Beenden"),
                activate: Box::new(|_: &mut Self| {
                    quit_and_disconnect();
                }),
                ..Default::default()
            }
            .into(),
        ]);
        items
    }
}

fn phase_text(p: &Phase, ip: &str) -> String {
    match p {
        Phase::Off => tr!("Off", "Desligada", "Apagada", "Выключена", "Désactivé", "Ausgeschaltet"),
        Phase::Starting(_) => tr!(
            "Connecting…",
            "Conectando…",
            "Conectando…",
            "Подключение…",
            "Connexion…",
            "Verbindung wird hergestellt…"
        ),
        Phase::On => tr!(
            "Connected — {ip}",
            "Conectada — {ip}",
            "Conectada — {ip}",
            "Подключено — {ip}",
            "Connecté — {ip}",
            "Verbunden — {ip}"
        ),
        Phase::Stopping => tr!("Turning off…", "Desligando…", "Apagando…", "Выключение…", "Désactivation…", "Wird ausgeschaltet…"),
        Phase::Failed(_) => tr!(
            "Stopped unexpectedly",
            "Parou sozinha",
            "Se detuvo de forma inesperada",
            "Неожиданно остановилась",
            "Arrêt inattendu",
            "Unerwartet beendet"
        ),
    }
}

/// Becomes the version that an update just put in place, with the window open
/// or in the tray as it was. The lock and the connections close with this
/// program. Only returns when that failed.
fn restart(in_tray: bool) -> anyhow::Error {
    use std::os::unix::process::CommandExt;
    let exe = match setup::exe_path() {
        Ok(exe) => exe,
        Err(e) => return e,
    };
    let mut new = Command::new(exe);
    new.arg(UPDATED);
    if in_tray {
        new.arg("--tray");
    }
    new.exec().into()
}

/// Turns the VPN off; the status timer ends the event loop once it is down.
fn quit_and_disconnect() {
    QUITTING.store(true, Ordering::Relaxed);
    std::thread::spawn(|| backend::send(&Request::Stop));
}

/// The window was closed and there is no tray icon to come back from. The
/// supervisor keeps the VPN up on its own, so only this process ends, and the
/// user is told how to get back: opening the app again finds the same session.
fn leave_without_tray() {
    if matches!(backend::latest().map(|s| s.phase), Some(Phase::On | Phase::Starting(_))) {
        notify::send(&tr!(
            "The VPN is still on. Open Linmin VPN again to see it or turn it off.",
            "A VPN continua ligada. Abra o Linmin VPN de novo para ver ou desligar.",
            "La VPN sigue encendida. Abre Linmin VPN de nuevo para verla o apagarla.",
            "VPN всё ещё включена. Откройте Linmin VPN снова, чтобы увидеть её или выключить.",
            "Le VPN est toujours activé. Rouvrez Linmin VPN pour le voir ou le désactiver.",
            "Das VPN ist noch eingeschaltet. Öffne Linmin VPN erneut, um es zu sehen oder auszuschalten."
        ));
    }
    let _ = slint::quit_event_loop();
}

fn peer_info(node: &linmin_ipc::Node, blocked: &[Ipv4Addr]) -> PeerInfo {
    let ip = node.ip.map(|a| a.to_string()).unwrap_or_default();
    let alias = if node.alias.is_empty() {
        ip.clone()
    } else {
        node.alias.clone()
    };
    let latency = if node.online && node.rtt_ms.is_some_and(|ms| ms > 0) {
        node.rtt_ms.map(|ms| format!("{ms} ms")).unwrap_or_default()
    } else {
        String::new()
    };
    PeerInfo {
        alias: alias.into(),
        ip: ip.into(),
        online: node.online,
        latency: latency.into(),
        relayed: node.channel == Some(Channel::Relay),
        id: node.id.to_string().into(),
        applicant: node.applicant,
        admin: node.admin,
        blocked: node.ip.is_some_and(|ip| blocked.contains(&ip)),
        unread: node.unread as i32,
    }
}

/// The blocked people, as in the settings: the list is drawn every second.
static BLOCKED: Mutex<Vec<Ipv4Addr>> = Mutex::new(Vec::new());

/// Who these addresses are, as far as the networks tell.
fn names_of(people: &[Ipv4Addr], snap: &Snapshot) -> String {
    let nodes = || snap.networks.iter().flatten().flat_map(|n| &n.nodes);
    let name = |ip: &Ipv4Addr| {
        let node = nodes().find(|n| n.ip == Some(*ip) && !n.alias.is_empty());
        node.map_or_else(|| ip.to_string(), |n| n.alias.clone())
    };
    people.iter().map(name).collect::<Vec<_>>().join(", ")
}

/// Saves who is blocked, and applies it when the VPN is on.
fn set_blocked(change: impl FnOnce(&mut Vec<Ipv4Addr>)) -> Result<(), String> {
    set_network_options(|options| {
        change(&mut options.blocked_peers);
        if options.blocked_peers.len() > 64 {
            anyhow::bail!(tr!(
                "Up to 64 people can be blocked",
                "Dá para bloquear até 64 pessoas",
                "Se pueden bloquear hasta 64 personas",
                "Можно заблокировать до 64 человек",
                "Vous pouvez bloquer jusqu'à 64 personnes",
                "Es lassen sich bis zu 64 Personen blockieren"
            ));
        }
        Ok(())
    })
}

fn set_network_options(change: impl FnOnce(&mut linmin_ipc::Options) -> anyhow::Result<()>) -> Result<(), String> {
    setup::update_network(change, |options| {
        if linmin_ipc::is_running() {
            backend::send(&Request::Configure(options)).map_err(|f| anyhow::Error::msg(backend::describe(&f)))?;
        }
        Ok(())
    }).map_err(|e| e.to_string())
}

fn block(ip: Ipv4Addr, on: bool) -> Result<(), String> {
    set_blocked(|people| {
        people.retain(|p| *p != ip);
        if on {
            people.push(ip);
        }
    })
}

/// Builds the network rows for the UI, or a single fallback "network" from the
/// addresses the kernel has seen while the service has not sent its list.
fn network_rows(snap: &Snapshot, blocked: &[Ipv4Addr]) -> Vec<NetInfo> {
    if let Some(networks) = snap.networks.as_ref().filter(|n| !n.is_empty()) {
        let cache = setup::load_networks_cache();
        return networks
            .iter()
            .map(|net| {
                let peers: Vec<PeerInfo> = net.nodes.iter().map(|n| peer_info(n, blocked)).collect();
                let id = net.id.to_string();
                let saved = cache.get(&id).filter(|_| !net.props_known);
                NetInfo {
                    name: net.name.clone().into(),
                    online: peers.iter().filter(|p| p.online).count() as i32,
                    total: peers.len() as i32,
                    collapsed: false,
                    allow_without_password: saved
                        .map_or(net.allow_without_password, |s| s.allow_without_password),
                    block_new_members: saved.map_or(net.block_new_members, |s| s.block_new_members),
                    can_delete: net.can_delete,
                    last_admin: net.last_admin,
                    admin: net.admin,
                    disabled: net.disabled,
                    chat: net.chat,
                    unread: net.unread as i32,
                    id: id.into(),
                    peers: ModelRc::from(Rc::new(VecModel::from(peers))),
                }
            })
            .collect();
    }
    let arp = &snap.seen;
    if arp.is_empty() {
        return Vec::new();
    }
    // No live grouping: show the kernel's ARP addresses under one headless row,
    // with an empty id so no Leave button appears.
    let peers: Vec<PeerInfo> = arp
        .iter()
        .map(|ip| PeerInfo {
            alias: ip.to_string().into(),
            ip: ip.to_string().into(),
            online: true,
            latency: SharedString::new(),
            relayed: false,
            id: SharedString::new(),
            applicant: false,
            admin: false,
            blocked: blocked.contains(ip),
            unread: 0,
        })
        .collect();
    vec![NetInfo {
        name: tr!(
            "Seen on the network",
            "Vistos na rede",
            "Vistos en la red",
            "Замечены в сети",
            "Vus sur le réseau",
            "Im Netzwerk gesehen"
        ).into(),
        id: SharedString::new(),
        online: arp.len() as i32,
        total: arp.len() as i32,
        collapsed: false,
        allow_without_password: false,
        block_new_members: false,
        can_delete: false,
        last_admin: false,
        admin: false,
        disabled: false,
        chat: false,
        unread: 0,
        peers: ModelRc::from(Rc::new(VecModel::from(peers))),
    }]
}

/// Whether two lists show the same, to skip model rebuilds (which would reset
/// hover and scroll) when nothing changed.
fn same_rows(a: &[NetInfo], b: &[NetInfo]) -> bool {
    // A model compares by identity; its rows compare by value.
    let bare = |net: &NetInfo| NetInfo { peers: ModelRc::default(), ..net.clone() };
    a.len() == b.len() && a.iter().zip(b).all(|(a, b)| bare(a) == bare(b) && a.peers.iter().eq(b.peers.iter()))
}

// Helpers ----------------------------------------------------------------------

/// False when neither clipboard tool is installed.
fn copy_text(text: &str) -> bool {
    let wayland = ("wl-copy", &[][..]);
    let x11 = ("xclip", &["-selection", "clipboard"][..]);
    // wl-copy spawns fine on X11 and then fails, so pick by session type.
    let order = if std::env::var_os("WAYLAND_DISPLAY").is_some() { [wayland, x11] } else { [x11, wayland] };
    for (cmd, args) in order {
        if let Ok(mut child) = Command::new(cmd).args(args).stdin(Stdio::piped()).spawn() {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(text.as_bytes());
            }
            std::thread::spawn(move || {
                let _ = child.wait();
            });
            return true;
        }
    }
    false
}

fn open_file(path: &std::path::Path) {
    let _ = Command::new("xdg-open").arg(path).stdout(Stdio::null()).stderr(Stdio::null()).spawn();
}

fn color(c: theme::Rgb) -> slint::Color {
    let b = |v: f32| (v.clamp(0.0, 1.0) * 255.0).round() as u8;
    slint::Color::from_rgb_u8(b(c.0), b(c.1), b(c.2))
}

fn apply_theme(ui: &AppWindow) {
    let palette = theme::find_palette();
    ui.set_wallust_available(palette.is_some());
    let wants_wallust = setup::load().theme == "wallust";
    ui.set_theme_mode(if wants_wallust { 1 } else { 0 });
    let c = palette
        .filter(|_| wants_wallust)
        .and_then(|p| theme::load_palette(&p))
        .map(|p| theme::wallust_colors(&p))
        .unwrap_or_else(theme::default_colors);
    let t = ui.global::<Theme>();
    t.set_bg(color(c.bg));
    t.set_sidebar(color(c.sidebar));
    t.set_surface(color(c.surface));
    t.set_raised(color(c.raised));
    t.set_hover(color(c.hover));
    t.set_line(color(c.line));
    t.set_text(color(c.text));
    t.set_dim(color(c.dim));
    t.set_faint(color(c.faint));
    t.set_accent(color(c.accent));
    t.set_on_accent(color(c.on_accent));
}

fn palette_mtime() -> Option<SystemTime> {
    theme::find_palette().and_then(|p| theme::mtime(&p))
}

/// Development: LINMIN_SNAPSHOT=file.png saves the window as an image and quits.
fn snapshot_mode(ui: &AppWindow) -> bool {
    let Ok(out) = std::env::var("LINMIN_SNAPSHOT") else { return false };
    if std::env::var("LINMIN_SETTINGS").is_ok() {
        ui.set_show_settings(true);
    }
    if std::env::var("LINMIN_HEALTH").is_ok() {
        ui.set_show_health(true);
        // Once the callbacks are in place.
        let weak = ui.as_weak();
        slint::Timer::single_shot(Duration::ZERO, move || weak.unwrap().invoke_check_health());
    }
    // LINMIN_PING=ADDRESS opens the page that pings it.
    if let Ok(ip) = std::env::var("LINMIN_PING") {
        let weak = ui.as_weak();
        slint::Timer::single_shot(Duration::ZERO, move || weak.unwrap().invoke_ping_peer(ip.into(), "ANA".into()));
    }
    let weak = ui.as_weak();
    // The first state takes a moment to arrive;
    // LINMIN_SNAPSHOT_DELAY (ms) lets a test wait for it.
    let delay = std::env::var("LINMIN_SNAPSHOT_DELAY")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1500);
    slint::Timer::single_shot(Duration::from_millis(delay), move || {
        if let Some(ui) = weak.upgrade() {
            // LINMIN_SNAPSHOT_SIZE=WxH checks the layout at another window size.
            if let Some((w, h)) = std::env::var("LINMIN_SNAPSHOT_SIZE").ok().and_then(|v| {
                let (w, h) = v.split_once('x')?;
                Some((w.parse::<f32>().ok()?, h.parse::<f32>().ok()?))
            }) {
                ui.window().dispatch_event(slint::platform::WindowEvent::Resized {
                    size: slint::LogicalSize::new(w, h),
                });
            }
            // LINMIN_SNAPSHOT_CLICK="x,y[,right] ..." clicks before the shot, to
            // check menus and dialogs without touching the user's screen.
            for click in std::env::var("LINMIN_SNAPSHOT_CLICK").unwrap_or_default().split_whitespace() {
                // "type:abc" types text; "key:esc", "key:enter", "key:tab" or "key:menu" presses a key.
                let keys: Option<String> = if let Some(t) = click.strip_prefix("type:") {
                    Some(t.replace("%20", " "))
                } else {
                    match click {
                        "key:esc" => Some(SharedString::from(slint::platform::Key::Escape).to_string()),
                        "key:enter" => Some(SharedString::from(slint::platform::Key::Return).to_string()),
                        "key:tab" => Some(SharedString::from(slint::platform::Key::Tab).to_string()),
                        "key:menu" => Some(SharedString::from(slint::platform::Key::Menu).to_string()),
                        _ => None,
                    }
                };
                if let Some(keys) = keys {
                    for ch in keys.chars() {
                        let text: SharedString = ch.to_string().into();
                        ui.window().dispatch_event(slint::platform::WindowEvent::KeyPressed { text: text.clone() });
                        ui.window().dispatch_event(slint::platform::WindowEvent::KeyReleased { text });
                    }
                    continue;
                }
                // "scroll:40" moves the page under the middle of the window up by as much.
                if let Some(Ok(by)) = click.strip_prefix("scroll:").map(str::parse::<f32>) {
                    let size = ui.window().size().to_logical(ui.window().scale_factor());
                    let position = slint::LogicalPosition::new(size.width / 2.0, size.height / 2.0);
                    ui.window().dispatch_event(slint::platform::WindowEvent::PointerScrolled { position, delta_x: 0.0, delta_y: -by });
                    continue;
                }
                // "hover:x,y" only moves the pointer, to check hover states.
                let (hover_only, click) = match click.strip_prefix("hover:") {
                    Some(c) => (true, c),
                    None => (false, click),
                };
                let parts: Vec<&str> = click.split(',').collect();
                let (Some(Ok(x)), Some(Ok(y))) = (parts.first().map(|s| s.parse::<f32>()), parts.get(1).map(|s| s.parse::<f32>())) else {
                    continue;
                };
                let button = if parts.get(2) == Some(&"right") {
                    slint::platform::PointerEventButton::Right
                } else {
                    slint::platform::PointerEventButton::Left
                };
                let position = slint::LogicalPosition::new(x, y);
                let w = ui.window();
                w.dispatch_event(slint::platform::WindowEvent::PointerMoved { position });
                if hover_only {
                    continue;
                }
                w.dispatch_event(slint::platform::WindowEvent::PointerPressed { position, button });
                w.dispatch_event(slint::platform::WindowEvent::PointerReleased { position, button });
            }
        }
        // LINMIN_SNAPSHOT_AFTER (ms) waits after the clicks, e.g. for a model
        // rebuild by the status timer.
        let after = std::env::var("LINMIN_SNAPSHOT_AFTER").ok().and_then(|s| s.parse().ok()).unwrap_or(0);
        slint::Timer::single_shot(Duration::from_millis(after), move || {
            if let Some(ui) = weak.upgrade()
                && let Ok(img) = ui.window().take_snapshot() {
                    let file = std::fs::File::create(&out).expect("snapshot file");
                    let mut enc = png::Encoder::new(std::io::BufWriter::new(file), img.width(), img.height());
                    enc.set_color(png::ColorType::Rgba);
                    enc.set_depth(png::BitDepth::Eight);
                    let _ = enc.write_header().and_then(|mut w| w.write_image_data(img.as_bytes()));
                }
            let _ = slint::quit_event_loop();
        });
    });
    true
}

fn refresh_setup(ui: &AppWindow) {
    let cfg = setup::load();
    ui.set_service_state(match setup::service_state() {
        setup::ServiceState::Missing => 0,
        setup::ServiceState::Outdated => 1,
        setup::ServiceState::Installed => 2,
        setup::ServiceState::Packaged => 3,
    });
    if !ui.get_network_settings_pending() {
        ui.set_open_firewall(cfg.network.firewall);
        ui.set_lan_broadcast(cfg.network.lan_broadcast);
        *BLOCKED.lock().unwrap() = cfg.network.blocked_peers;
        ui.set_blocked_ports(port_list(&cfg.network.blocked_ports).into());
    }
    ui.set_autostart(cfg.autostart);
    ui.set_connect_on_login(cfg.connect_on_login);
    ui.set_notify_online(cfg.notify_online);
    ui.set_language(i18n::CHOICES.iter().position(|c| *c == cfg.language).unwrap_or(0) as i32);
}

type NetworkJob = (u64, Box<dyn FnOnce() -> Result<(), String> + Send>);

fn network_worker(
    mut completed: impl FnMut(u64, Result<(), String>) + Send + 'static,
) -> mpsc::Sender<NetworkJob> {
    let (send, receive) = mpsc::channel::<NetworkJob>();
    std::thread::spawn(move || {
        for (number, job) in receive {
            completed(number, job());
        }
    });
    send
}

#[derive(Clone)]
struct NetworkQueue {
    send: mpsc::Sender<NetworkJob>,
    latest: Arc<AtomicU64>,
}

impl NetworkQueue {
    fn new(ui: &AppWindow) -> Self {
        let weak = ui.as_weak();
        let latest = Arc::new(AtomicU64::new(0));
        let completed = Arc::clone(&latest);
        let send = network_worker(move |number, result| {
            let latest = Arc::clone(&completed);
            let _ = weak.upgrade_in_event_loop(move |ui| {
                if number == latest.load(Ordering::Relaxed) {
                    ui.set_network_settings_pending(false);
                    refresh_setup(&ui);
                }
                if let Err(message) = result {
                    toast_error(&ui, message);
                }
            });
        });
        Self { send, latest }
    }

    fn submit(&self, ui: &AppWindow, job: impl FnOnce() -> Result<(), String> + Send + 'static) -> bool {
        let number = self.latest.fetch_add(1, Ordering::Relaxed) + 1;
        ui.set_network_settings_pending(true);
        if self.send.send((number, Box::new(job))).is_err() {
            ui.set_network_settings_pending(false);
            refresh_setup(ui);
            toast_error(ui, backend::describe(&Fault::new(FaultCode::Internal, "the settings worker stopped")));
            return false;
        }
        true
    }
}

fn toast(ui: &AppWindow, text: String) {
    show_toast(ui, text, false);
}

fn toast_error(ui: &AppWindow, text: String) {
    show_toast(ui, text, true);
}

fn show_toast(ui: &AppWindow, text: String, error: bool) {
    let text: SharedString = text.into();
    ui.set_toast(text.clone());
    ui.set_toast_error(error);
    let weak = ui.as_weak();
    slint::Timer::single_shot(Duration::from_secs(3), move || {
        // Only clear our own message; a newer toast keeps its full time.
        if let Some(ui) = weak.upgrade().filter(|ui| ui.get_toast() == text) {
            ui.set_toast(SharedString::new());
        }
    });
}

fn service_error(ui: &AppWindow, e: &anyhow::Error) {
    if e.to_string() == setup::CANCELLED {
        toast(ui, tr!("Cancelled", "Cancelado", "Cancelado", "Отменено", "Annulé", "Abgebrochen"));
    } else {
        eprintln!("linmin-vpn: network service: {e:#}");
        toast_error(ui, tr!(
            "Network service: {e}",
            "Serviço de rede: {e}",
            "Servicio de red: {e}",
            "Сетевая служба: {e}",
            "Service réseau : {e}",
            "Netzwerkdienst: {e}"
        ));
    }
}

/// Turns the VPN on, after installing the network service if it is missing. The
/// supervisor may still be starting, and the user may have to type a password.
fn start_vpn(ui: &AppWindow) {
    enum Failure {
        Service(anyhow::Error),
        Vpn(Fault),
    }
    fn start() -> Result<(), Failure> {
        backend::ready().map_err(Failure::Vpn)?;
        if !setup::service_state().ready() {
            setup::set_service(true).map_err(Failure::Service)?;
        }
        backend::send(&Request::Start(setup::load().network)).map_err(Failure::Vpn)
    }
    if ui.get_busy() {
        return;
    }
    ui.set_busy(true);
    let weak = ui.as_weak();
    std::thread::spawn(move || {
        let result = start();
        let _ = weak.upgrade_in_event_loop(move |ui| {
            ui.set_busy(false);
            refresh_setup(&ui);
            match result {
                Ok(()) => {}
                Err(Failure::Service(e)) => service_error(&ui, &e),
                Err(Failure::Vpn(f)) => {
                    let text = backend::describe(&f);
                    // At login, with only the tray icon, nobody would see the toast.
                    if f.code == FaultCode::NetworkHelperUnavailable && !ui.window().is_visible() {
                        let text = text.clone();
                        std::thread::spawn(move || notify::send(&text));
                    }
                    toast_error(&ui, text);
                }
            }
        });
    });
}

fn port_list(ports: &[u16]) -> String {
    ports.iter().map(u16::to_string).collect::<Vec<_>>().join(", ")
}

/// `8080, 8096`, with commas or spaces. The network service takes this many.
fn parse_ports(text: &str) -> Option<Vec<u16>> {
    let words = text.split([',', ';', ' ']).filter(|w| !w.is_empty());
    let mut ports = words.map(|w| w.parse().ok().filter(|&p| p > 0)).collect::<Option<Vec<u16>>>()?;
    ports.sort();
    ports.dedup();
    (ports.len() <= 64).then_some(ports)
}

/// The last check, for the fixes and the report.
static FOUND: Mutex<Option<Health>> = Mutex::new(None);

/// Counts up to end the pings that run.
static PINGS: AtomicU64 = AtomicU64::new(0);

/// Pings a friend and shows the answers until the page closes.
fn run_pings(ui: &AppWindow, ip: std::net::Ipv4Addr, name: SharedString) {
    let turn = PINGS.fetch_add(1, Ordering::Relaxed) + 1;
    let show = move |ui: &AppWindow, history: &ping::History| {
        ui.set_ping_now(history.now().into());
        ui.set_ping_summary(history.summary().into());
        ui.set_ping_scale(ping::milliseconds(history.scale()).into());
        let bars: Vec<PingBar> = history
            .bars()
            .map(|b| PingBar { height: b.unwrap_or(1.0), lost: b.is_none() })
            .collect();
        ui.set_ping_bars(ModelRc::new(VecModel::from(bars)));
        let radmins = backend::latest()
            .iter()
            .flat_map(|s| s.networks.iter().flatten())
            .flat_map(|n| &n.nodes)
            .find(|n| n.ip == Some(ip))
            .and_then(|n| n.rtt_ms)
            .filter(|&ms| ms > 0);
        ui.set_ping_note(
            match (history.silent(), radmins) {
                (false, _) => String::new(),
                (true, Some(ms)) => tr!(
                    "No answer: Windows ignores pings by default. Radmin itself measures {ms} ms.",
                    "Sem resposta: o Windows ignora pings por padrão. O próprio Radmin mede {ms} ms.",
                    "Sin respuesta: Windows ignora los pings por defecto. El propio Radmin mide {ms} ms.",
                    "Нет ответа: Windows по умолчанию не отвечает на ping. Сам Radmin показывает {ms} мс.",
                    "Pas de réponse : Windows ignore les pings par défaut. Radmin lui-même mesure {ms} ms.",
                    "Keine Antwort: Windows ignoriert Pings standardmäßig. Radmin selbst misst {ms} ms."
                ),
                (true, None) => tr!(
                    "No answer. Windows ignores pings by default, so this alone is not a problem.",
                    "Sem resposta. O Windows ignora pings por padrão, então só isso não é um problema.",
                    "Sin respuesta. Windows ignora los pings por defecto, así que esto solo no es un problema.",
                    "Нет ответа. Windows по умолчанию не отвечает на ping, само по себе это не проблема.",
                    "Pas de réponse. Windows ignore les pings par défaut : cela seul n'est pas un problème.",
                    "Keine Antwort. Windows ignoriert Pings standardmäßig, das allein ist also kein Problem."
                ),
            }
            .into(),
        );
    };
    ui.set_ping_name(name);
    show(ui, &ping::History::default());
    ui.set_show_ping(true);
    let weak = ui.as_weak();
    std::thread::spawn(move || {
        let mut history = ping::History::default();
        while PINGS.load(Ordering::Relaxed) == turn {
            let started = std::time::Instant::now();
            let answer = backend::ping(ip);
            let failed = answer.is_err();
            if let Ok(answer) = &answer {
                history.push(*answer);
            }
            let copy = ping::History::clone(&history);
            let _ = weak.upgrade_in_event_loop(move |ui| {
                if PINGS.load(Ordering::Relaxed) != turn {
                    return;
                }
                match answer {
                    // Nobody looks at a window in the tray.
                    _ if !ui.window().is_visible() => ui.invoke_close_ping(),
                    Ok(_) => show(&ui, &copy),
                    Err(f) => ui.set_ping_note(backend::describe(&f).into()),
                }
            });
            if failed {
                return;
            }
            std::thread::sleep(Duration::from_secs(1).saturating_sub(started.elapsed()));
        }
    });
}

/// Sends a request without holding the window up. The list shows what it changed.
fn request(ui: &AppWindow, request: Request) {
    let weak = ui.as_weak();
    std::thread::spawn(move || {
        if let Err(f) = backend::send(&request) {
            let _ = weak.upgrade_in_event_loop(move |ui| toast_error(&ui, backend::describe(&f)));
        }
    });
}

fn search_public(ui: &AppWindow, filter: String) {
    if ui.get_public_busy() {
        return;
    }
    ui.set_public_busy(true);
    ui.set_public_note(tr!("Searching…", "Procurando…", "Buscando…", "Поиск…", "Recherche…", "Suche läuft…").into());
    let weak = ui.as_weak();
    std::thread::spawn(move || {
        let result = backend::public_networks(filter);
        let _ = weak.upgrade_in_event_loop(move |ui| {
            ui.set_public_busy(false);
            let (mut found, note) = match result {
                Ok(found) if found.is_empty() => (found, tr!(
                    "No public network found",
                    "Nenhuma rede pública encontrada",
                    "No se encontró ninguna red pública",
                    "Публичные сети не найдены",
                    "Aucun réseau public trouvé",
                    "Kein öffentliches Netzwerk gefunden"
                )),
                Ok(found) => (found, String::new()),
                Err(f) => (Vec::new(), backend::describe(&f)),
            };
            found.sort_by(|a, b| b.members.cmp(&a.members).then_with(|| a.name.cmp(&b.name)));
            let rows: Vec<PublicInfo> =
                found.into_iter().map(|n| PublicInfo { name: n.name.into(), members: n.members as i32 }).collect();
            ui.set_public_note(note.into());
            ui.set_public_networks(ModelRc::new(VecModel::from(rows)));
        });
    });
}

/// Moves the Radmin installation aside, or back.
fn change_radmin(ui: &AppWindow, request: Request, done: String) {
    if ui.get_busy() {
        return;
    }
    ui.set_busy(true);
    let weak = ui.as_weak();
    std::thread::spawn(move || {
        let result = backend::change_radmin(&request);
        let _ = weak.upgrade_in_event_loop(move |ui| {
            ui.set_busy(false);
            match result {
                Ok(()) => toast(&ui, done),
                Err(f) => toast_error(&ui, backend::describe(&f)),
            }
        });
    });
}

/// Runs the health check, or the fixes and then the check, and shows the result.
fn run_check(ui: &AppWindow, fix: bool) {
    if ui.get_checking() {
        return;
    }
    ui.set_checking(true);
    let weak = ui.as_weak();
    std::thread::spawn(move || {
        let last = FOUND.lock().unwrap().clone();
        let result = match last.filter(|_| fix) {
            Some(last) => backend::fix(&last),
            None => backend::check(&Request::CheckHealth),
        };
        if let Ok(found) = &result {
            *FOUND.lock().unwrap() = Some(found.clone());
        }
        let searches_off = matches!(backend::fetch().ok().and_then(|snap| snap.lan_broadcast), Some(Extra::Off));
        let _ = weak.upgrade_in_event_loop(move |ui| {
            ui.set_checking(false);
            match result {
                Ok(found) => {
                    let line = |l: health::Line, offers_searches| HealthLine {
                        verdict: l.verdict as i32,
                        title: l.title.into(),
                        advice: l.advice.into(),
                        offers_searches,
                    };
                    let mut lines: Vec<_> = health::lines(&found).into_iter().map(|l| line(l, false)).collect();
                    if searches_off {
                        lines.extend(health::searches(&found, false).map(|l| line(l, true)));
                    }
                    ui.set_health_lines(ModelRc::new(VecModel::from(lines)));
                    ui.set_health_summary(health::summary(&found).into());
                    ui.set_health_fixable(backend::fixable(&found));
                    refresh_setup(&ui);
                }
                Err(f) => toast_error(&ui, backend::describe(&f)),
            }
        });
    });
}

/// The commands of [`cli::USAGE`].
fn run_command(args: &[String]) -> Option<i32> {
    let command = args.first()?;
    i18n::apply_text(&setup::load().language);
    let result = match command.as_str() {
        "up" => cli_up(),
        "down" => cli_down(),
        "status" => cli_status(),
        "networks" => cli::networks(),
        "create" => cli::create(&args[1..]),
        "join" => cli::join(&args[1..]),
        "connect" => cli::set_network_enabled(&args[1..], true),
        "disconnect" => cli::set_network_enabled(&args[1..], false),
        "leave" => cli::leave(&args[1..]),
        "block" => cli::block_person(&args[1..], true),
        "unblock" => cli::block_person(&args[1..], false),
        "--help" | "-h" | "help" => {
            println!("{}", cli::USAGE);
            Ok(())
        }
        "check" => cli_check(false),
        "tune" => cli_check(true),
        "report" => backend::ready().map_err(|f| f.to_string()).map(|()| print!("{}", report::text(None))),
        "reset-radmin" => match args.get(1).map(String::as_str) {
            None => Err("reset-radmin makes a new identity: confirm with --new-identity".into()),
            Some("--new-identity") => cli_reset(&Request::ResetRadmin { keep_identity: false }),
            Some(other) => Err(format!("reset-radmin takes --new-identity, not {other}")),
        },
        "undo-reset" => cli_reset(&Request::UndoReset),
        "install-service" | "install-helper" => cli_service(true),
        "remove-service" | "remove-helper" => cli_service(false),
        "--version" => {
            println!("linmin-vpn {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        flag if flag.starts_with('-') => return None,
        other => Err(tr!(
            "unknown command: {other}; see linmin-vpn --help",
            "comando desconhecido: {other}; veja linmin-vpn --help",
            "comando desconocido: {other}; mira linmin-vpn --help",
            "неизвестная команда: {other}; см. linmin-vpn --help",
            "commande inconnue : {other} ; voir linmin-vpn --help",
            "unbekannter Befehl: {other}; siehe linmin-vpn --help"
        )),
    };
    Some(match result {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("linmin-vpn: {e}");
            1
        }
    })
}

/// Prints the health check; fails when something is broken, for scripts.
fn cli_check(fix: bool) -> Result<(), String> {
    let mut found = backend::check(&Request::CheckHealth);
    if fix {
        found = found.and_then(|found| backend::fix(&found));
    }
    let found = found.map_err(|f| backend::describe(&f))?;
    for line in health::lines(&found) {
        let mark = match line.verdict {
            Verdict::Good => "ok  ",
            Verdict::Note => "note",
            Verdict::Warning => "warn",
            Verdict::Bad => "BAD ",
        };
        println!("{mark}  {}", line.title);
        if !line.advice.is_empty() {
            println!("      {}", line.advice);
        }
    }
    let summary = health::summary(&found);
    if found.verdict() == Verdict::Bad {
        return Err(summary);
    }
    println!("{summary}");
    Ok(())
}

fn cli_service(install: bool) -> Result<(), String> {
    setup::set_service(install).map_err(|e| format!("{e:#}"))?;
    println!("linmin-vpn: network service {}", if install { "installed" } else { "removed" });
    Ok(())
}

/// Starts the VPN and stays until it is up, so scripts can rely on the result.
fn cli_reset(request: &Request) -> Result<(), String> {
    backend::ready().and_then(|()| backend::change_radmin(request)).map_err(|f| backend::describe(&f))
}

fn cli_up() -> Result<(), String> {
    let text = |f: Fault| f.to_string();
    backend::ready().map_err(text)?;
    backend::send(&Request::Start(setup::load().network)).map_err(text)?;
    let mut last = None;
    let mut reconnecting_since = None;
    loop {
        let snap = backend::fetch().map_err(text)?;
        match snap.phase {
            Phase::On if snap.reconnecting => {
                let since = reconnecting_since.get_or_insert_with(std::time::Instant::now);
                if since.elapsed() >= Duration::from_secs(60) {
                    return Err("timed out waiting for the VPN to reconnect".into());
                }
            }
            Phase::On => {
                return Ok(());
            }
            Phase::Failed(f) => return Err(f.to_string()),
            Phase::Off | Phase::Stopping => return Err("turned off while connecting".into()),
            Phase::Starting(step) if Some(step) != last => {
                eprintln!("{}", backend::describe_step(step));
                last = Some(step);
            }
            Phase::Starting(_) => {}
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

fn cli_down() -> Result<(), String> {
    if !linmin_ipc::is_running() {
        return Ok(());
    }
    let text = |f: Fault| f.to_string();
    backend::send(&Request::Stop).map_err(text)?;
    for _ in 0..60 {
        if matches!(backend::fetch().map_err(text)?.phase, Phase::Off | Phase::Failed(_)) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    Err("the VPN did not stop in time".into())
}

fn cli_status() -> Result<(), String> {
    // No supervisor means nothing is running: report that without starting one.
    let snap = if linmin_ipc::is_running() {
        backend::fetch().map_err(|f| f.to_string())?
    } else {
        Snapshot::default()
    };
    println!("{}", status_json(&snap));
    Ok(())
}

fn status_json(snap: &Snapshot) -> serde_json::Value {
    let (phase, detail) = match &snap.phase {
        Phase::Off => ("off", String::new()),
        Phase::Starting(step) => ("starting", backend::describe_step(*step)),
        Phase::On => ("on", String::new()),
        Phase::Stopping => ("stopping", String::new()),
        Phase::Failed(f) => ("failed", f.to_string()),
    };
    serde_json::json!({
        "phase": phase, "detail": detail, "reconnecting": snap.reconnecting, "ip": snap.ip,
        "firewall": snap.firewall, "blocked_ports": snap.blocked, "peers": snap.seen, "networks": snap.networks,
    })
}

fn init_window() -> AppWindow {
    let start = std::time::Instant::now();
    loop {
        // At login the process may start before WAYLAND_DISPLAY/DISPLAY reach
        // its environment. Look for the compositor's socket instead.
        if std::env::var_os("WAYLAND_DISPLAY").is_none() && std::env::var_os("DISPLAY").is_none()
            && let Ok(runtime) = std::env::var("XDG_RUNTIME_DIR")
                && let Ok(entries) = std::fs::read_dir(&runtime) {
                    for entry in entries.flatten() {
                        let name = entry.file_name();
                        let s = name.to_string_lossy();
                        if s.starts_with("wayland-") && !s.ends_with(".lock") {
                            unsafe {
                                std::env::set_var("WAYLAND_DISPLAY", s.as_ref());
                            }
                            break;
                        }
                    }
                }
        match AppWindow::new() {
            Ok(ui) => return ui,
            Err(_e) if start.elapsed() < std::time::Duration::from_secs(6) => {
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
            Err(e) => {
                eprintln!("linmin-vpn: could not open a window (no display?): {e}");
                std::process::exit(1);
            }
        }
    }
}

// Main -------------------------------------------------------------------------

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let tray_only = args.iter().any(|a| a == "--tray");
    let updated = args.iter().any(|a| a == UPDATED);
    if let Some(code) = run_command(&args) {
        std::process::exit(code);
    }
    let snapshot = std::env::var("LINMIN_SNAPSHOT").is_ok();

    // One instance: a second launch just shows the first one's window. The
    // lock decides who is first (no race between two launches at login); the
    // socket only carries the "show" request.
    let sock = socket_path();
    let _instance_lock = if snapshot {
        None
    } else {
        match instance_lock() {
            Some(f) => Some(f),
            None => {
                notify_running_instance(&sock, tray_only);
                return;
            }
        }
    };
    let listener = if snapshot { None } else { let _ = std::fs::remove_file(&sock); UnixListener::bind(&sock).ok() };

    if !snapshot {
        update::refresh_icon();
    }
    let ui = init_window();
    let network_queue = NetworkQueue::new(&ui);
    // Only works once the platform exists (AppWindow::new creates it).
    let _ = slint::set_xdg_app_id(std::env::var("LINMIN_APP_ID").unwrap_or_else(|_| "linmin-vpn".into()));
    i18n::apply(&setup::load().language);
    apply_theme(&ui);
    refresh_setup(&ui);
    if setup::load().autostart {
        let _ = setup::set_autostart(true);
    }
    ui.set_current_version(update::CURRENT_VERSION.into());
    if !snapshot {
        let upd_weak = ui.as_weak();
        std::thread::spawn(move || {
            if let Ok(Some(tag)) = update::check_for_update() {
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = upd_weak.upgrade() {
                        ui.set_update_available(true);
                        ui.set_available_version(tag.into());
                    }
                });
            }
        });
    }
    if std::env::var("LINMIN_TEST_UPDATE").is_ok() {
        ui.set_update_available(true);
        ui.set_available_version("v0.1.2".into());
    }
    if std::env::var("LINMIN_TEST_UPDATE_DIALOG").is_ok() {
        ui.set_update_available(true);
        ui.set_available_version("v0.1.2".into());
        ui.set_show_update_dialog(true);
    }
    // LINMIN_SNAPSHOT_LIVE=1 shows the supervisor's state in a snapshot too.
    if !snapshot || std::env::var("LINMIN_SNAPSHOT_LIVE").is_ok() {
        backend::start_polling();
    }

    // At login the bar that hosts the tray (StatusNotifierWatcher) may start
    // after us; without assume_sni_available the spawn fails and the app would
    // run trayless. With it, the icon shows up once the watcher appears.
    let tray = (!snapshot)
        .then(|| {
            ksni::blocking::TrayMethods::assume_sni_available(
                Tray { ui: ui.as_weak(), phase: Phase::Off, ip: String::new() },
                true,
            )
            // Flatpak does not let an app own the name the protocol asks for.
            .disable_dbus_name(setup::in_flatpak())
            .spawn()
            .ok()
        })
        .flatten();
    let has_tray = tray.is_some();
    ui.window().on_close_requested(move || {
        if !has_tray || !TRAY_ONLINE.load(Ordering::Relaxed) {
            leave_without_tray();
        }
        slint::CloseRequestResponse::HideWindow
    });

    if let Some(listener) = listener {
        let weak = ui.as_weak();
        std::thread::spawn(move || {
            for mut s in listener.incoming().flatten() {
                let mut msg = String::new();
                let _ = s.read_to_string(&mut msg);
                if msg == "show" {
                    let weak = weak.clone();
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(ui) = weak.upgrade() {
                            let _ = ui.window().show();
                        }
                    });
                }
            }
        });
    }

    // Callbacks ----------------------------------------------------------------
    {
        let weak = ui.as_weak();
        ui.on_toggle_vpn(move || {
            let ui = weak.unwrap();
            match backend::latest().map(|s| s.phase) {
                Some(Phase::On | Phase::Starting(_)) => {
                    if let Err(f) = backend::send(&Request::Stop) {
                        toast_error(&ui, backend::describe(&f));
                    }
                }
                Some(Phase::Stopping) => {}
                _ => start_vpn(&ui),
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_create_network(move |name, password, allow_without_password| {
            let ui = weak.unwrap();
            let fail = |msg: String| {
                ui.set_dialog_error(msg.into());
            };
            let name = name.trim().to_string();
            if name.is_empty() {
                return fail(tr!(
                    "Network name is required",
                    "Nome da rede é obrigatório",
                    "Falta el nombre de la red",
                    "Укажите имя сети",
                    "Le nom du réseau est obligatoire",
                    "Der Netzwerkname fehlt"
                ));
            }
            if !allow_without_password && password.chars().count() < 6 {
                return fail(tr!(
                    "Password must have at least 6 characters",
                    "A senha precisa ter pelo menos 6 caracteres",
                    "La contraseña debe tener al menos 6 caracteres",
                    "Пароль должен быть не короче 6 символов",
                    "Le mot de passe doit contenir au moins 6 caractères",
                    "Das Passwort muss mindestens 6 Zeichen haben"
                ));
            }
            if allow_without_password && !password.is_empty() && password.chars().count() < 6 {
                return fail(tr!(
                    "Password must have at least 6 characters",
                    "A senha precisa ter pelo menos 6 caracteres",
                    "La contraseña debe tener al menos 6 caracteres",
                    "Пароль должен быть не короче 6 символов",
                    "Le mot de passe doit contenir au moins 6 caractères",
                    "Das Passwort muss mindestens 6 Zeichen haben"
                ));
            }
            ui.set_dialog_error("".into());
            ui.set_dialog_busy(true);
            let password = password.to_string();
            let weak = weak.clone();
            std::thread::spawn(move || {
                let res = backend::send(&Request::CreateNetwork { name, password, allow_without_password });
                let _ = slint::invoke_from_event_loop(move || {
                    let Some(ui) = weak.upgrade() else { return };
                    if !ui.get_show_create_dialog() {
                        return;
                    }
                    ui.set_dialog_busy(false);
                    match res {
                        Ok(()) => {
                            ui.set_show_create_dialog(false);
                            ui.set_dialog_error("".into());
                        }
                        Err(e) => {
                            ui.set_dialog_error(backend::describe(&e).into());
                        }
                    }
                });
            });
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_join_network(move |name, password, public| {
            let ui = weak.unwrap();
            let fail = |msg: String| {
                ui.set_dialog_error(msg.into());
            };
            let name = name.trim().to_string();
            if name.is_empty() {
                return fail(tr!(
                    "Network name is required",
                    "Nome da rede é obrigatório",
                    "Falta el nombre de la red",
                    "Укажите имя сети",
                    "Le nom du réseau est obligatoire",
                    "Der Netzwerkname fehlt"
                ));
            }
            ui.set_dialog_error("".into());
            ui.set_dialog_busy(true);
            let password = password.to_string();
            let weak = weak.clone();
            std::thread::spawn(move || {
                let res = backend::send(&Request::JoinNetwork { name, password, public });
                let _ = slint::invoke_from_event_loop(move || {
                    let Some(ui) = weak.upgrade() else { return };
                    if !(if public { ui.get_show_public_dialog() } else { ui.get_show_join_dialog() }) {
                        return;
                    }
                    ui.set_dialog_busy(false);
                    match res {
                        Ok(()) => {
                            ui.set_show_join_dialog(false);
                            ui.set_show_public_dialog(false);
                            ui.set_show_public(false);
                            ui.set_dialog_error("".into());
                        }
                        Err(e) => {
                            ui.set_dialog_error(backend::describe(&e).into());
                        }
                    }
                });
            });
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_update_network(
            move |id, name, allow_without_password, block_new_members, new_password| {
                let ui = weak.unwrap();
                let fail = |msg: String| {
                    ui.set_dialog_error(msg.into());
                    false
                };
                let name = name.trim().to_string();
                if name.is_empty() {
                    return fail(tr!(
                        "Network name is required",
                        "Nome da rede é obrigatório",
                        "Falta el nombre de la red",
                        "Укажите имя сети",
                        "Le nom du réseau est obligatoire",
                        "Der Netzwerkname fehlt"
                    ));
                }
                let Ok(guid) = id.parse::<NetworkId>() else {
                    return fail(tr!(
                        "Invalid network id",
                        "ID de rede inválido",
                        "Id de red no válido",
                        "Недопустимый id сети",
                        "ID de réseau non valide",
                        "Ungültige Netzwerk-ID"
                    ));
                };
                if !new_password.is_empty() && new_password.chars().count() < 6 {
                    return fail(tr!(
                        "Password must have at least 6 characters",
                        "A senha precisa ter pelo menos 6 caracteres",
                        "La contraseña debe tener al menos 6 caracteres",
                        "Пароль должен быть не короче 6 символов",
                        "Le mot de passe doit contenir au moins 6 caractères",
                        "Das Passwort muss mindestens 6 Zeichen haben"
                    ));
                }
                let req = Request::UpdateNetwork {
                    id: guid,
                    name,
                    allow_without_password,
                    block_new_members,
                    new_password: (!new_password.is_empty()).then(|| new_password.to_string()),
                };
                match backend::send(&req) {
                    Ok(()) => {
                        setup::save_network_cache(&id, allow_without_password, block_new_members);
                        true
                    }
                    Err(f) => fail(backend::describe(&f)),
                }
            },
        );
    }
    {
        let weak = ui.as_weak();
        ui.on_approve_join(move |net_id, node_id| {
            let ui = weak.unwrap();
            let (Ok(id), Ok(node)) = (net_id.parse(), node_id.parse()) else { return };
            match backend::send(&Request::ApproveJoin { id, node }) {
                Ok(()) => toast(&ui, tr!(
                    "Approval sent",
                    "Aprovação enviada",
                    "Aprobación enviada",
                    "Разрешение отправлено",
                    "Approbation envoyée",
                    "Genehmigung gesendet"
                )),
                Err(f) => toast_error(&ui, backend::describe(&f)),
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_kick_member(move |net_id, node_id| {
            let (Ok(id), Ok(node)) = (net_id.parse(), node_id.parse()) else { return };
            request(&weak.unwrap(), Request::KickMember { id, node });
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_set_admin(move |net_id, node_id, admin| {
            let (Ok(id), Ok(node)) = (net_id.parse(), node_id.parse()) else { return };
            request(&weak.unwrap(), Request::SetAdmin { id, node, admin });
        });
    }
    {
        let weak = ui.as_weak();
        let queue = network_queue.clone();
        ui.on_block_peer(move |ip, on| {
            let Ok(ip) = ip.parse() else { return };
            queue.submit(&weak.unwrap(), move || block(ip, on));
        });
    }
    {
        let weak = ui.as_weak();
        let queue = network_queue.clone();
        ui.on_unblock_everyone(move || {
            queue.submit(&weak.unwrap(), || set_blocked(Vec::clear));
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_set_network_enabled(move |id, enabled| {
            let Ok(id) = id.parse() else { return };
            request(&weak.unwrap(), Request::SetNetworkEnabled { id, enabled });
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_search_public(move |filter| search_public(&weak.unwrap(), filter.trim().to_string()));
    }
    chat::connect(&ui);
    {
        let weak = ui.as_weak();
        ui.on_leave_network(move |id| {
            let Ok(id) = id.parse() else { return };
            if let Err(f) = backend::send(&Request::LeaveNetwork { id }) {
                toast_error(&weak.unwrap(), backend::describe(&f));
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_delete_network(move |id| {
            let Ok(id) = id.parse() else { return };
            if let Err(f) = backend::send(&Request::DeleteNetwork { id }) {
                toast_error(&weak.unwrap(), backend::describe(&f));
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_ping_peer(move |ip, name| {
            if let Ok(ip) = ip.parse() {
                run_pings(&weak.unwrap(), ip, name);
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_close_ping(move || {
            PINGS.fetch_add(1, Ordering::Relaxed);
            weak.unwrap().set_show_ping(false);
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_save_report(move || {
            let ui = weak.unwrap();
            if ui.get_checking() {
                return;
            }
            ui.set_checking(true);
            let weak = ui.as_weak();
            std::thread::spawn(move || {
                let last = FOUND.lock().unwrap().clone();
                let result = report::save(last);
                let _ = weak.upgrade_in_event_loop(move |ui| {
                    ui.set_checking(false);
                    match result {
                        Ok(path) => {
                            // To be read before it goes anywhere.
                            open_file(&path);
                            let path = path.display();
                            toast(&ui, tr!(
                                "Saved: {path}",
                                "Salvo: {path}",
                                "Guardado: {path}",
                                "Сохранено: {path}",
                                "Enregistré : {path}",
                                "Gespeichert: {path}"
                            ));
                        }
                        Err(e) => toast_error(&ui, tr!(
                            "Could not save the report: {e}",
                            "Não foi possível salvar o relatório: {e}",
                            "No se pudo guardar el informe: {e}",
                            "Не удалось сохранить отчёт: {e}",
                            "Impossible d'enregistrer le rapport : {e}",
                            "Der Bericht konnte nicht gespeichert werden: {e}"
                        )),
                    }
                });
            });
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_reset_radmin(move || {
            let done = tr!(
                "Done. Radmin is installed again on the next start.",
                "Pronto. O Radmin será reinstalado ao ligar.",
                "Listo. Radmin se instalará de nuevo en el próximo arranque.",
                "Готово. При следующем включении Radmin установится заново.",
                "C'est fait. Radmin sera réinstallé au prochain démarrage.",
                "Fertig. Radmin wird beim nächsten Start neu installiert."
            );
            change_radmin(&weak.unwrap(), Request::ResetRadmin { keep_identity: false }, done);
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_undo_reset(move || {
            let done = tr!(
                "The previous installation is back",
                "A instalação anterior voltou",
                "La instalación anterior ha vuelto",
                "Прежняя установка возвращена",
                "L'installation précédente est de retour",
                "Die vorherige Installation ist wieder da"
            );
            change_radmin(&weak.unwrap(), Request::UndoReset, done);
        });
    }
    {
        let weak = ui.as_weak();
        let queue = network_queue.clone();
        ui.on_set_blocked_ports(move |text| {
            let ui = weak.unwrap();
            let Some(ports) = parse_ports(&text) else {
                toast_error(&ui, tr!(
                    "Up to 64 port numbers, like 8080, 8096",
                    "Até 64 números de porta, como 8080, 8096",
                    "Hasta 64 números de puerto, como 8080, 8096",
                    "До 64 номеров портов, например 8080, 8096",
                    "Jusqu'à 64 numéros de port, comme 8080, 8096",
                    "Bis zu 64 Portnummern, etwa 8080, 8096"
                ));
                return false;
            };
            queue.submit(&ui, move || set_network_options(|options| {
                options.blocked_ports = ports;
                Ok(())
            }))
        });
    }
    {
        ui.on_quit_app(|| {
            QUITTING.store(true, Ordering::Relaxed);
            let _ = slint::quit_event_loop();
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_rename_self(move |name| {
            let ui = weak.unwrap();
            let fail = |msg: String| {
                ui.set_dialog_error(msg.into());
                false
            };
            let name = name.trim();
            if name.is_empty() {
                return fail(tr!(
                    "Name is required",
                    "O nome é obrigatório",
                    "Falta el nombre",
                    "Укажите имя",
                    "Le nom est obligatoire",
                    "Der Name fehlt"
                ));
            }
            match backend::send(&Request::Rename { alias: name.to_string() }) {
                Ok(()) => {
                    ui.set_self_alias(name.into());
                    true
                }
                Err(f) => fail(backend::describe(&f)),
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_copy(move |text| {
            let ui = weak.unwrap();
            if copy_text(&text) {
                toast(&ui, tr!(
                    "Copied {text}",
                    "{text} copiado",
                    "Copiado: {text}",
                    "Скопировано: {text}",
                    "Copié : {text}",
                    "Kopiert: {text}"
                ));
            } else {
                toast_error(&ui, tr!(
                    "Install wl-clipboard or xclip to copy",
                    "Instale wl-clipboard ou xclip para copiar",
                    "Instala wl-clipboard o xclip para copiar",
                    "Для копирования установите wl-clipboard или xclip",
                    "Installez wl-clipboard ou xclip pour copier",
                    "Installiere wl-clipboard oder xclip zum Kopieren"
                ));
            }
        });
    }
    for install in [true, false] {
        let weak = ui.as_weak();
        let cb = move || {
            let ui = weak.unwrap();
            ui.set_busy(true);
            let weak = ui.as_weak();
            std::thread::spawn(move || {
                let result = setup::set_service(install);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = weak.upgrade() {
                        ui.set_busy(false);
                        if let Err(e) = result {
                            service_error(&ui, &e);
                        }
                        refresh_setup(&ui);
                    }
                });
            });
        };
        if install {
            ui.on_install_service(cb);
        } else {
            ui.on_remove_service(cb);
        }
    }
    {
        let weak = ui.as_weak();
        ui.on_set_theme(move |i| {
            let _ = setup::update(|c| c.theme = if i == 1 { "wallust" } else { "default" }.into());
            apply_theme(&weak.unwrap());
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_set_language(move |i| {
            let language = i18n::CHOICES.get(i as usize).copied().unwrap_or("auto");
            if setup::update(|c| c.language = language.into()).is_ok() {
                i18n::apply(language);
            }
            refresh_setup(&weak.unwrap());
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_set_autostart(move |on| {
            if let Err(e) = setup::update(|c| c.autostart = on).and_then(|_| setup::set_autostart(on)) {
                toast_error(&weak.unwrap(), e.to_string());
            }
            refresh_setup(&weak.unwrap());
        });
    }
    for tune in [false, true] {
        let weak = ui.as_weak();
        let cb = move || run_check(&weak.unwrap(), tune);
        if tune {
            ui.on_tune(cb);
        } else {
            ui.on_check_health(cb);
        }
    }
    let set_network = |show: fn(&AppWindow, bool), change: fn(&mut linmin_ipc::Options, bool)| {
        let weak = ui.as_weak();
        let queue = network_queue.clone();
        move |on| {
            let ui = weak.unwrap();
            show(&ui, on);
            queue.submit(&ui, move || set_network_options(|options| {
                change(options, on);
                Ok(())
            }));
        }
    };
    ui.on_set_open_firewall(set_network(AppWindow::set_open_firewall, |o, on| o.firewall = on));
    ui.on_set_lan_broadcast(set_network(AppWindow::set_lan_broadcast, |o, on| o.lan_broadcast = on));
    {
        let weak = ui.as_weak();
        ui.on_set_notify_online(move |on| {
            let _ = setup::update(|c| c.notify_online = on);
            refresh_setup(&weak.unwrap());
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_set_connect_on_login(move |on| {
            let _ = setup::update(|c| c.connect_on_login = on);
            refresh_setup(&weak.unwrap());
        });
    }
    ui.on_open_log(|| {
        let Some(log) = backend::latest().map(|s| s.log).filter(|l| !l.is_empty()) else { return };
        open_file(log.as_ref());
    });
    {
        let weak = ui.as_weak();
        ui.on_check_for_updates(move || {
            let ui = weak.unwrap();
            toast(&ui, tr!(
                "Checking for updates…",
                "Verificando atualizações…",
                "Buscando actualizaciones…",
                "Проверка обновлений…",
                "Recherche de mises à jour…",
                "Suche nach Updates…"
            ));
            let weak = ui.as_weak();
            std::thread::spawn(move || {
                match update::check_for_update() {
                    Ok(Some(tag)) => {
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(ui) = weak.upgrade() {
                                ui.set_update_available(true);
                                ui.set_available_version(tag.into());
                                ui.set_show_update_dialog(true);
                            }
                        });
                    }
                    Ok(None) => {
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(ui) = weak.upgrade() {
                                toast(
                                    &ui,
                                    tr!(
                                        "You are on the latest version ({})",
                                        "Você está na versão mais recente ({})",
                                        "Tienes la última versión ({})",
                                        "У вас последняя версия ({})",
                                        "Vous avez la dernière version ({})",
                                        "Du hast die neueste Version ({})",
                                        update::CURRENT_VERSION
                                    ),
                                );
                            }
                        });
                    }
                    Err(e) => {
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(ui) = weak.upgrade() {
                                toast_error(
                                    &ui,
                                    tr!(
                                        "Could not check for updates: {e}",
                                        "Não foi possível verificar atualizações: {e}",
                                        "No se pudieron buscar actualizaciones: {e}",
                                        "Не удалось проверить обновления: {e}",
                                        "Impossible de rechercher les mises à jour : {e}",
                                        "Die Suche nach Updates ist fehlgeschlagen: {e}"
                                    ),
                                );
                            }
                        });
                    }
                }
            });
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_perform_update(move || {
            let ui = weak.unwrap();
            ui.set_updating(true);
            ui.set_update_progress(0.0);
            let weak = ui.as_weak();
            std::thread::spawn(move || {
                let w = weak.clone();
                let result = update::apply_update(move |progress| {
                    let w = w.clone();
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(ui) = w.upgrade() {
                            ui.set_update_progress(progress);
                        }
                    });
                });
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = weak.upgrade() {
                        ui.set_updating(false);
                        ui.set_show_update_dialog(false);
                        match result {
                            // The VPN stays as it is: it belongs to the supervisor.
                            Ok(_) => {
                                RESTARTING.store(true, Ordering::Relaxed);
                                let _ = slint::quit_event_loop();
                            }
                            Err(e) => {
                                toast_error(
                                    &ui,
                                    tr!(
                                        "Update failed: {e}",
                                        "Falha ao atualizar: {e}",
                                        "La actualización falló: {e}",
                                        "Обновление не удалось: {e}",
                                        "Échec de la mise à jour : {e}",
                                        "Update fehlgeschlagen: {e}"
                                    ),
                                );
                            }
                        }
                    }
                });
            });
        });
    }

    // Status polling -------------------------------------------------------------
    let networks_model: Rc<VecModel<NetInfo>> = Rc::new(VecModel::default());
    ui.set_networks(ModelRc::from(networks_model.clone()));
    // Networks the user collapsed, by id; kept across model rebuilds.
    let collapsed: Rc<RefCell<HashSet<SharedString>>> = Rc::default();
    {
        let networks_model = networks_model.clone();
        let collapsed = collapsed.clone();
        ui.on_toggle_network(move |id| {
            let mut set = collapsed.borrow_mut();
            let now = if set.remove(&id) { false } else { set.insert(id.clone()) };
            for i in 0..networks_model.row_count() {
                if let Some(mut row) = networks_model.row_data(i).filter(|r| r.id == id) {
                    row.collapsed = now;
                    networks_model.set_row_data(i, row);
                }
            }
        });
    }
    let timer = slint::Timer::default();
    {
        let weak = ui.as_weak();
        let mut last: Option<(Phase, String, bool)> = None;
        let mut last_palette = palette_mtime();
        let mut last_alias = String::new();
        let mut last_rows: Vec<NetInfo> = Vec::new();
        let mut last_unread = 0;
        let mut last_refusal: Option<Fault> = None;
        let mut unblocked_for = 0;
        let mut news = news::News::default();
        let mut tick = 0u32;
        timer.start(slint::TimerMode::Repeated, Duration::from_secs(1), move || {
            let Some(ui) = weak.upgrade() else { return };
            let snap = backend::latest();
            if QUITTING.load(Ordering::Relaxed)
                && snap.as_ref().is_none_or(|s| matches!(s.phase, Phase::Off | Phase::Failed(_)))
            {
                let _ = slint::quit_event_loop();
                return;
            }
            tick += 1;
            if tick.is_multiple_of(3) {
                let m = palette_mtime();
                if m != last_palette {
                    last_palette = m;
                    apply_theme(&ui);
                }
            }
            // Nothing known yet: the supervisor is still starting.
            let Some(snap) = snap else { return };
            ui.set_firewall_status(backend::describe_extra(&snap.firewall).into());
            let searches = match &snap.lan_broadcast {
                Some(Extra::Active(_)) => tr!("Active", "Ativo", "Activo", "Активно", "Actif", "Aktiv"),
                Some(extra) => backend::describe_extra(extra),
                None => String::new(),
            };
            ui.set_lan_broadcast_status(searches.into());
            let wanted = !ui.get_blocked_ports().is_empty();
            let blocked = backend::describe_blocked(&snap.blocked, wanted, snap.phase == Phase::On);
            // The user counts on this one: say it wherever they are.
            if matches!(snap.blocked, Extra::Failed(_)) && ui.get_blocked_status() != blocked {
                toast_error(&ui, tr!(
                    "Blocked ports: {blocked}",
                    "Portas bloqueadas: {blocked}",
                    "Puertos bloqueados: {blocked}",
                    "Закрытые порты: {blocked}",
                    "Ports bloqués : {blocked}",
                    "Blockierte Ports: {blocked}"
                ));
            }
            ui.set_blocked_status(blocked.into());
            if let Extra::Failed(f) = &snap.blocked_peers
                && last_refusal.as_ref() != Some(f)
            {
                let why = &f.message;
                toast_error(&ui, tr!(
                    "The block does not work: {why}",
                    "O bloqueio não funciona: {why}",
                    "El bloqueo no funciona: {why}",
                    "Блокировка не работает: {why}",
                    "Le blocage ne fonctionne pas : {why}",
                    "Die Blockierung funktioniert nicht: {why}"
                ));
            }
            last_refusal = if let Extra::Failed(f) = &snap.blocked_peers { Some(f.clone()) } else { None };
            ui.set_can_undo_reset(snap.can_undo_reset);
            if !snap.alias.is_empty() && snap.alias != last_alias {
                last_alias = snap.alias.clone();
                ui.set_self_alias(snap.alias.clone().into());
            }
            // Refreshed every tick so latency and membership changes show even
            // when the phase is steady.
            let people = BLOCKED.lock().unwrap().clone();
            // Silence is not success: a supervisor from before an update knows no such option.
            let silent = snap.phase == Phase::On && !people.is_empty() && snap.blocked_peers == Extra::Off;
            unblocked_for = if silent { unblocked_for + 1 } else { 0 };
            if unblocked_for == 10 {
                toast_error(&ui, tr!(
                    "Turn the VPN off and on to block people",
                    "Desligue e ligue a VPN para bloquear pessoas",
                    "Apaga y enciende la VPN para bloquear personas",
                    "Чтобы блокировать людей, выключите и снова включите VPN",
                    "Désactivez puis réactivez le VPN pour bloquer des personnes",
                    "Schalte das VPN aus und wieder ein, um Personen zu blockieren"
                ));
            }
            let mut rows = network_rows(&snap, &people);
            ui.set_blocked_people(names_of(&people, &snap).into());
            for row in &mut rows {
                row.collapsed = collapsed.borrow().contains(&row.id);
            }
            let visible = ui.window().is_visible();
            chat::WATCHED.store(visible, Ordering::Relaxed);
            let unread = rows.iter().map(|n| n.unread + n.peers.iter().map(|p| p.unread).sum::<i32>()).sum();
            if unread > last_unread && !visible {
                std::thread::spawn(|| notify::send(&tr!(
                    "New message in the chat",
                    "Nova mensagem na conversa",
                    "Nuevo mensaje en el chat",
                    "Новое сообщение в чате",
                    "Nouveau message dans la discussion",
                    "Neue Nachricht im Chat"
                )));
            }
            last_unread = unread;
            // Followed with the window open too, so that nothing old comes up later.
            for item in news.look(&snap, &people, std::time::Instant::now()) {
                if !visible && (ui.get_notify_online() || !matches!(item, news::Item::Online(_))) {
                    std::thread::spawn(move || notify::send(&item.text()));
                }
            }
            if !same_rows(&rows, &last_rows) {
                last_rows = rows.clone();
                networks_model.set_vec(rows);
            }
            let ip = snap.ip.map(|ip| ip.to_string()).unwrap_or_default();
            // The app says it in one way, whichever half of the VPN is being redone.
            let phase = if snap.reconnecting { Phase::Starting(Step::Connecting) } else { snap.phase };
            let now = (phase, ip, snap.reconnecting);
            if last.as_ref() == Some(&now) {
                return;
            }
            let (phase, ip, reconnecting) = &now;
            let (code, detail) = match phase {
                Phase::Off => (0, String::new()),
                Phase::Starting(_) if *reconnecting => {
                    (1, tr!(
                        "The connection dropped. Reconnecting…",
                        "A conexão caiu. Reconectando…",
                        "Se cortó la conexión. Reconectando…",
                        "Связь прервалась. Переподключение…",
                        "La connexion a été coupée. Reconnexion…",
                        "Die Verbindung ist abgebrochen. Wird wiederhergestellt…"
                    ))
                }
                Phase::Starting(step) => (1, backend::describe_step(*step)),
                Phase::On => (2, String::new()),
                Phase::Stopping => (3, String::new()),
                Phase::Failed(f) => (4, backend::describe(f)),
            };
            ui.set_phase(code);
            ui.set_phase_detail(detail.into());
            ui.set_ip(ip.into());
            if let Some(tray) = &tray {
                let (phase, ip, _) = now.clone();
                tray.update(move |t| {
                    t.phase = phase;
                    t.ip = ip;
                });
            }
            last = Some(now);
        });
    }

    let cfg = setup::load();
    // At login, give the session a moment before connecting: the network may
    // not be up yet, and a first authorization needs the desktop's dialog.
    let connect_timer = slint::Timer::default();
    // After an update the VPN stays the way the user left it.
    if cfg.connect_on_login && !snapshot && !updated {
        let weak = ui.as_weak();
        let delay = if tray_only { Duration::from_secs(5) } else { Duration::ZERO };
        connect_timer.start(slint::TimerMode::SingleShot, delay, move || {
            if let Some(ui) = weak.upgrade()
                && backend::latest().is_none_or(|s| matches!(s.phase, Phase::Off | Phase::Failed(_)))
            {
                start_vpn(&ui);
            }
        });
    }
    if !tray_only || !has_tray {
        let _ = ui.window().show();
    }
    if updated {
        let version = update::CURRENT_VERSION;
        toast(&ui, tr!(
            "Updated to {version}",
            "Atualizado para {version}",
            "Actualizado a {version}",
            "Обновлено до {version}",
            "Mis à jour vers {version}",
            "Auf {version} aktualisiert"
        ));
    }
    snapshot_mode(&ui);
    let _ = slint::run_event_loop_until_quit();
    if !snapshot {
        let _ = std::fs::remove_file(&sock);
    }
    if RESTARTING.load(Ordering::Relaxed) {
        let e = restart(!ui.window().is_visible());
        eprintln!("linmin-vpn: restart: {e:#}");
        notify::send(&tr!(
            "Updated. Open Linmin VPN again.",
            "Atualizado. Abra o Linmin VPN de novo.",
            "Actualizado. Abre Linmin VPN de nuevo.",
            "Обновлено. Откройте Linmin VPN снова.",
            "Mis à jour. Rouvrez Linmin VPN.",
            "Aktualisiert. Öffne Linmin VPN erneut."
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_keeps_native_membership_in_networks_and_preserves_legacy_peers() {
        let mut snap = Snapshot::default();
        let off = status_json(&snap);
        assert_eq!(off["peers"], serde_json::json!([]));
        assert!(off["networks"].is_null());

        let offline = linmin_ipc::Node { id: 11, alias: "Offline member".into(), ..Default::default() };
        let shared = linmin_ipc::Node { id: 12, online: true, ..Default::default() };
        snap.networks = Some(vec![
            linmin_ipc::Network { id: NetworkId([1; 16]), nodes: vec![offline, shared.clone()], ..Default::default() },
            linmin_ipc::Network { id: NetworkId([2; 16]), nodes: vec![shared], ..Default::default() },
        ]);
        let status = status_json(&snap);
        assert_eq!(status["peers"], serde_json::json!([]));
        assert_eq!(status["networks"][0]["nodes"][0]["id"], 11);
        assert_eq!(status["networks"][0]["nodes"][0]["online"], false);
        assert_eq!(status["networks"][0]["nodes"][1]["id"], 12);
        assert_eq!(status["networks"][1]["nodes"][0]["id"], 12);
    }

    #[test]
    fn network_worker_keeps_quick_changes_in_order_while_a_reply_waits() {
        let (finished, results) = mpsc::channel();
        let worker = network_worker(move |number, result| finished.send((number, result)).unwrap());
        let (started, wait_for_start) = mpsc::channel();
        let (resume, wait_for_resume) = mpsc::channel();
        let (applied, changes) = mpsc::channel();
        let first = applied.clone();
        worker.send((1, Box::new(move || {
            started.send(()).unwrap();
            wait_for_resume.recv_timeout(Duration::from_secs(3)).unwrap();
            first.send(true).unwrap();
            Err("delayed reply".into())
        }))).unwrap();
        wait_for_start.recv_timeout(Duration::from_secs(3)).unwrap();
        for (number, on) in [(2, false), (3, true)] {
            let applied = applied.clone();
            worker.send((number, Box::new(move || {
                applied.send(on).unwrap();
                Ok(())
            }))).unwrap();
        }
        assert!(matches!(results.try_recv(), Err(mpsc::TryRecvError::Empty)));
        // The last UI sender can go away while the worker is still waiting.
        drop(worker);
        resume.send(()).unwrap();
        for (number, on) in [(1, true), (2, false), (3, true)] {
            let result = results.recv_timeout(Duration::from_secs(3)).unwrap();
            assert_eq!(result.0, number);
            assert_eq!(result.1.is_err(), number == 1);
            assert_eq!(changes.recv_timeout(Duration::from_secs(3)).unwrap(), on);
        }
        assert!(matches!(results.recv_timeout(Duration::from_secs(3)), Err(mpsc::RecvTimeoutError::Disconnected)));
    }

    #[test]
    fn ports_as_people_write_them() {
        assert_eq!(parse_ports("8096, 8080 8080;22"), Some(vec![22, 8080, 8096]));
        assert_eq!(parse_ports(" "), Some(vec![]));
        for bad in ["0", "70000", "80-90", "http"] {
            assert_eq!(parse_ports(bad), None, "{bad}");
        }
        assert_eq!(parse_ports(&port_list(&(1..=65).collect::<Vec<_>>())), None);
    }
}
