//! The networks from a terminal or a script, for machines without a window.

use std::fmt::Write as _;
use std::io::{BufRead, IsTerminal, Write};
use std::net::Ipv4Addr;
use std::time::Duration;

use linmin_ipc::{Channel, Extra, Fault, FaultCode, Network, Node, Phase, Request, Snapshot, Verdict};

use crate::{backend, health, i18n, portcheck, report, setup, tr};

type Result<T = ()> = std::result::Result<T, String>;

const USAGE: &str = "
  up | down                      turn the VPN on or off, and wait for it
  status [--json]                show the VPN state, address and networks
  routes plan PEER exit|CIDR…    experimental Linux preview only, no changes
  hosts [status|preview]         preview local peer names and inspect helper state
  hosts on [SUFFIX] | off        manage Linux peer names under .internal
  broadcast [status|all]         inspect saved targets or broadcast to all peers
  broadcast include|exclude RID… select outgoing broadcast peers
  server status | official       inspect or restore the official server
  server set IPV4 PORT MODULUS   use a custom server on next start (VPN off)
  networks [--ids]               list networks and members, optionally with network IDs
  create NAME [--no-password]    create a network
  join NAME [--public]           join a network
  connect NAME                   reconnect a joined network
  disconnect NAME                disconnect a network and keep its membership
  leave NAME                     leave a network
  block PERSON | unblock PERSON  by name or address: nothing of theirs gets here
  port PERSON PORT [--udp]       test if a peer's TCP or UDP port responds
  check | tune                   check the connection | and fix what can be fixed
  report                         a report without personal data, for bug reports
  reset-radmin --new-identity    new identity | undo-reset goes back
  install-service | remove-service
  --version | --help

For scripts, use status --json and read networks[].nodes for native membership.
The legacy peers field is a kernel-observed fallback and is empty on the native backend.

create and join read the password from the terminal, or from standard input:
  printf '%s' \"$PASSWORD\" | linmin-vpn join \"Friday LAN\"";

pub fn print_help() {
    #[cfg(feature = "desktop")]
    println!("linmin-vpn [--tray]              open the window, or only the tray icon");
    #[cfg(not(feature = "desktop"))]
    println!("linmin-vpn COMMAND");
    println!("{USAGE}");
}

/// The commands of [`USAGE`].
pub fn run(args: &[String]) -> Option<i32> {
    let command = args.first()?;
    i18n::apply_text(&setup::load().language);
    let result = match command.as_str() {
        "up" => cli_up(),
        "down" => cli_down(),
        "status" => cli_status(&args[1..]),
        "routes" => routes(&args[1..]),
        "hosts" => hosts(&args[1..]),
        "broadcast" => broadcast(&args[1..]),
        "server" => server(&args[1..]),
        "networks" => networks(&args[1..]),
        "create" => create(&args[1..]),
        "join" => join(&args[1..]),
        "connect" => set_network_enabled(&args[1..], true),
        "disconnect" => set_network_enabled(&args[1..], false),
        "leave" => leave(&args[1..]),
        "block" => block_person(&args[1..], true),
        "unblock" => block_person(&args[1..], false),
        "port" => check_port(&args[1..]),
        "--help" | "-h" | "help" => {
            print_help();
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
        flag if cfg!(feature = "desktop") && flag.starts_with('-') => return None,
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

fn routes(args: &[String]) -> Result {
    let [action, peer, destinations @ ..] = args else {
        return Err("routes plan PEER exit | CIDR… (experimental preview only)".into());
    };
    if action != "plan" || destinations.is_empty() {
        return Err("only routes plan PEER exit | CIDR… is supported".into());
    }
    let snap = backend::fetch().map_err(|e| e.to_string())?;
    let ranges: Vec<_> = destinations.iter().map(String::as_str).collect();
    let plan = crate::routes::preview(&snap, peer, &ranges).map_err(|e| e.to_string())?;
    println!("{}", serde_json::json!({"experimental": true, "applied": false, "plan": plan}));
    Ok(())
}

fn hosts(args: &[String]) -> Result {
    let mut hosts = setup::load().network.hosts;
    let change = match args {
        [] => None,
        [cmd] if cmd == "status" || cmd == "preview" => None,
        [cmd] if cmd == "off" => Some(false),
        [cmd] if cmd == "on" => Some(true),
        [cmd, suffix] if cmd == "on" => {
            hosts.suffix = suffix.to_ascii_lowercase();
            Some(true)
        }
        _ => return Err("hosts status | preview | on [SUFFIX] | off".into()),
    };
    if let Some(enabled) = change {
        hosts.enabled = enabled;
        hosts.validate().map_err(|e| e.to_string())?;
        backend::set_network_options(|options| {
            options.hosts = hosts.clone();
            Ok(())
        })?;
    }
    let snap = if linmin_ipc::is_running() { backend::fetch().map_err(|e| e.to_string())? } else { Snapshot::default() };
    println!("{} {} · {:?}", if hosts.enabled { "enabled" } else { "disabled" }, hosts.suffix, snap.hosts);
    for (name, ip) in hosts.preview(snap.networks.as_deref().unwrap_or_default(), snap.rid) {
        println!("{ip}  {name}");
    }
    if let Extra::Failed(fault) = snap.hosts {
        return Err(fault.to_string());
    }
    Ok(())
}

fn broadcast(args: &[String]) -> Result {
    use linmin_ipc::BroadcastPeers;
    let choice = match args {
        [] => None,
        [cmd] if cmd == "status" => None,
        [cmd] if cmd == "all" => Some(BroadcastPeers::All),
        [cmd, rest @ ..] if cmd == "include" || cmd == "exclude" => {
            let ids = rest.iter().map(|s| s.parse::<u64>()).collect::<std::result::Result<_, _>>()
                .map_err(|_| "expected numeric RIDs")?;
            Some(if cmd == "include" { BroadcastPeers::Include(ids) } else { BroadcastPeers::Exclude(ids) })
        }
        _ => return Err("broadcast status | all | include RID… | exclude RID…".into()),
    };
    if let Some(choice) = choice {
        choice.validate(if linmin_ipc::is_running() { backend::fetch().ok().and_then(|s| s.rid) } else { None })
            .map_err(|e| e.to_string())?;
        backend::set_network_options(|options| {
            options.broadcast_peers = choice;
            Ok(())
        })?;
    }
    println!("{}", serde_json::to_string(&setup::load().network.broadcast_peers).map_err(|e| e.to_string())?);
    Ok(())
}

fn server(args: &[String]) -> Result {
    let change = match args {
        [cmd] if cmd == "status" => None,
        [cmd] if cmd == "official" => Some(Request::SetServer(None)),
        [cmd, host, port, file] if cmd == "set" => Some(Request::SetServer(Some(linmin_ipc::CustomServer {
            host: host.parse().map_err(|_| "expected an IPv4 address")?,
            port: port.parse().map_err(|_| "expected a port from 1 to 65535")?,
            modulus: std::path::absolute(file).map_err(|e| e.to_string())?,
        }))),
        _ => return Err("server status | set IPV4 PORT MODULUS | official".into()),
    };
    backend::ready().map_err(|e| e.to_string())?;
    if let Some(req) = change {
        backend::send(&req).map_err(|e| e.to_string())?;
    }
    let server = backend::fetch().map_err(|e| e.to_string())?.server.ok_or("server settings unavailable")?;
    println!("{} {}", if server.custom { "custom" } else { "official" }, server.endpoint);
    Ok(())
}

/// Prints the health check; fails when something is broken, for scripts.
fn cli_check(fix: bool) -> Result {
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

fn cli_service(install: bool) -> Result {
    setup::set_service(install).map_err(|e| format!("{e:#}"))?;
    println!("linmin-vpn: network service {}", if install { "installed" } else { "removed" });
    Ok(())
}

fn cli_reset(request: &Request) -> Result {
    backend::ready().and_then(|()| backend::change_radmin(request)).map_err(|f| backend::describe(&f))
}

/// Starts the VPN and stays until it is up, so scripts can rely on the result.
fn cli_up() -> Result {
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
                if let Some(ip) = snap.ip {
                    println!("{}", tr!("VPN address: {ip}", "Endereço VPN: {ip}", "Dirección VPN: {ip}", "Адрес VPN: {ip}", "Adresse VPN : {ip}", "VPN-Adresse: {ip}"));
                }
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

fn cli_down() -> Result {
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

fn cli_status(args: &[String]) -> Result {
    let json = match args {
        [] => false,
        [arg] if arg == "--json" => true,
        [arg] if arg == "--help" || arg == "-h" => {
            println!("linmin-vpn status [--json]");
            return Ok(());
        }
        _ => return Err("usage: linmin-vpn status [--json]".into()),
    };
    // No supervisor means nothing is running: report that without starting one.
    let snap = if linmin_ipc::is_running() {
        backend::fetch().map_err(|f| f.to_string())?
    } else {
        Snapshot::default()
    };
    if json {
        println!("{}", status_json(&snap));
    } else {
        print!("{}", status_text(&snap, &setup::load().network.blocked_peers));
    }
    Ok(())
}

fn status_text(snap: &Snapshot, blocked: &[Ipv4Addr]) -> String {
    let (state, detail) = match &snap.phase {
        Phase::Off => (tr!("Off", "Desligada", "Apagada", "Выключена", "Désactivé", "Ausgeschaltet"), None),
        Phase::Starting(step) => (
            tr!("Connecting", "Conectando", "Conectando", "Подключение", "Connexion", "Verbindungsaufbau"),
            Some(backend::describe_step(*step)),
        ),
        Phase::On if snap.reconnecting => (
            tr!("Reconnecting", "Reconectando", "Reconectando", "Переподключение", "Reconnexion", "Erneuter Verbindungsaufbau"),
            None,
        ),
        Phase::On => (tr!("Connected", "Conectada", "Conectada", "Подключена", "Connecté", "Verbunden"), None),
        Phase::Stopping => (
            tr!("Disconnecting", "Desconectando", "Desconectando", "Отключение", "Déconnexion", "Verbindung wird getrennt"),
            None,
        ),
        Phase::Failed(fault) => (
            tr!("Failed", "Falhou", "Error", "Ошибка", "Échec", "Fehlgeschlagen"),
            Some(fault.to_string()),
        ),
    };

    let mut out = String::new();
    let mut field = |label: &str, value: &str| {
        writeln!(out, "{label:<15} {}", terminal_text(value)).unwrap();
    };
    field("VPN", &state);
    if let Some(detail) = detail.filter(|s| !s.is_empty()) {
        field(&tr!("Details", "Detalhes", "Detalles", "Подробности", "Détails", "Details"), &detail);
    }
    if !snap.alias.is_empty() {
        field(&tr!("Device", "Dispositivo", "Dispositivo", "Устройство", "Appareil", "Gerät"), &snap.alias);
    }
    if let Some(ip) = snap.ip {
        field(&tr!("VPN address", "Endereço VPN", "Dirección VPN", "Адрес VPN", "Adresse VPN", "VPN-Adresse"), &ip.to_string());
    }
    if snap.phase == Phase::On || snap.firewall != Extra::Off {
        let label = tr!("Firewall", "Firewall", "Cortafuegos", "Межсетевой экран", "Pare-feu", "Firewall");
        let value = if snap.firewall == Extra::Off {
            tr!("Off", "Desligado", "Apagado", "Выключен", "Désactivé", "Ausgeschaltet")
        } else {
            backend::describe_extra(&snap.firewall)
        };
        field(&label, &value);
    }
    if snap.blocked != Extra::Off {
        let label = tr!("Blocked ports", "Portas fechadas", "Puertos cerrados", "Закрытые порты", "Ports fermés", "Gesperrte Ports");
        let value = if snap.blocked == Extra::Working {
            backend::describe_extra(&snap.blocked)
        } else {
            backend::describe_blocked(&snap.blocked, false, false)
        };
        field(&label, &value);
    }

    let networks = tr!("Networks", "Redes", "Redes", "Сети", "Réseaux", "Netzwerke");
    match snap.networks.as_deref() {
        Some([]) => field(&networks, &tr!("None", "Nenhuma", "Ninguna", "Нет", "Aucun", "Keine")),
        None if snap.phase == Phase::On => field(&networks, &tr!(
            "Membership unavailable", "Participação indisponível", "Membresía no disponible",
            "Список недоступен", "Liste indisponible", "Mitgliedschaften nicht verfügbar"
        )),
        Some(joined) => {
            let counts = tr!("online/total", "online/total", "en línea/total", "в сети/всего", "en ligne/total", "online/gesamt");
            writeln!(out, "\n{networks} ({counts})").unwrap();
            for network in joined {
                writeln!(out, "  {}", terminal_text(&heading(network))).unwrap();
                for node in &network.nodes {
                    let is_blocked = node.ip.is_some_and(|ip| blocked.contains(&ip));
                    writeln!(out, "    {}", terminal_text(&line(node, is_blocked))).unwrap();
                }
            }
        }
        None => {}
    }
    if !snap.seen.is_empty() {
        let peers = tr!("Observed peers", "Pares observados", "Pares observados", "Обнаруженные узлы", "Pairs détectés", "Erkannte Peers");
        writeln!(out, "\n{peers}").unwrap();
        for ip in &snap.seen {
            writeln!(out, "  {ip}").unwrap();
        }
    }
    out
}

// Device and network names and error details can contain terminal control characters.
fn terminal_text(text: &str) -> String {
    text.chars().map(|ch| if ch.is_control() { '�' } else { ch }).collect()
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
        "hosts": snap.hosts,
        "firewall": snap.firewall, "blocked_ports": snap.blocked, "peers": snap.seen, "networks": snap.networks,
        "rid": snap.rid, "sent_bytes": snap.sent_bytes, "received_bytes": snap.received_bytes,
        "sent_frames": snap.sent_frames, "received_frames": snap.received_frames, "dropped": snap.dropped,
        "broadcast_peers": snap.broadcast_peers,
        "elapsed_secs": snap.elapsed_secs, "latency_ms": snap.latency_ms, "restricted_traffic": snap.restricted_traffic,
        "retry_queued": snap.retry_queued, "retry_active": snap.retry_active, "force_relay": snap.force_relay,
        "server": snap.server,
        "interface_ready": snap.interface_ready, "interface_error": snap.interface_error,
    })
}

pub fn networks(args: &[String]) -> Result {
    let show_ids = match args {
        [] => false,
        [arg] if arg == "--ids" => true,
        [arg] if arg == "--help" || arg == "-h" => {
            println!("linmin-vpn networks [--ids]");
            return Ok(());
        }
        _ => return Err("usage: linmin-vpn networks [--ids]".into()),
    };
    let snap = connected()?;
    let blocked = setup::load().network.blocked_peers;
    for network in snap.networks.iter().flatten() {
        let heading = heading(network);
        if show_ids {
            println!("{heading}  [{}]", network.id);
        } else {
            println!("{heading}");
        }
        for node in &network.nodes {
            println!("  {}", line(node, node.ip.is_some_and(|ip| blocked.contains(&ip))));
        }
    }
    Ok(())
}

fn heading(n: &Network) -> String {
    let online = n.nodes.iter().filter(|x| x.online).count();
    let mut out = format!("{}  {online}/{}", n.name, n.nodes.len());
    for (is, word) in [
        (n.admin, tr!("admin", "admin", "admin.", "админ", "admin", "Admin")),
        (n.disabled, tr!("disabled", "desativada", "desactivada", "отключена", "désactivé", "deaktiviert")),
    ] {
        if is {
            out += &format!("  {word}");
        }
    }
    out
}

fn line(n: &Node, blocked: bool) -> String {
    let ip = n.ip.map(|ip| ip.to_string()).unwrap_or_default();
    let mut facts = Vec::new();
    if n.applicant {
        facts.push(tr!(
            "asks to join",
            "pede para entrar",
            "pide unirse",
            "просит принять в сеть",
            "demande à rejoindre",
            "möchte beitreten"
        ));
    }
    if n.admin {
        facts.push(tr!("admin", "admin", "admin.", "админ", "admin", "Admin"));
    }
    if blocked {
        facts.push(tr!("blocked", "bloqueado", "bloqueado", "заблокирован", "bloqué", "blockiert"));
    }
    match n.channel {
        Some(Channel::Direct) => facts.push(tr!("direct", "direto", "directo", "напрямую", "direct", "direkt")),
        Some(Channel::Relay) => facts.push(tr!(
            "through Radmin's servers",
            "pelos servidores do Radmin",
            "por los servidores de Radmin",
            "через серверы Radmin",
            "par les serveurs de Radmin",
            "über die Radmin-Server"
        )),
        None => {}
    }
    if let Some(ms) = n.rtt_ms.filter(|_| n.online) {
        facts.push(format!("{ms} ms"));
    }
    let mark = if n.online { '+' } else { '-' };
    format!("{mark} {:<20} {ip:<15}  {}", n.alias, facts.join(", ")).trim_end().to_string()
}

pub fn create(args: &[String]) -> Result {
    let (name, open) = name_and_flag(args, "--no-password")?;
    connected()?;
    let password = if open { String::new() } else { password()? };
    if !open && password.chars().count() < 6 {
        return Err(tr!(
            "Password must have at least 6 characters",
            "A senha precisa ter pelo menos 6 caracteres",
            "La contraseña debe tener al menos 6 caracteres",
            "Пароль должен быть не короче 6 символов",
            "Le mot de passe doit contenir au moins 6 caractères",
            "Das Passwort muss mindestens 6 Zeichen haben"
        ));
    }
    send(&Request::CreateNetwork { name, password, allow_without_password: open })
}

pub fn join(args: &[String]) -> Result {
    let (name, public) = name_and_flag(args, "--public")?;
    connected()?;
    let password = if public { String::new() } else { password()? };
    send(&Request::JoinNetwork { name, password, public })
}

pub fn leave(args: &[String]) -> Result {
    let (name, _) = name_and_flag(args, "")?;
    let snap = connected()?;
    let network = find_network(&snap, &name)?;
    if network.last_admin {
        return Err(tr!(
            "you are its last administrator: make somebody else one first, or delete it in the window",
            "você é o último administrador: torne outra pessoa administradora antes, ou exclua a rede na janela",
            "eres su último administrador: nombra antes a otra persona, o elimina la red en la ventana",
            "вы её последний администратор: сначала назначьте другого или удалите сеть в окне",
            "vous en êtes le dernier administrateur : nommez d'abord quelqu'un d'autre, ou supprimez le réseau dans la fenêtre",
            "du bist der letzte Administrator: Ernenne zuerst jemand anderen oder lösche das Netzwerk im Fenster"
        ));
    }
    send(&Request::LeaveNetwork { id: network.id })
}

pub fn set_network_enabled(args: &[String], enabled: bool) -> Result {
    let (name, _) = name_and_flag(args, "")?;
    let snap = connected()?;
    let id = find_network(&snap, &name)?.id;
    send(&Request::SetNetworkEnabled { id, enabled })
}

fn find_network<'a>(snap: &'a Snapshot, name: &str) -> Result<&'a Network> {
    pick(name, snap.networks.iter().flatten().collect(), |n| (n.name.clone(), n.id.to_string()))
}

/// Works with the VPN off too, when it gets an address.
pub fn block_person(args: &[String], on: bool) -> Result {
    let (who, _) = name_and_flag(args, "")?;
    let ip = resolve_peer_ip(&who)?;
    backend::block(ip, on)
}

pub fn check_port(args: &[String]) -> Result {
    let mut udp = false;
    let mut positional = Vec::new();
    for arg in args {
        match arg.as_str() {
            "--udp" => udp = true,
            "--tcp" => udp = false,
            other if other.starts_with('-') => {
                return Err(format!("unknown flag: {other}; expected --tcp or --udp"));
            }
            other => positional.push(other),
        }
    }
    if positional.len() != 2 {
        return Err("usage: linmin-vpn port PERSON PORT [--udp]".into());
    }
    let ip = resolve_peer_ip(positional[0])?;
    let port = portcheck::parse_port(positional[1])?;
    let res = portcheck::check(ip, port, udp, portcheck::DEFAULT_TIMEOUT);
    println!("{} — {}", res.endpoint(), res.message());
    match res.state {
        portcheck::PortState::Open => Ok(()),
        _ => Err(res.message()),
    }
}

fn resolve_peer_ip(who: &str) -> Result<Ipv4Addr> {
    match who.parse::<Ipv4Addr>() {
        Ok(ip) if ip.octets()[0] == 26 => Ok(ip),
        Ok(_) => Err(tr!(
            "{who} is not a Radmin address",
            "{who} não é um endereço do Radmin",
            "{who} no es una dirección de Radmin",
            "{who} — не адрес Radmin",
            "{who} n'est pas une adresse Radmin",
            "{who} ist keine Radmin-Adresse"
        )),
        Err(_) => {
            let snap = connected()?;
            let mut people: Vec<&Node> = snap.networks.iter().flatten().flat_map(|n| &n.nodes).filter(|n| n.ip != snap.ip).collect();
            people.sort_by_key(|n| n.id);
            people.dedup_by_key(|n| n.id);
            let node = pick(who, people, |n| (n.alias.clone(), n.id.to_string()))?;
            node.ip.ok_or_else(|| tr!(
                "{who} has no address yet",
                "{who} ainda não tem endereço",
                "{who} aún no tiene dirección",
                "у {who} ещё нет адреса",
                "{who} n'a pas encore d'adresse",
                "{who} hat noch keine Adresse"
            ))
        }
    }
}

/// The only one with that name, if need be whatever the case, or with that id.
fn pick<T>(wanted: &str, from: Vec<T>, names: impl Fn(&T) -> (String, String)) -> Result<T> {
    let (exact, others): (Vec<T>, Vec<T>) = from.into_iter().partition(|x| {
        let (name, id) = names(x);
        name == wanted || id == wanted
    });
    let mut found = if exact.is_empty() {
        others.into_iter().filter(|x| names(x).0.to_lowercase() == wanted.to_lowercase()).collect()
    } else {
        exact
    };
    match found.len() {
        0 => Err(tr!(
            "nothing here is called {wanted}",
            "nada aqui se chama {wanted}",
            "aquí nada se llama {wanted}",
            "здесь нет ничего с именем {wanted}",
            "rien ici ne s'appelle {wanted}",
            "hier heißt nichts {wanted}"
        )),
        1 => Ok(found.remove(0)),
        _ => {
            let ids = found.iter().map(|x| names(x).1).collect::<Vec<_>>().join(", ");
            Err(tr!(
                "more than one is called {wanted}; use its id: {ids}",
                "há mais de um com o nome {wanted}; use o id: {ids}",
                "hay más de uno con el nombre {wanted}; usa su id: {ids}",
                "имя {wanted} встречается несколько раз, укажите id: {ids}",
                "plusieurs portent le nom {wanted} ; utilisez l'id : {ids}",
                "{wanted} gibt es mehrfach; verwende die ID: {ids}"
            ))
        }
    }
}

/// One name, and maybe that flag.
fn name_and_flag(args: &[String], flag: &str) -> Result<(String, bool)> {
    let (flags, names): (Vec<&String>, Vec<&String>) = args.iter().partition(|a| a.starts_with("--"));
    if let Some(other) = flags.iter().find(|f| f.as_str() != flag) {
        return Err(tr!(
            "unknown option: {other}",
            "opção desconhecida: {other}",
            "opción desconocida: {other}",
            "неизвестный параметр: {other}",
            "option inconnue : {other}",
            "unbekannte Option: {other}"
        ));
    }
    match names[..] {
        [name] if !name.trim().is_empty() => Ok((name.trim().to_string(), !flags.is_empty())),
        _ => Err(tr!(
            "one name is needed, in quotes if it has spaces",
            "é preciso um nome, entre aspas se tiver espaços",
            "hace falta un nombre, entre comillas si tiene espacios",
            "нужно одно имя, в кавычках, если в нём есть пробелы",
            "il faut un seul nom, entre guillemets s'il contient des espaces",
            "genau ein Name ist nötig, in Anführungszeichen, wenn er Leerzeichen enthält"
        )),
    }
}

/// Never an argument: every user of the machine can see those.
fn password() -> Result<String> {
    let stdin = std::io::stdin();
    let terminal = stdin.is_terminal();
    if terminal {
        eprint!("{}", tr!("Password: ", "Senha: ", "Contraseña: ", "Пароль: ", "Mot de passe : ", "Passwort: "));
        let _ = std::io::stderr().flush();
    }
    let mut line = String::new();
    let read = {
        let _quiet = terminal.then(NoEcho::start);
        stdin.lock().read_line(&mut line)
    };
    if terminal {
        eprintln!();
    }
    read.map_err(|e| e.to_string())?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

/// What is typed stays off the screen while this exists.
struct NoEcho(Option<libc::termios>);

impl NoEcho {
    fn start() -> Self {
        // SAFETY: a termios for the kernel to fill in, for our own terminal.
        unsafe {
            let mut now: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(0, &mut now) != 0 {
                return Self(None);
            }
            let quiet = libc::termios { c_lflag: now.c_lflag & !libc::ECHO, ..now };
            libc::tcsetattr(0, libc::TCSAFLUSH, &quiet);
            Self(Some(now))
        }
    }
}

impl Drop for NoEcho {
    fn drop(&mut self) {
        if let Some(before) = &self.0 {
            // SAFETY: as it was.
            unsafe { libc::tcsetattr(0, libc::TCSAFLUSH, before) };
        }
    }
}

/// The state once the networks are known, which takes a moment after `up`.
fn connected() -> Result<Snapshot> {
    let text = |f: Fault| backend::describe(&f);
    let off = || Err(tr!(
        "The VPN is off. Run `linmin-vpn up` first.",
        "A VPN está desligada. Rode `linmin-vpn up` primeiro.",
        "La VPN está apagada. Ejecuta `linmin-vpn up` primero.",
        "VPN выключена. Сначала выполните `linmin-vpn up`.",
        "Le VPN est désactivé. Exécutez d’abord `linmin-vpn up`.",
        "Das VPN ist ausgeschaltet. Führe zuerst `linmin-vpn up` aus."
    ));
    if !linmin_ipc::is_running() {
        return off();
    }
    for _ in 0..40 {
        let snap = backend::fetch().map_err(text)?;
        if snap.phase != Phase::On {
            return off();
        }
        if snap.networks.is_some() && !snap.alias.is_empty() {
            return Ok(snap);
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    Err(text(Fault::new(FaultCode::Timeout, "")))
}

fn send(request: &Request) -> Result {
    backend::send(request).map_err(|f| backend::describe(&f))
}

#[cfg(test)]
mod tests {
    use super::*;
    use linmin_ipc::NetworkId;

    #[test]
    fn status_shows_reconnecting_and_sanitizes_peer_names() {
        let snap = Snapshot {
            phase: Phase::On,
            reconnecting: true,
            ip: Some([26, 0, 0, 1].into()),
            firewall: Extra::Active("nftables".into()),
            blocked: Extra::Active("22".into()),
            networks: Some(vec![Network {
                name: "Home LAN".into(),
                nodes: vec![Node { alias: "\x1b[2JGuest".into(), online: true, ..Default::default() }],
                ..Default::default()
            }]),
            ..Default::default()
        };
        let text = status_text(&snap, &[]);
        assert!(text.contains("VPN             Reconnecting\n"));
        assert!(text.contains("VPN address     26.0.0.1\n"));
        assert!(text.contains("Firewall        Open: nftables\n"));
        assert!(text.contains("Blocked ports   Closed: 22\n"));
        assert!(text.contains("  Home LAN  1/1\n    + �[2JGuest\n"));
        assert!(!text.contains('\x1b'));
    }

    #[test]
    fn status_keeps_native_membership_in_networks_and_preserves_legacy_peers() {
        let mut snap = Snapshot::default();
        let off = status_json(&snap);
        assert_eq!(off["peers"], serde_json::json!([]));
        assert!(off["networks"].is_null());

        let offline = linmin_ipc::Node { id: 11, alias: "Offline member".into(), ..Default::default() };
        snap.sent_bytes = u64::MAX;
        let shared = linmin_ipc::Node {
            id: 12, online: true, state: Some(linmin_ipc::PeerState::Connected),
            transport: Some(linmin_ipc::Transport::DirectTcp), channel: Some(Channel::Direct),
            endpoint: Some(([192, 0, 2, 1], 443).into()), ..Default::default()
        };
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
        assert_eq!(status["sent_bytes"], u64::MAX);
        let node = &status["networks"][0]["nodes"][1];
        assert_eq!(node["state"], "connected");
        assert_eq!(node["transport"], "direct_tcp");
        assert_eq!(node["endpoint"], "192.0.2.1:443");
    }


    fn args(words: &[&str]) -> Vec<String> {
        words.iter().map(|w| w.to_string()).collect()
    }

    #[test]
    fn names_and_flags() {
        assert_eq!(name_and_flag(&args(&["Friday LAN", "--public"]), "--public"), Ok(("Friday LAN".into(), true)));
        assert_eq!(name_and_flag(&args(&["x"]), "--public"), Ok(("x".into(), false)));
        for bad in [&["a", "b"][..], &[], &[" "], &["a", "--password=1"]] {
            assert!(name_and_flag(&args(bad), "--public").is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_name_means_one_thing() {
        let all = || vec![("LAN", "1"), ("lan", "2"), ("Race", "3"), ("Dup", "4"), ("Dup", "5")];
        let names = |x: &(&str, &str)| (x.0.to_string(), x.1.to_string());
        assert_eq!(pick("lan", all(), names), Ok(("lan", "2")));
        assert_eq!(pick("RACE", all(), names), Ok(("Race", "3")));
        assert_eq!(pick("5", all(), names), Ok(("Dup", "5")));
        for bad in ["Lan", "Dup", "none"] {
            assert!(pick(bad, all(), names).is_err(), "{bad}");
        }
    }

    #[test]
    fn people_read_well() {
        let ana = Node { alias: "Ana".into(), ip: Some([26, 0, 0, 2].into()), online: true, rtt_ms: Some(14), channel: Some(Channel::Relay), ..Default::default() };
        assert_eq!(line(&ana, true), "+ Ana                  26.0.0.2         blocked, through Radmin's servers, 14 ms");
        assert_eq!(line(&Node { alias: "Bia".into(), ..Default::default() }, false), "- Bia");
    }
}
