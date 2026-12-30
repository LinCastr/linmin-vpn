//! The networks from a terminal or a script, for machines without a window.

use std::io::{BufRead, IsTerminal, Write};
use std::net::Ipv4Addr;
use std::time::Duration;

use linmin_ipc::{Channel, Fault, FaultCode, Network, Node, Phase, Request, Snapshot};

use crate::{backend, block, tr};

type Result<T = ()> = std::result::Result<T, String>;

pub const USAGE: &str = "\
linmin-vpn [--tray]              open the window, or only the tray icon

  up | down                      turn the VPN on or off, and wait for it
  status                         what is going on, as JSON
  networks                       the networks and who is in them
  create NAME [--no-password]    create a network
  join NAME [--public]           join a network
  connect NAME                   reconnect a joined network
  disconnect NAME                disconnect a network and keep its membership
  leave NAME                     leave a network
  block PERSON | unblock PERSON  by name or address: nothing of theirs gets here
  check | tune                   check the connection | and fix what can be fixed
  report                         a report without personal data, for bug reports
  reset-radmin --new-identity    new identity | undo-reset goes back
  install-service | remove-service
  --version | --help

In status JSON, read networks[].nodes for native VPN membership. The legacy
peers field is a kernel-observed fallback and is empty on the native backend.

create and join read the password from the terminal, or from standard input:
  printf '%s' \"$PASSWORD\" | linmin-vpn join \"Friday LAN\"";

pub fn networks() -> Result {
    let snap = connected()?;
    let blocked = crate::setup::load().network.blocked_peers;
    for network in snap.networks.iter().flatten() {
        println!("{}", heading(network));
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
    backend::send(&Request::SetNetworkEnabled { id, enabled }).map_err(|f| backend::describe(&f))
}

fn find_network<'a>(snap: &'a Snapshot, name: &str) -> Result<&'a Network> {
    pick(name, snap.networks.iter().flatten().collect(), |n| (n.name.clone(), n.id.to_string()))
}

/// Works with the VPN off too, when it gets an address.
pub fn block_person(args: &[String], on: bool) -> Result {
    let (who, _) = name_and_flag(args, "")?;
    let ip = match who.parse::<Ipv4Addr>() {
        Ok(ip) if ip.octets()[0] == 26 => ip,
        Ok(_) => return Err(tr!(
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
            let node = pick(&who, people, |n| (n.alias.clone(), n.id.to_string()))?;
            node.ip.ok_or_else(|| tr!(
                "{who} has no address yet",
                "{who} ainda não tem endereço",
                "{who} aún no tiene dirección",
                "у {who} ещё нет адреса",
                "{who} n'a pas encore d'adresse",
                "{who} hat noch keine Adresse"
            ))?
        }
    };
    block(ip, on)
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
        "The VPN is off",
        "A VPN está desligada",
        "La VPN está apagada",
        "VPN выключена",
        "Le VPN est désactivé",
        "Das VPN ist ausgeschaltet"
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
    connected()?;
    backend::send(request).map_err(|f| backend::describe(&f))
}

#[cfg(test)]
mod tests {
    use super::*;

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
