//! The front end's view of the supervisor: a snapshot refreshed in the
//! background, and requests with errors worded for the user.

use std::net::Ipv4Addr;
use std::sync::Mutex;
use std::time::Duration;

use linmin_ipc::{
    self as ipc, Extra, Fault, FaultCode, Finding, Health, Log, Phase, Request,
    Response, Snapshot, Step,
};

#[cfg(feature = "desktop")]
use linmin_ipc::{ChatWith, Message, PublicNetwork};

use crate::{setup, tr};

#[cfg(feature = "desktop")]
static LATEST: Mutex<Option<Snapshot>> = Mutex::new(None);

/// Keeps [`latest`] fresh for the life of the process, starting the supervisor
/// whenever it is not there.
#[cfg(feature = "desktop")]
pub fn start_polling() {
    std::thread::spawn(|| {
        loop {
            let snap = ready().and_then(|()| fetch()).unwrap_or_else(|f| Snapshot {
                phase: Phase::Failed(f),
                ..Default::default()
            });
            // Without a supervisor every round may mean a download.
            let missing = matches!(&snap.phase, Phase::Failed(f) if f.code == FaultCode::SupervisorUnavailable);
            *LATEST.lock().unwrap() = Some(snap);
            std::thread::sleep(Duration::from_secs(if missing { 15 } else { 1 }));
        }
    });
}

/// Makes sure that this version's other programs are here and the supervisor
/// runs. One caller at a time, since both may take a while.
pub fn ready() -> Result<(), Fault> {
    static TURN: Mutex<()> = Mutex::new(());
    let _turn = TURN.lock().unwrap();
    #[cfg(feature = "desktop")]
    crate::update::complete_install()
        .map_err(|e| Fault::new(FaultCode::SupervisorUnavailable, format!("{e:#}")))?;
    ipc::ensure_running()
}

/// The last snapshot, or `None` before the first one arrived.
#[cfg(feature = "desktop")]
pub fn latest() -> Option<Snapshot> {
    LATEST.lock().unwrap().clone()
}

/// Asks for a snapshot now, without starting a supervisor.
pub fn fetch() -> Result<Snapshot, Fault> {
    match ipc::call_timeout(&Request::Snapshot, Duration::from_secs(3))? {
        Response::Snapshot(s) => Ok(*s),
        other => Err(Fault::new(FaultCode::Internal, format!("unexpected answer: {other:?}"))),
    }
}

pub fn send(req: &Request) -> Result<(), Fault> {
    ipc::call(req).map(|_| ())
}

/// Saves who is blocked, and applies it when the VPN is on.
pub fn set_blocked(change: impl FnOnce(&mut Vec<Ipv4Addr>)) -> Result<(), String> {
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

pub fn set_network_options(change: impl FnOnce(&mut linmin_ipc::Options) -> anyhow::Result<()>) -> Result<(), String> {
    setup::update_network(change, |options| {
        if linmin_ipc::is_running() {
            send(&Request::Configure(options)).map_err(|f| anyhow::Error::msg(describe(&f)))?;
        }
        Ok(())
    }).map_err(|e| e.to_string())
}

pub fn block(ip: Ipv4Addr, on: bool) -> Result<(), String> {
    set_blocked(|people| {
        people.retain(|p| *p != ip);
        if on {
            people.push(ip);
        }
    })
}

#[cfg(feature = "desktop")]
pub fn chat(with: ChatWith) -> Result<Vec<Message>, Fault> {
    match ipc::call(&Request::Chat { with })? {
        Response::Chat(messages) => Ok(messages),
        other => Err(Fault::new(FaultCode::Internal, format!("unexpected answer: {other:?}"))),
    }
}

#[cfg(feature = "desktop")]
pub fn public_networks(filter: String) -> Result<Vec<PublicNetwork>, Fault> {
    match ipc::call(&Request::PublicNetworks { filter })? {
        Response::PublicNetworks(found) => Ok(found),
        other => Err(Fault::new(FaultCode::Internal, format!("unexpected answer: {other:?}"))),
    }
}

/// Moves the Radmin installation aside, or back. Deleting an old one may take a while.
pub fn change_radmin(req: &Request) -> Result<(), Fault> {
    ipc::call_timeout(req, Duration::from_secs(120)).map(|_| ())
}

/// Runs a health check or a fix. Slow: it waits for peers, and for the user when
/// polkit asks.
pub fn check(req: &Request) -> Result<Health, Fault> {
    ipc::ensure_running()?;
    match ipc::call_timeout(req, Duration::from_secs(120))? {
        Response::Health(h) => Ok(h),
        other => Err(Fault::new(FaultCode::Internal, format!("unexpected answer: {other:?}"))),
    }
}

#[cfg(feature = "desktop")]
pub fn stealth_blocks() -> Result<std::collections::BTreeMap<Ipv4Addr, ipc::BlockDirection>, Fault> {
    match ipc::call(&Request::BlockList)? {
        Response::BlockList(rules) => Ok(rules),
        other => Err(Fault::new(FaultCode::Internal, format!("unexpected answer: {other:?}"))),
    }
}

pub fn logs() -> Result<Vec<Log>, Fault> {
    match ipc::call(&Request::Logs)? {
        Response::Logs(logs) => Ok(logs),
        other => Err(Fault::new(FaultCode::Internal, format!("unexpected answer: {other:?}"))),
    }
}

#[cfg(feature = "desktop")]
pub fn ping(ip: std::net::Ipv4Addr) -> Result<Option<f32>, Fault> {
    ipc::ensure_running()?;
    match ipc::call(&Request::Ping { ip })? {
        Response::Ping(answer) => Ok(answer),
        other => Err(Fault::new(FaultCode::Internal, format!("unexpected answer: {other:?}"))),
    }
}

/// What the app itself can do about a check's findings, besides `Request::Tune`.
struct Remedies {
    service: bool,
    restart: bool,
}

impl Remedies {
    fn of(found: &Health) -> Self {
        let any = |test: fn(&Finding) -> bool| found.findings.iter().any(test);
        Self {
            // A package's service is the system's to repair.
            service: any(|f| matches!(f, Finding::NetworkService(Some(f)) if f.code == FaultCode::NetworkHelperUnavailable))
                && !setup::in_flatpak()
                && setup::service_state() != setup::ServiceState::Packaged,
            restart: any(|f| {
                matches!(
                    f,
                    Finding::Interface { up: false, .. }
                        | Finding::Address(None)
                        | Finding::RadminService { answers: false }
                        | Finding::Blocked(Extra::Off | Extra::Failed(_))
                )
            }),
        }
    }
}

#[cfg(feature = "desktop")]
pub fn fixable(found: &Health) -> bool {
    let Remedies { service, restart } = Remedies::of(found);
    // Tuning belongs to a session.
    service || restart || (found.tunable() && !found.findings.contains(&Finding::VpnOff))
}

/// Does what can be done about `found`, and checks again.
pub fn fix(found: &Health) -> Result<Health, Fault> {
    let todo = Remedies::of(found);
    if todo.service {
        setup::set_service(true).map_err(|e| match e.to_string() {
            e if e == setup::CANCELLED => Fault::new(FaultCode::NotAuthorized, e),
            e => Fault::new(FaultCode::NetworkHelperUnavailable, e),
        })?;
    }
    if todo.restart {
        restart()?;
    }
    let now = check(&Request::CheckHealth)?;
    if now.tunable() && !now.findings.contains(&Finding::VpnOff) { check(&Request::Tune) } else { Ok(now) }
}

fn restart() -> Result<(), Fault> {
    send(&Request::Stop)?;
    settle(60, |phase| matches!(phase, Phase::Off | Phase::Failed(_)))?;
    send(&Request::Start(setup::load().network))?;
    // It gives up by itself; this is for when it does not.
    match settle(400, |phase| !matches!(phase, Phase::Starting(_)))? {
        Phase::Failed(f) => Err(f),
        _ => Ok(()),
    }
}

fn settle(seconds: u64, done: impl Fn(&Phase) -> bool) -> Result<Phase, Fault> {
    for _ in 0..seconds * 2 {
        let phase = fetch()?.phase;
        if done(&phase) {
            return Ok(phase);
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    Err(Fault::new(FaultCode::Timeout, "the VPN did not turn off or on in time"))
}

/// The state of the ports the user wants closed. Silence is not success: it is
/// what a supervisor or service from before an update says.
pub fn describe_blocked(state: &Extra, wanted: bool, on: bool) -> String {
    match state {
        Extra::Active(ports) => tr!(
            "Closed: {ports}",
            "Fechadas: {ports}",
            "Cerrados: {ports}",
            "Закрыты: {ports}",
            "Fermés : {ports}",
            "Geschlossen: {ports}"
        ),
        Extra::Failed(f) => {
            let why = &f.message;
            tr!(
                "NOT closed: {why}",
                "NÃO fechadas: {why}",
                "NO cerrados: {why}",
                "НЕ закрыты: {why}",
                "NON fermés : {why}",
                "NICHT geschlossen: {why}"
            )
        }
        Extra::Off if wanted && on => tr!(
            "Not closed yet. Turn the VPN off and on.",
            "Ainda não fechadas. Desligue e ligue a VPN.",
            "Aún no están cerrados. Apaga y enciende la VPN.",
            "Ещё не закрыты. Выключите и снова включите VPN.",
            "Pas encore fermés. Désactivez puis réactivez le VPN.",
            "Noch nicht geschlossen. Schalte das VPN aus und wieder ein."
        ),
        _ => String::new(),
    }
}

/// The user-facing text for a failure, in the interface language.
pub fn describe(f: &Fault) -> String {
    let m = &f.message;
    match f.code {
        FaultCode::Service(code) => service_error(code),
        FaultCode::Timeout => {
            tr!(
                "Timed out waiting for the service",
                "Tempo esgotado aguardando o serviço",
                "El servicio tardó demasiado en responder",
                "Служба не ответила вовремя",
                "Le service n'a pas répondu à temps",
                "Der Dienst hat nicht rechtzeitig geantwortet"
            )
        }
        FaultCode::NotConnected => tr!(
            "Not connected",
            "Sem conexão",
            "Sin conexión",
            "Нет подключения",
            "Non connecté",
            "Nicht verbunden"
        ),
        FaultCode::ProtocolMismatch => tr!(
            "The background service is from another version: turn the VPN off and restart the app",
            "O serviço em segundo plano é de outra versão: desligue a VPN e reinicie o aplicativo",
            "El servicio en segundo plano es de otra versión: apaga la VPN y reinicia la aplicación",
            "Фоновая служба другой версии: выключите VPN и перезапустите приложение",
            "Le service en arrière-plan est d'une autre version : désactivez le VPN et redémarrez l'application",
            "Der Hintergrunddienst gehört zu einer anderen Version: Schalte das VPN aus und starte die App neu"
        ),
        FaultCode::SupervisorUnavailable => tr!(
            "The background service did not start: {m}",
            "O serviço em segundo plano não iniciou: {m}",
            "El servicio en segundo plano no arrancó: {m}",
            "Фоновая служба не запустилась: {m}",
            "Le service en arrière-plan n'a pas démarré : {m}",
            "Der Hintergrunddienst ist nicht gestartet: {m}"
        ),
        FaultCode::NetworkHelperUnavailable => tr!(
            "The network helper is not available: {m}",
            "O serviço de rede não está disponível: {m}",
            "El servicio de red no está disponible: {m}",
            "Сетевая служба недоступна: {m}",
            "Le service réseau n'est pas disponible : {m}",
            "Der Netzwerkdienst ist nicht verfügbar: {m}"
        ),
        FaultCode::NotAuthorized => tr!(
            "Not authorized",
            "Não autorizado",
            "Sin autorización",
            "Нет разрешения",
            "Non autorisé",
            "Nicht berechtigt"
        ),
        FaultCode::NetworkFailed => tr!(
            "Could not configure the VPN interface: {m}",
            "Não foi possível configurar a interface da VPN: {m}",
            "No se pudo configurar la interfaz de la VPN: {m}",
            "Не удалось настроить интерфейс VPN: {m}",
            "Impossible de configurer l'interface du VPN : {m}",
            "Die VPN-Schnittstelle konnte nicht eingerichtet werden: {m}"
        ),
        FaultCode::InterfaceBusy => tr!(
            "Another Radmin VPN session is using the interface; close it first",
            "Outra sessão do Radmin VPN está usando a interface; feche-a primeiro",
            "Otra sesión de Radmin VPN usa la interfaz; ciérrala primero",
            "Интерфейс занят другим сеансом Radmin VPN, сначала закройте его",
            "Une autre session Radmin VPN utilise l'interface ; fermez-la d'abord",
            "Eine andere Radmin-VPN-Sitzung verwendet die Schnittstelle; schließe sie zuerst"
        ),
        FaultCode::FirewallFailed => {
            tr!(
                "Could not update the firewall: {m}",
                "Não foi possível atualizar o firewall: {m}",
                "No se pudo actualizar el cortafuegos: {m}",
                "Не удалось изменить настройки межсетевого экрана: {m}",
                "Impossible de modifier le pare-feu : {m}",
                "Die Firewall-Einstellungen konnten nicht geändert werden: {m}"
            )
        }
        FaultCode::ServiceExited => {
            tr!(
                "The Radmin service stopped: {m}",
                "O serviço do Radmin parou: {m}",
                "El servicio de Radmin se detuvo: {m}",
                "Служба Radmin остановилась: {m}",
                "Le service Radmin s'est arrêté : {m}",
                "Der Radmin-Dienst wurde beendet: {m}"
            )
        }
        FaultCode::BadRequest | FaultCode::Internal => m.clone(),
    }
}

/// The state of an extra, or nothing while it is off.
pub fn describe_extra(e: &Extra) -> String {
    match e {
        Extra::Off => String::new(),
        Extra::Working => tr!("Working…", "Trabalhando…", "Trabajando…", "Выполняется…", "En cours…", "Wird ausgeführt…"),
        Extra::Active(what) => tr!(
            "Open: {what}",
            "Aberto: {what}",
            "Abiertos: {what}",
            "Открыты: {what}",
            "Ouverts : {what}",
            "Offen: {what}"
        ),
        Extra::Failed(f) => describe(f),
    }
}

/// What the user reads while the VPN starts.
pub fn describe_step(step: Step) -> String {
    match step {
        Step::CreatingInterface => {
            tr!(
                "Creating the network interface…",
                "Criando a interface de rede…",
                "Creando la interfaz de red…",
                "Создание сетевого интерфейса…",
                "Création de l'interface réseau…",
                "Netzwerkschnittstelle wird erstellt…"
            )
        }
        Step::StartingService => tr!(
            "Starting the Radmin service…",
            "Iniciando o serviço do Radmin…",
            "Iniciando el servicio de Radmin…",
            "Запуск службы Radmin…",
            "Démarrage du service Radmin…",
            "Radmin-Dienst wird gestartet…"
        ),
        Step::Connecting => {
            tr!(
                "Connecting to the Radmin servers…",
                "Conectando aos servidores do Radmin…",
                "Conectando con los servidores de Radmin…",
                "Подключение к серверам Radmin…",
                "Connexion aux serveurs Radmin…",
                "Verbindung zu den Radmin-Servern wird hergestellt…"
            )
        }
    }
}

/// Wording for the Radmin service's own error codes (`0310`).
fn service_error(code: u32) -> String {
    match code {
        1001 => tr!("ID banned", "ID banido", "ID bloqueado", "ID заблокирован", "ID banni", "ID gesperrt"),
        1002 => tr!(
            "Invalid network name or password",
            "Nome de rede ou senha inválidos",
            "Nombre de red o contraseña incorrectos",
            "Неверное имя сети или пароль",
            "Nom de réseau ou mot de passe incorrect",
            "Netzwerkname oder Passwort ungültig"
        ),
        1004 => tr!(
            "Cannot connect to Radmin server",
            "Não foi possível conectar ao servidor do Radmin",
            "No se puede conectar con el servidor de Radmin",
            "Не удаётся подключиться к серверу Radmin",
            "Impossible de se connecter au serveur Radmin",
            "Keine Verbindung zum Radmin-Server möglich"
        ),
        1007 => tr!("Canceled", "Cancelado", "Cancelado", "Отменено", "Annulé", "Abgebrochen"),
        1008 => tr!("Timed out", "Tempo esgotado", "Tiempo agotado", "Время ожидания истекло", "Délai dépassé", "Zeitüberschreitung"),
        1009 => tr!(
            "This network name has already been taken",
            "Este nome de rede já está em uso",
            "Ese nombre de red ya está en uso",
            "Это имя сети уже занято",
            "Ce nom de réseau est déjà pris",
            "Dieser Netzwerkname ist bereits vergeben"
        ),
        1012 => tr!(
            "You cannot join this network without a password",
            "Não é possível entrar nesta rede sem senha",
            "No puedes unirte a esta red sin contraseña",
            "В эту сеть нельзя войти без пароля",
            "Impossible de rejoindre ce réseau sans mot de passe",
            "Diesem Netzwerk kannst du nicht ohne Passwort beitreten"
        ),
        1013 => tr!(
            "Connection prohibited",
            "Conexão proibida",
            "Conexión prohibida",
            "Подключение запрещено",
            "Connexion interdite",
            "Verbindung nicht erlaubt"
        ),
        1014 => tr!(
            "Service connection lost",
            "Conexão com o serviço perdida",
            "Se perdió la conexión con el servicio",
            "Связь со службой потеряна",
            "Connexion au service perdue",
            "Verbindung zum Dienst verloren"
        ),
        1015 => tr!(
            "Password is too short",
            "A senha é muito curta",
            "La contraseña es demasiado corta",
            "Пароль слишком короткий",
            "Le mot de passe est trop court",
            "Das Passwort ist zu kurz"
        ),
        1016 => tr!("Access denied", "Acesso negado", "Acceso denegado", "Доступ запрещён", "Accès refusé", "Zugriff verweigert"),
        1017 => tr!(
            "Invalid network name",
            "Nome de rede inválido",
            "Nombre de red no válido",
            "Недопустимое имя сети",
            "Nom de réseau non valide",
            "Ungültiger Netzwerkname"
        ),
        1019 => tr!(
            "Last administrator cannot leave the network",
            "O último administrador não pode sair da rede",
            "El último administrador no puede salir de la red",
            "Последний администратор не может покинуть сеть",
            "Le dernier administrateur ne peut pas quitter le réseau",
            "Der letzte Administrator kann das Netzwerk nicht verlassen"
        ),
        1020 => tr!(
            "Network is closed to new members",
            "A rede está fechada para novos membros",
            "La red no admite nuevos miembros",
            "Сеть закрыта для новых участников",
            "Le réseau est fermé aux nouveaux membres",
            "Das Netzwerk nimmt keine neuen Mitglieder auf"
        ),
        1021 => tr!(
            "Network name collision",
            "Conflito no nome da rede",
            "El nombre de la red está repetido",
            "Совпадение имён сетей",
            "Conflit de nom de réseau",
            "Konflikt beim Netzwerknamen"
        ),
        1024 => tr!(
            "Virtual network limit has been reached",
            "Limite de redes virtuais atingido",
            "Se alcanzó el límite de redes virtuales",
            "Достигнут предел числа виртуальных сетей",
            "Limite de réseaux virtuels atteinte",
            "Höchstzahl virtueller Netzwerke erreicht"
        ),
        1035 => tr!(
            "You are sending messages too fast",
            "Você está enviando mensagens rápido demais",
            "Envías mensajes demasiado rápido",
            "Вы отправляете сообщения слишком часто",
            "Vous envoyez des messages trop vite",
            "Du sendest Nachrichten zu schnell"
        ),
        _ => tr!(
            "Service returned error {code}",
            "O serviço retornou o erro {code}",
            "El servicio devolvió el error {code}",
            "Служба вернула ошибку {code}",
            "Le service a renvoyé l'erreur {code}",
            "Der Dienst meldete den Fehler {code}"
        ),
    }
}
