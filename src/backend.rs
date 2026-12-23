//! The front end's view of the supervisor: a snapshot refreshed in the
//! background, and requests with errors worded for the user.

use std::sync::Mutex;
use std::time::Duration;

use linmin_ipc::{self as ipc, Display, Extra, Fault, FaultCode, Health, Phase, Request, Response, Snapshot, Step};

use crate::tr;

static LATEST: Mutex<Option<Snapshot>> = Mutex::new(None);

/// Keeps [`latest`] fresh for the life of the process, starting the supervisor
/// whenever it is not there.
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
    crate::update::complete_install()
        .map_err(|e| Fault::new(FaultCode::SupervisorUnavailable, format!("{e:#}")))?;
    ipc::ensure_running()
}

/// The last snapshot, or `None` before the first one arrived.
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

/// Runs a health check or a fix. Slow: it waits for peers, and for the user when
/// polkit asks.
pub fn check(req: &Request) -> Result<Health, Fault> {
    ipc::ensure_running()?;
    match ipc::call_timeout(req, Duration::from_secs(120))? {
        Response::Health(h) => Ok(h),
        other => Err(Fault::new(FaultCode::Internal, format!("unexpected answer: {other:?}"))),
    }
}

/// The X display this session offers, for Radmin's own window.
pub fn display() -> Display {
    let xauthority = std::env::var_os("XAUTHORITY")
        .map(Into::into)
        .unwrap_or_else(|| crate::home().join(".Xauthority"));
    Display {
        name: std::env::var("DISPLAY").unwrap_or_default(),
        xauthority: std::fs::read(xauthority).unwrap_or_default(),
    }
}

/// The user-facing text for a failure, in the interface language.
pub fn describe(f: &Fault) -> String {
    let m = &f.message;
    match f.code {
        FaultCode::Service(code) => service_error(code),
        FaultCode::Timeout => {
            tr!("Timed out waiting for the service", "Tempo esgotado aguardando o serviço")
        }
        FaultCode::NotConnected => tr!("Not connected", "Sem conexão"),
        FaultCode::ProtocolMismatch => tr!(
            "The background service is from another version: turn the VPN off and restart the app",
            "O serviço em segundo plano é de outra versão: desligue a VPN e reinicie o aplicativo"
        ),
        FaultCode::SupervisorUnavailable => tr!(
            "The background service did not start: {m}",
            "O serviço em segundo plano não iniciou: {m}"
        ),
        FaultCode::RuntimeMissing => tr!(
            "The Radmin runtime is not installed yet",
            "O ambiente do Radmin ainda não foi instalado"
        ),
        FaultCode::RuntimeCorrupt => tr!(
            "The Radmin runtime is damaged; download it again: {m}",
            "O ambiente do Radmin está corrompido; baixe de novo: {m}"
        ),
        FaultCode::InstallFailed => tr!("Installation failed: {m}", "A instalação falhou: {m}"),
        FaultCode::PrefixFailed => {
            tr!("Wine could not prepare its prefix: {m}", "O Wine não preparou o prefixo: {m}")
        }
        FaultCode::NetworkHelperUnavailable => tr!(
            "The network helper is not available: {m}",
            "O serviço de rede não está disponível: {m}"
        ),
        FaultCode::NotAuthorized => tr!("Not authorized", "Não autorizado"),
        FaultCode::NetworkFailed => tr!(
            "Could not configure the VPN interface: {m}",
            "Não foi possível configurar a interface da VPN: {m}"
        ),
        FaultCode::InterfaceBusy => tr!(
            "Another Radmin VPN session is using the interface; close it first",
            "Outra sessão do Radmin VPN está usando a interface; feche-a primeiro"
        ),
        FaultCode::FirewallFailed => {
            tr!("Could not open the firewall: {m}", "Não foi possível abrir o firewall: {m}")
        }
        FaultCode::NoOpenPort => tr!(
            "Waiting for Radmin to open its port.",
            "Esperando o Radmin abrir a porta dele."
        ),
        FaultCode::NoGateway => tr!(
            "The router does not answer UPnP.",
            "O roteador não responde a UPnP."
        ),
        FaultCode::PortMappingFailed => {
            tr!("The router refused the port: {m}", "O roteador recusou a porta: {m}")
        }
        FaultCode::ServiceExited => {
            tr!("The Radmin service stopped: {m}", "O serviço do Radmin parou: {m}")
        }
        FaultCode::HandshakeRejected => tr!(
            "The Radmin servers did not accept the connection: {m}",
            "Os servidores do Radmin não aceitaram a conexão: {m}"
        ),
        FaultCode::ServiceNotReady => tr!(
            "The Radmin service did not become ready: {m}",
            "O serviço do Radmin não ficou pronto: {m}"
        ),
        FaultCode::UnsupportedVersion => tr!(
            "This Radmin version is not supported: {m}",
            "Esta versão do Radmin não é compatível: {m}"
        ),
        FaultCode::BadRequest | FaultCode::Internal => m.clone(),
    }
}

/// The state of an extra, or nothing while it is off.
pub fn describe_extra(e: &Extra) -> String {
    match e {
        Extra::Off => String::new(),
        Extra::Working => tr!("Working…", "Trabalhando…"),
        Extra::Active(what) => tr!("Open: {what}", "Aberto: {what}"),
        Extra::Failed(f) => describe(f),
    }
}

/// What the user reads while the VPN starts.
pub fn describe_step(step: Step) -> String {
    match step {
        Step::CheckingRuntime => tr!("Checking the Radmin files…", "Conferindo os arquivos do Radmin…"),
        Step::CreatingPrefix => tr!(
            "First run: creating the Wine prefix…",
            "Primeira vez: criando o prefixo do Wine…"
        ),
        Step::InstallingRadmin => {
            tr!("First run: installing Radmin VPN…", "Primeira vez: instalando o Radmin VPN…")
        }
        Step::PreparingPrefix => tr!("Preparing Wine…", "Preparando o Wine…"),
        Step::CreatingInterface => {
            tr!("Creating the network interface…", "Criando a interface de rede…")
        }
        Step::ConfiguringAdapter => tr!("Configuring the adapter…", "Configurando o adaptador…"),
        Step::StartingService => tr!("Starting the Radmin service…", "Iniciando o serviço do Radmin…"),
        Step::Connecting => {
            tr!("Connecting to the Radmin servers…", "Conectando aos servidores do Radmin…")
        }
    }
}

/// Wording for the Radmin service's own error codes (`0310`).
fn service_error(code: u32) -> String {
    match code {
        1001 => tr!("ID banned", "ID banido"),
        1002 => tr!(
            "Invalid network name or password",
            "Nome de rede ou senha inválidos"
        ),
        1004 => tr!(
            "Cannot connect to Radmin server",
            "Não foi possível conectar ao servidor do Radmin"
        ),
        1007 => tr!("Canceled", "Cancelado"),
        1008 => tr!("Timed out", "Tempo esgotado"),
        1009 => tr!(
            "This network name has already been taken",
            "Este nome de rede já está em uso"
        ),
        1012 => tr!(
            "You cannot join this network without a password",
            "Não é possível entrar nesta rede sem senha"
        ),
        1013 => tr!("Connection prohibited", "Conexão proibida"),
        1014 => tr!(
            "Service connection lost",
            "Conexão com o serviço perdida"
        ),
        1015 => tr!(
            "Password is too short",
            "A senha é muito curta"
        ),
        1016 => tr!("Access denied", "Acesso negado"),
        1017 => tr!(
            "Invalid network name",
            "Nome de rede inválido"
        ),
        1019 => tr!(
            "Last administrator cannot leave the network",
            "O último administrador não pode sair da rede"
        ),
        1020 => tr!(
            "Network is closed to new members",
            "A rede está fechada para novos membros"
        ),
        1021 => tr!(
            "Network name collision",
            "Conflito no nome da rede"
        ),
        1024 => tr!(
            "Virtual network limit has been reached",
            "Limite de redes virtuais atingido"
        ),
        _ => tr!("Service returned error {code}", "O serviço retornou o erro {code}"),
    }
}
