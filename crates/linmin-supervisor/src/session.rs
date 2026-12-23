//! The VPN session: what the front end sees, and what it may do.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use linmin_ipc::{self as ipc, Fault, FaultCode, Phase, Request, Response, Runtime, Snapshot};

use crate::pipe::{Client, CommandError};
use crate::{launcher, pipe, runtime, state};

/// How long a pipe client may report no networks before it is reconnected.
const RESYNC_EMPTY: Duration = Duration::from_secs(4);
/// How often a healthy pipe client is reconnected to refresh the full state.
const RESYNC_PERIOD: Duration = Duration::from_secs(20);
/// Exit after this long with the VPN off and nobody asking.
const IDLE_EXIT: Duration = Duration::from_secs(60);

pub struct Session {
    inner: Mutex<Inner>,
}

struct Inner {
    phase: Phase,
    runtime: Runtime,
    client: Option<Arc<Client>>,
    /// Last state that had networks, shown while a new client syncs.
    last_live: Option<state::State>,
    /// Radmin's own window is open and has the pipe.
    window_open: bool,
    last_request: Instant,
    shutdown: bool,
}

impl Session {
    pub fn new() -> Self {
        launcher::adopt();
        Self {
            inner: Mutex::new(Inner {
                phase: Phase::Off,
                runtime: probe_runtime(),
                client: None,
                last_live: None,
                window_open: false,
                last_request: Instant::now(),
                shutdown: false,
            }),
        }
    }

    pub fn finished(&self) -> bool {
        let s = self.inner.lock().unwrap();
        let idle = matches!(s.phase, Phase::Off | Phase::Failed(_))
            && !matches!(s.runtime, Runtime::Installing { .. })
            && s.last_request.elapsed() > IDLE_EXIT;
        s.shutdown || idle
    }

    /// Ends the VPN session before the process exits.
    pub fn close(&self) {
        self.inner.lock().unwrap().client = None;
        launcher::stop();
        while launcher::running() {
            launcher::phase();
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    pub fn handle(self: &Arc<Self>, req: Request) -> Result<Response, Fault> {
        self.inner.lock().unwrap().last_request = Instant::now();
        match req {
            Request::Hello => {
                return Ok(Response::Hello { version: env!("CARGO_PKG_VERSION").into() });
            }
            Request::Snapshot => return Ok(Response::Snapshot(Box::new(self.snapshot()))),
            Request::Start => self.start()?,
            Request::Stop => {
                self.inner.lock().unwrap().client = None;
                launcher::stop();
                self.tick();
            }
            Request::ClearFailure => {
                launcher::clear_failure();
                self.tick();
            }
            Request::InstallRuntime => self.install_runtime(),
            Request::OpenRadminWindow { display } => {
                let mut s = self.inner.lock().unwrap();
                // The service takes one pipe client: ours stands down first.
                s.client = None;
                launcher::open_radmin_window(&display)
                    .map_err(|e| Fault::new(FaultCode::NotConnected, format!("{e:#}")))?;
                s.window_open = true;
            }
            Request::Shutdown => {
                let mut s = self.inner.lock().unwrap();
                if !matches!(s.phase, Phase::Off | Phase::Failed(_)) {
                    return Err(Fault::new(FaultCode::BadRequest, "the VPN is on"));
                }
                s.shutdown = true;
            }
            network_command => self.command(network_command)?,
        }
        Ok(Response::Done)
    }

    fn start(&self) -> Result<(), Fault> {
        let app = runtime::appimage()
            .ok_or_else(|| Fault::new(FaultCode::RuntimeMissing, "the Radmin runtime is not installed"))?;
        launcher::clear_failure();
        launcher::start(&app).map_err(|e| Fault::new(FaultCode::Internal, format!("{e:#}")))?;
        self.tick();
        Ok(())
    }

    fn command(&self, req: Request) -> Result<(), Fault> {
        // Clone the handle out: some commands wait seconds for their reply, and
        // snapshots must keep flowing meanwhile.
        let client = self.inner.lock().unwrap().client.clone().ok_or_else(|| {
            Fault::new(FaultCode::NotConnected, "not connected to the Radmin service")
        })?;
        match req {
            Request::CreateNetwork { name, password, allow_without_password } => {
                client.create_network(&name, &password, allow_without_password)
            }
            Request::JoinNetwork { name, password } => client.join_network(&name, &password),
            Request::UpdateNetwork { id, name, allow_without_password, block_new_members, new_password } => {
                client.update_network(id.0, &name, allow_without_password, block_new_members, new_password.as_deref())
            }
            Request::LeaveNetwork { id } => client.leave_network(id.0),
            Request::DeleteNetwork { id } => client.delete_network(id.0),
            Request::ApproveJoin { id, node } => client.approve_join(id.0, node),
            Request::Rename { alias } => client.change_alias(&alias),
            other => unreachable!("not a network command: {other:?}"),
        }
        .map_err(command_fault)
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

    /// Follows the launcher and keeps the pipe client in step with it.
    pub fn tick(&self) {
        let phase = launcher::phase();
        let mut s = self.inner.lock().unwrap();
        s.phase = phase;
        if s.window_open && !launcher::radmin_window_open() {
            s.window_open = false;
        }
        if s.phase != Phase::On {
            s.client = None;
            s.last_live = None;
            return;
        }
        if s.window_open {
            s.client = None;
            return;
        }
        if s.client.as_ref().is_some_and(|c| !c.is_alive()) {
            s.client = None;
        }
        // The service sends its full state only right after a client connects,
        // and not every later change arrives as an event we parse. Reconnecting
        // gets a fresh one: soon when it came empty, periodically otherwise.
        if let Some(c) = &s.client {
            let live = c.snapshot();
            if live.power == Some(false) {
                let _ = c.switch_power(true);
            }
            let limit = if live.networks.is_empty() { RESYNC_EMPTY } else { RESYNC_PERIOD };
            let expired = c.age() >= limit;
            if !live.networks.is_empty() {
                s.last_live = Some(live);
            }
            if expired {
                s.client = None;
            }
        }
        if s.client.is_none() {
            match Client::connect() {
                Ok(c) => {
                    let c = Arc::new(c);
                    pipe::spawn_heartbeat(&c);
                    let _ = c.switch_power(true);
                    s.client = Some(c);
                }
                Err(e) => eprintln!("linmin-supervisor: relay: {e:#}"),
            }
        }
    }

    fn snapshot(&self) -> Snapshot {
        let s = self.inner.lock().unwrap();
        let on = s.phase == Phase::On;
        // A fresh client has not received its state yet: keep showing the last
        // one instead of flashing the ARP fallback.
        let live = s.client.as_ref().map(|c| (c.snapshot(), c.age())).and_then(|(live, age)| {
            if live.networks.is_empty() && age < RESYNC_EMPTY {
                s.last_live.clone()
            } else {
                Some(live)
            }
        });
        Snapshot {
            phase: s.phase.clone(),
            runtime: s.runtime.clone(),
            ip: on.then(launcher::interface_ip).flatten(),
            alias: live.as_ref().map(|l| l.self_alias.clone()).unwrap_or_default(),
            networks: live.map(|l| l.networks.iter().map(state::Network::to_ipc).collect()),
            seen: if on { launcher::peers() } else { vec![] },
            notices: vec![ipc::Notice::NoSandbox],
            log: launcher::log_path().to_string_lossy().into_owned(),
        }
    }
}

fn probe_runtime() -> Runtime {
    match runtime::appimage() {
        Some(_) => Runtime::Ready { version: runtime::VERSION.into() },
        None => Runtime::Missing,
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
