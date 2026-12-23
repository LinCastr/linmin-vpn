//! One VPN session: starts the sandboxed Wine host, serves its requests, and
//! puts everything back when it ends, however it ends.

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use linmin_ipc::{Display, Fault, FaultCode, Options, Phase, Step};

use crate::extras::{self, Report};
use crate::host::proto::{Config, Event, NetOp, Order};
use crate::net::Net;
use crate::sandbox::{Isolation, Mounts, isolation};
use crate::{legacy, net, runtime, sandbox};

/// How long Wine gets to close before it is killed.
const STOP_GRACE: Duration = Duration::from_secs(20);
/// How long a router gets to answer that the mapping is gone.
const EXTRAS_GRACE: Duration = Duration::from_secs(10);

/// Handle to a session. The thread behind it lives until the session is over.
#[derive(Clone)]
pub struct Engine(Arc<Mutex<State>>, Arc<Mutex<Report>>);

struct State {
    phase: Phase,
    stdin: Option<ChildStdin>,
    pid: Option<i32>,
    stopping: Option<Instant>,
    window_open: bool,
    options: Options,
    /// To the extras thread, while the VPN is up.
    extras: Option<Sender<Options>>,
    /// While the interface exists.
    net: Option<Arc<Net>>,
}

pub fn log_path() -> PathBuf {
    runtime::data_dir().join("session.log")
}

/// Shared with the sandbox, at the same path on both sides.
fn session_dir() -> PathBuf {
    linmin_ipc::runtime_dir().join("session")
}

pub fn relay_socket() -> PathBuf {
    session_dir().join("relay.sock")
}

impl Engine {
    pub fn start(options: Options) -> Self {
        let engine = Engine(Arc::new(Mutex::new(State {
            phase: Phase::Starting(Step::CheckingRuntime),
            stdin: None,
            pid: None,
            stopping: None,
            window_open: false,
            options,
            extras: None,
            net: None,
        })), Arc::default());
        let me = engine.clone();
        // The sandbox dies with the thread that started it, so that thread is
        // this one, which stays until the end.
        std::thread::spawn(move || {
            let result = me.run();
            let mut s = me.0.lock().unwrap();
            s.stdin = None;
            s.pid = None;
            s.window_open = false;
            s.phase = match result {
                Err(f) if s.stopping.is_none() => Phase::Failed(f),
                _ => Phase::Off,
            };
        });
        engine
    }

    pub fn phase(&self) -> Phase {
        self.0.lock().unwrap().phase.clone()
    }

    /// How the options are doing.
    pub fn extras(&self) -> Report {
        self.1.lock().unwrap().clone()
    }

    pub fn options(&self) -> Options {
        self.0.lock().unwrap().options.clone()
    }

    /// The session's hold on the interface, while there is one.
    pub fn net(&self) -> Option<Arc<Net>> {
        self.0.lock().unwrap().net.clone()
    }

    pub fn configure(&self, options: Options) {
        let mut s = self.0.lock().unwrap();
        if let Some(extras) = &s.extras {
            let _ = extras.send(options.clone());
        }
        s.options = options;
    }

    /// Asks the router for the port again: it may be another router now.
    pub fn map_again(&self) {
        let options = self.options();
        if options.port_mapping {
            self.configure(Options { port_mapping: false, ..options.clone() });
            self.configure(options);
        }
    }

    pub fn window_open(&self) -> bool {
        self.0.lock().unwrap().window_open
    }

    pub fn over(&self) -> bool {
        matches!(self.phase(), Phase::Off | Phase::Failed(_))
    }

    /// Asks the host to close. [`Engine::enforce_stop`] follows up.
    pub fn stop(&self) {
        let mut s = self.0.lock().unwrap();
        if s.stopping.is_some() || matches!(s.phase, Phase::Off | Phase::Failed(_)) {
            return;
        }
        s.stopping = Some(Instant::now());
        s.phase = Phase::Stopping;
        let _ = send(&mut s, &Order::Stop);
    }

    /// Kills a host that did not close in time. Called periodically.
    pub fn enforce_stop(&self) {
        let mut s = self.0.lock().unwrap();
        if let (Some(since), Some(pid)) = (s.stopping, s.pid)
            && since.elapsed() > STOP_GRACE
        {
            eprintln!("linmin-supervisor: the Wine host did not close; killing it");
            unsafe { libc::kill(-pid, libc::SIGKILL) };
            s.pid = None;
        }
    }

    pub fn open_window(&self, display: Display) -> Result<(), Fault> {
        let mut s = self.0.lock().unwrap();
        if s.phase != Phase::On {
            return Err(Fault::new(FaultCode::NotConnected, "the VPN is off"));
        }
        send(&mut s, &Order::OpenWindow(display))
            .map_err(|e| Fault::new(FaultCode::Internal, format!("Wine host: {e}")))?;
        s.window_open = true;
        Ok(())
    }

    /// The whole session. Returns when the host is gone and the system is clean.
    fn run(&self) -> Result<(), Fault> {
        legacy::end(&runtime::data_dir().join("launcher.pid"), &runtime::prefix());
        if net::busy() {
            return Err(Fault::new(FaultCode::InterfaceBusy, format!("{} is in use", net::DEV)));
        }
        let runtime = runtime::ready()?;
        let io = |what: &str, e: std::io::Error| Fault::new(FaultCode::Internal, format!("{what}: {e}"));
        let dir = session_dir();
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).map_err(|e| io("session directory", e))?;
        fs::create_dir_all(runtime::prefix()).map_err(|e| Fault::new(FaultCode::PrefixFailed, e.to_string()))?;
        let log = File::create(log_path()).map_err(|e| io("session log", e))?;

        let config = Config {
            runtime,
            prefix: runtime::prefix(),
            installer: runtime::installer(),
            relay_socket: relay_socket(),
        };
        if !crate::host::prefix::Prefix(config.prefix.clone()).has_radmin() {
            runtime::verify_installer()
                .map_err(|e| Fault::new(FaultCode::RuntimeCorrupt, format!("{e:#}")))?;
        }
        let net = Arc::new(Net::connect()?);
        self.0.lock().unwrap().net = Some(Arc::clone(&net));
        let mut child = host_command(&config)
            .and_then(|mut c| c.stderr(log).spawn())
            .map_err(|e| io("start the Wine host", e))?;
        let (wanted, wishes) = channel();
        let (done, extras_done) = channel::<()>();
        {
            let (net, report) = (Arc::clone(&net), Arc::clone(&self.1));
            std::thread::spawn(move || {
                extras::run(&net, &runtime::prefix(), &wishes, &report);
                drop(done);
            });
        }
        let result = self.follow(&mut child, &config, &net, wanted);
        // Closing the channel is what ends the extras thread.
        {
            let mut s = self.0.lock().unwrap();
            (s.extras, s.net) = (None, None);
        }
        let status = child.wait();
        // Removes the interface and the firewall rules.
        net.close();
        // It removes the port mapping on its way out. Not forever: it may be
        // waiting for a password dialog that nobody will answer.
        let _ = extras_done.recv_timeout(EXTRAS_GRACE);
        *self.1.lock().unwrap() = Report::default();
        let _ = fs::remove_dir_all(&dir);
        result?;
        match status {
            Ok(s) => Err(Fault::new(FaultCode::ServiceExited, format!("the Wine host ended: {s}"))),
            Err(e) => Err(io("Wine host", e)),
        }
    }

    /// Serves the host until it closes its end.
    fn follow(
        &self,
        child: &mut Child,
        config: &Config,
        net: &Net,
        wanted: Sender<Options>,
    ) -> Result<(), Fault> {
        let mut wanted = Some(wanted);
        let stdout = child.stdout.take().expect("piped");
        {
            let mut s = self.0.lock().unwrap();
            s.pid = Some(child.id() as i32);
            s.stdin = child.stdin.take();
            let _ = send(&mut s, config);
            if s.stopping.is_some() {
                let _ = send(&mut s, &Order::Stop);
            }
        }
        let mut result = Ok(());
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            match serde_json::from_str(&line) {
                Ok(Event::Step(step)) => self.advance(Phase::Starting(step)),
                Ok(Event::Ready(_)) => {
                    self.advance(Phase::On);
                    let mut s = self.0.lock().unwrap();
                    if let Some(wanted) = wanted.take() {
                        let _ = wanted.send(s.options.clone());
                        s.extras = Some(wanted);
                    }
                }
                Ok(Event::Net(op)) => {
                    let reply = net.apply(&op);
                    // At once, not when the VPN is up: there may be no other firewall.
                    // If it fails, the extras try again and report it.
                    if matches!(op, NetOp::Open { .. }) && reply.is_ok() {
                        let Options { blocked_ports, blocked_peers, .. } = self.options();
                        if !blocked_ports.is_empty() && let Err(f) = net.block_ports(&blocked_ports) {
                            eprintln!("linmin-supervisor: blocked ports: {f}");
                        }
                        if !blocked_peers.is_empty() && let Err(f) = net.block_peers(&blocked_peers) {
                            eprintln!("linmin-supervisor: blocked peers: {f}");
                        }
                    }
                    if let Err(f) = &reply {
                        eprintln!("linmin-supervisor: {op:?}: {f}");
                    }
                    let _ = send(&mut self.0.lock().unwrap(), &Order::Reply(reply));
                }
                Ok(Event::WindowClosed) => self.0.lock().unwrap().window_open = false,
                Ok(Event::Failed(f)) => result = Err(f),
                Err(e) => eprintln!("linmin-supervisor: event ignored: {e}"),
            }
        }
        result
    }

    fn advance(&self, phase: Phase) {
        let mut s = self.0.lock().unwrap();
        if s.stopping.is_none() {
            s.phase = phase;
        }
    }
}

fn send(s: &mut State, message: &impl serde::Serialize) -> std::io::Result<()> {
    let mut line = serde_json::to_vec(message)?;
    line.push(b'\n');
    match &mut s.stdin {
        Some(stdin) => stdin.write_all(&line).and_then(|()| stdin.flush()),
        None => Err(std::io::ErrorKind::NotConnected.into()),
    }
}

fn host_command(config: &Config) -> std::io::Result<Command> {
    let exe = std::env::current_exe()?;
    let home = crate::home();
    let mut c = if isolation() == Isolation::Bubblewrap {
        sandbox::command(
            &exe,
            &home,
            &Mounts {
                writable: &[runtime::prefix(), session_dir()],
                read_only: &[config.runtime.clone(), config.installer.clone()],
            },
        )
    } else {
        let mut c = Command::new(&exe);
        c.arg("host");
        c
    };
    // Nothing of the session leaks in: no bus addresses, no tokens.
    c.env_clear().env("HOME", &home);
    for (key, value) in std::env::vars_os() {
        let name = key.to_string_lossy();
        if matches!(&*name, "PATH" | "LANG" | "LANGUAGE" | "TZ" | "USER" | "LOGNAME") || name.starts_with("LC_") {
            c.env(key, value);
        }
    }
    c.stdin(Stdio::piped()).stdout(Stdio::piped()).process_group(0);
    Ok(c)
}
