//! The Wine host: runs inside the sandbox and owns every Wine process.
//!
//! It does natively what the upstream `AppRun` and `run.sh` do with bash,
//! python3 and sudo. The order of the steps matters; the reasons are next to
//! each one and in `docs/architecture/wine-boundary.md`.

mod netsh;
pub mod prefix;
pub mod proto;

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use linmin_ipc::{Display, Fault, FaultCode, Step};

use prefix::{LogState, Prefix, read_log};
use proto::{Config, Event, NetOp, Order};

/// The first start on a slow connection takes a while to register.
const READY_TIMEOUT: Duration = Duration::from_secs(90);
const RELAY: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/rvrelay.exe"));
const RELAY_FILE: &str = "/tmp/rvrelay.exe";
/// Paths compiled into the runtime's components.
const MAC_FILE: &str = "/tmp/rvpn_mac";
const FIFOS: [&str; 3] = ["/tmp/rvpn_b2d", "/tmp/rvpn_d2b_high", "/tmp/rvpn_d2b_low"];
const NETSH_FILE: &str = "/tmp/radmin_netsh_cmd";

struct Host {
    cfg: Config,
    prefix: Prefix,
    out: Mutex<std::io::Stdout>,
    /// Answers to [`Event::Net`]; the lock also keeps one request at a time.
    replies: Mutex<Receiver<Result<(), Fault>>>,
    /// Children that must not outlive the session.
    bridge: Mutex<Option<Child>>,
    stopping: AtomicBool,
    /// Radmin windows opened so far. Only the last one matters.
    windows: AtomicU32,
}

type HostResult<T = ()> = std::result::Result<T, Fault>;

fn fault(code: FaultCode) -> impl Fn(anyhow::Error) -> Fault {
    move |e| Fault::new(code, format!("{e:#}"))
}

/// Writes a file that is ours alone. Without a sandbox `/tmp` is everyone's: a
/// file someone else left there is never written to, nor trusted.
fn put_private(path: &Path, content: &[u8], mode: u32) -> Result<()> {
    let at = || path.display().to_string();
    match fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e).with_context(at),
        _ => {}
    }
    let mut file = fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(path).with_context(at)?;
    file.write_all(content).with_context(at)
}

/// Entry point of `linmin-supervisor host`. Never returns.
pub fn main() -> ! {
    // Not `Stdin::lines`: its lock cannot move to another thread.
    let mut lines = BufReader::new(std::io::stdin()).lines().map_while(Result::ok);
    let cfg: Config = lines
        .next()
        .and_then(|l| serde_json::from_str(&l).ok())
        .unwrap_or_else(|| panic!("the host is started by the supervisor, not by hand"));
    let (tx, rx) = channel();
    let host = Arc::new(Host {
        prefix: Prefix(cfg.prefix.clone()),
        cfg,
        out: Mutex::new(std::io::stdout()),
        replies: Mutex::new(rx),
        bridge: Mutex::new(None),
        stopping: AtomicBool::new(false),
        windows: AtomicU32::new(0),
    });
    {
        let host = Arc::clone(&host);
        std::thread::spawn(move || {
            host.follow_orders(lines, &tx);
            // Stopped, or the supervisor is gone: either way, wind down.
            host.exit(0);
        });
    }
    match host.run() {
        Err(f) if !host.stopping.load(Ordering::SeqCst) => {
            host.emit(&Event::Failed(f));
            host.exit(1)
        }
        // The orders thread is already taking everything down.
        _ => loop {
            std::thread::park();
        },
    }
}

impl Host {
    fn emit(&self, e: &Event) {
        let mut line = serde_json::to_vec(e).expect("events serialize");
        line.push(b'\n');
        let mut out = self.out.lock().unwrap();
        let _ = out.write_all(&line).and_then(|()| out.flush());
    }

    fn step(&self, step: Step) {
        eprintln!("[*] {step:?}");
        self.emit(&Event::Step(step));
    }

    /// Asks the supervisor to change the interface and waits for the answer.
    fn net(&self, op: NetOp) -> HostResult {
        let replies = self.replies.lock().unwrap();
        self.emit(&Event::Net(op));
        replies
            .recv()
            .unwrap_or_else(|_| Err(Fault::new(FaultCode::Internal, "the supervisor went away")))
    }

    fn follow_orders(
        self: &Arc<Self>,
        lines: impl Iterator<Item = String>,
        replies: &Sender<Result<(), Fault>>,
    ) {
        for line in lines {
            match serde_json::from_str(&line) {
                Ok(Order::Reply(r)) => drop(replies.send(r)),
                Ok(Order::OpenWindow(d)) => self.open_window(&d),
                Ok(Order::Stop) => return,
                Err(e) => eprintln!("[!] order ignored: {e}"),
            }
        }
    }

    /// Ends the session: Wine first, so it saves its registry, then the bridge.
    fn exit(&self, code: i32) -> ! {
        self.stopping.store(true, Ordering::SeqCst);
        eprintln!("[*] closing");
        let _ = self.run_for(self.wineserver().arg("-k"), Duration::from_secs(5));
        let _ = self.run_for(self.wineserver().arg("-w"), Duration::from_secs(8));
        if let Some(mut b) = self.bridge.lock().unwrap().take() {
            let _ = b.kill();
            let _ = b.wait();
        }
        for f in FIFOS.iter().chain([&MAC_FILE, &NETSH_FILE]) {
            let _ = fs::remove_file(f);
        }
        std::process::exit(code)
    }

    // Wine -------------------------------------------------------------------

    fn wine_bin(&self, name: &str) -> PathBuf {
        self.cfg.runtime.join("wine/bin").join(name)
    }

    fn command(&self, program: &Path) -> Command {
        let mut c = Command::new(program);
        let path = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".into());
        c.env("PATH", format!("{}:{path}", self.cfg.runtime.join("wine/bin").display()))
            .env("WINEPREFIX", &self.cfg.prefix)
            .env("WINELOADER", self.wine_bin("wine"))
            .env("WINESERVER", self.wine_bin("wineserver"))
            .env("WINEDEBUG", "-all")
            .env("MALLOC_ARENA_MAX", "2")
            // No Mono, Gecko or menu entries; our netsh.exe over Wine's own.
            .env("WINEDLLOVERRIDES", "mscoree=;mshtml=;winemenubuilder.exe=d;netsh.exe=n")
            .stdin(Stdio::null())
            // Our stdout carries events; nothing else may write there.
            .stdout(Stdio::null());
        c
    }

    fn wine(&self) -> Command {
        self.command(&self.wine_bin("wine"))
    }

    fn wineserver(&self) -> Command {
        self.command(&self.wine_bin("wineserver"))
    }

    fn run_for(&self, cmd: &mut Command, limit: Duration) -> Result<ExitStatus> {
        let mut child = cmd.spawn().with_context(|| format!("{:?}", cmd.get_program()))?;
        let deadline = Instant::now() + limit;
        loop {
            if let Some(status) = child.try_wait()? {
                return Ok(status);
            }
            if Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                bail!("{:?} did not finish in {} s", cmd.get_args().next().unwrap_or_default(), limit.as_secs());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn kill_wineserver(&self) {
        let _ = self.run_for(self.wineserver().arg("-k"), Duration::from_secs(10));
        let _ = self.run_for(self.wineserver().arg("-w"), Duration::from_secs(10));
    }

    // Start sequence -----------------------------------------------------------

    fn run(self: &Arc<Self>) -> HostResult {
        let on_prefix = fault(FaultCode::PrefixFailed);
        // Never two Wine sessions in one prefix. In the sandbox there is nothing
        // to find; without one this ends what a crash left behind.
        self.kill_wineserver();
        fs::create_dir_all(&self.cfg.prefix).map_err(|e| on_prefix(e.into()))?;
        self.prefix.scrub_ndis_driver().map_err(&on_prefix)?;
        if !self.prefix.has_radmin() {
            self.install_radmin()?;
        }
        self.prefix.take_identity().map_err(&on_prefix)?;
        self.step(Step::PreparingPrefix);
        self.prefix.install_components(&self.components()).map_err(&on_prefix)?;

        let mac = self.prefix.mac().map_err(&on_prefix)?;
        put_private(Path::new(MAC_FILE), &mac, 0o600).map_err(&on_prefix)?;
        self.step(Step::CreatingInterface);
        self.net(NetOp::Open { mac: prefix::format_mac(&mac) })?;
        self.start_bridge().map_err(fault(FaultCode::NetworkFailed))?;

        self.step(Step::ConfiguringAdapter);
        let guid = self.adapter_guid().map_err(&on_prefix)?;
        self.prefix.write_registry(&guid).map_err(&on_prefix)?;
        let imported = self
            .run_for(self.wine().args(["regedit", "/S", r"C:\linmin-setup.reg"]), Duration::from_secs(60))
            .map_err(&on_prefix)?;
        if !imported.success() {
            return Err(Fault::new(FaultCode::PrefixFailed, format!("regedit: {imported}")));
        }
        self.boot_wineserver().map_err(&on_prefix)?;
        self.watch_netsh();

        self.step(Step::StartingService);
        let _ = fs::remove_file(self.prefix.service_log());
        let mut service = self.start_service().map_err(fault(FaultCode::ServiceExited))?;
        self.serve_relays().map_err(fault(FaultCode::Internal))?;
        self.step(Step::Connecting);
        self.wait_ready(&mut service)?;

        let status = service.wait().map_err(|e| Fault::new(FaultCode::ServiceExited, e.to_string()))?;
        Err(self.service_exited(status))
    }

    fn components(&self) -> PathBuf {
        self.cfg.runtime.join("components")
    }

    fn install_radmin(&self) -> HostResult {
        let failed = fault(FaultCode::PrefixFailed);
        self.step(Step::CreatingPrefix);
        // Wine's own netsh for the installer: ours is not in the prefix yet.
        let overrides = ("WINEDLLOVERRIDES", "mscoree=;mshtml=;winemenubuilder.exe=d");
        self.run_for(self.command(&self.wine_bin("wineboot")).arg("--init").envs([overrides]), Duration::from_secs(180))
            .map_err(&failed)?;
        let mut graphics = self.wine();
        graphics.args(["reg", "add", r"HKCU\Software\Wine\Drivers", "/v", "Graphics", "/d", prefix::GRAPHICS, "/f"]);
        self.run_for(graphics.envs([overrides]), Duration::from_secs(60)).map_err(&failed)?;
        self.kill_wineserver();
        self.step(Step::InstallingRadmin);
        let status = self
            .run_for(
                self.wine().arg(&self.cfg.installer).args(["/VERYSILENT", "/NORESTART"]).envs([overrides]),
                Duration::from_secs(300),
            )
            .map_err(fault(FaultCode::InstallFailed))?;
        self.kill_wineserver();
        if !self.prefix.has_radmin() {
            return Err(Fault::new(
                FaultCode::InstallFailed,
                format!("the Radmin installer finished ({status}) without installing the service"),
            ));
        }
        self.prefix.no_early_service().map_err(&failed)?;
        // The installer registered the NDIS driver; see `scrub_ndis_driver`.
        self.prefix.scrub_ndis_driver().map_err(&failed)
    }

    fn start_bridge(&self) -> Result<()> {
        for f in FIFOS {
            let _ = fs::remove_file(f);
        }
        let bridge = self.command(&self.components().join("tap_bridge")).spawn().context("tap_bridge")?;
        *self.bridge.lock().unwrap() = Some(bridge);
        let deadline = Instant::now() + Duration::from_secs(5);
        while !FIFOS.iter().all(|f| Path::new(f).exists()) {
            let died = self.bridge.lock().unwrap().as_mut().and_then(|b| b.try_wait().ok()?);
            if let Some(status) = died {
                bail!("tap_bridge exited: {status}");
            }
            if Instant::now() > deadline {
                bail!("tap_bridge did not create its FIFOs");
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Ok(())
    }

    /// The GUID Wine gives the interface. Wine derives it from the interface
    /// index, which is the fallback when `wmic` does not list the adapter.
    fn adapter_guid(&self) -> Result<String> {
        let mut query = self.wine();
        query.args(["wmic", "path", "Win32_NetworkAdapter", "get", "Name,GUID"]).stdout(Stdio::piped());
        let mut child = query.spawn().context("wmic")?;
        let mut stdout = child.stdout.take().context("wmic output")?;
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let mut text = Vec::new();
            let _ = std::io::copy(&mut stdout, &mut text);
            let _ = tx.send(String::from_utf8_lossy(&text).into_owned());
        });
        let listed = rx.recv_timeout(Duration::from_secs(20)).ok();
        let _ = child.kill();
        let _ = child.wait();
        let from_wmic = listed.as_deref().and_then(|text| {
            let line = text.lines().find(|l| l.contains(crate::net::DEV))?;
            line.split_whitespace().find(|w| w.starts_with('{') && w.ends_with('}')).map(String::from)
        });
        match from_wmic {
            Some(guid) => Ok(guid),
            None => {
                let index = crate::net::index().context("the interface is gone")?;
                Ok(format!("{{{index:08X}-0000-0000-0000-4E6574446576}}"))
            }
        }
    }

    /// Copies a preload shim to `/tmp`: LD_PRELOAD cannot express a path with
    /// spaces, and the runtime may live in one.
    fn preload(&self, name: &str) -> Result<PathBuf> {
        let to = Path::new("/tmp").join(name);
        let shim = fs::read(self.components().join(name)).with_context(|| name.to_string())?;
        put_private(&to, &shim, 0o700)?;
        Ok(to)
    }

    /// Restarts wineserver with SO_REUSEPORT support, without which Radmin 2.1
    /// cannot connect to any peer. The sockets belong to wineserver, so the shim
    /// goes there, before the first Wine process of the session.
    fn boot_wineserver(&self) -> Result<()> {
        self.kill_wineserver();
        let shim = self.preload("rvpn_reuseport.so")?;
        let status =
            self.run_for(self.wineserver().arg("-p").env("LD_PRELOAD", shim), Duration::from_secs(10))?;
        if !status.success() {
            bail!("wineserver: {status}");
        }
        Ok(())
    }

    fn start_service(&self) -> Result<Child> {
        let shim = self.preload("rvpn_dnsfix.so")?;
        self.wine()
            .args(["rvpn_launcher.exe", "/run"])
            .current_dir(self.prefix.radmin_dir())
            .env("LD_PRELOAD", shim)
            .env("WINE_LARGE_ADDRESS_AWARE", "1")
            .spawn()
            .context("rvpn_launcher.exe")
    }

    fn wait_ready(&self, service: &mut Child) -> HostResult {
        let deadline = Instant::now() + READY_TIMEOUT;
        loop {
            let log = self.prefix.log_text();
            match read_log(&log) {
                LogState::Ready(ip) => {
                    self.net(NetOp::AddV4(ip))?;
                    self.emit(&Event::Ready(ip));
                    return Ok(());
                }
                LogState::TooOld(v) => return Err(Fault::new(FaultCode::UnsupportedVersion, v)),
                LogState::Waiting { connected } if Instant::now() > deadline => {
                    let (code, what) = if connected {
                        (FaultCode::ServiceNotReady, "connected, but the adapter never became ready")
                    } else {
                        (FaultCode::HandshakeRejected, "no answer from the Radmin servers")
                    };
                    return Err(Fault::new(code, format!("{what} in {} s", READY_TIMEOUT.as_secs())));
                }
                LogState::Waiting { .. } => {}
            }
            if let Ok(Some(status)) = service.try_wait() {
                return Err(self.service_exited(status));
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }

    fn service_exited(&self, status: ExitStatus) -> Fault {
        let log = self.prefix.log_text();
        let last = log.lines().rev().find(|l| l.contains("ERROR")).map(|l| format!(": {}", l.trim()));
        Fault::new(FaultCode::ServiceExited, format!("{status}{}", last.unwrap_or_default()))
    }

    // While running --------------------------------------------------------------

    fn watch_netsh(self: &Arc<Self>) {
        let _ = fs::remove_file(NETSH_FILE);
        let host = Arc::clone(self);
        std::thread::spawn(move || {
            let taken = format!("{NETSH_FILE}.linmin");
            loop {
                std::thread::sleep(Duration::from_millis(100));
                // Rename first, so a line written meanwhile starts a new file.
                if fs::rename(NETSH_FILE, &taken).is_err() {
                    continue;
                }
                for line in fs::read_to_string(&taken).unwrap_or_default().lines() {
                    match netsh::parse(line) {
                        Ok(ops) => {
                            for op in ops {
                                if let Err(f) = host.net(op) {
                                    eprintln!("[!] address change: {f}");
                                }
                            }
                        }
                        Err(cmd) => eprintln!("[!] unexpected netsh command refused: {cmd}"),
                    }
                }
            }
        });
    }

    /// Every connection to the relay socket gets its own `rvrelay.exe`, which
    /// ends with the connection.
    fn serve_relays(self: &Arc<Self>) -> Result<()> {
        put_private(Path::new(RELAY_FILE), RELAY, 0o700)?;
        let _ = fs::remove_file(&self.cfg.relay_socket);
        let listener = UnixListener::bind(&self.cfg.relay_socket).context("relay socket")?;
        let host = Arc::clone(self);
        std::thread::spawn(move || {
            for s in listener.incoming().flatten() {
                if let Err(e) = host.relay(s) {
                    eprintln!("[!] relay: {e:#}");
                }
            }
        });
        Ok(())
    }

    fn relay(&self, socket: UnixStream) -> Result<()> {
        let mut child = self
            .wine()
            .arg(RELAY_FILE)
            .current_dir(self.prefix.radmin_dir())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .context("rvrelay.exe")?;
        let mut to_wine = child.stdin.take().context("relay stdin")?;
        let mut from_wine = child.stdout.take().context("relay stdout")?;
        let mut reader = socket.try_clone()?;
        let mut writer = socket.try_clone()?;
        std::thread::spawn(move || {
            let _ = std::io::copy(&mut from_wine, &mut writer);
            let _ = socket.shutdown(std::net::Shutdown::Both);
        });
        std::thread::spawn(move || {
            let _ = std::io::copy(&mut reader, &mut to_wine);
            // The service blocks in ReadFile, so closing stdin is not enough.
            let _ = child.kill();
            let _ = child.wait();
        });
        Ok(())
    }

    /// Radmin's own window. An open or hidden one is replaced: there is no Wine
    /// tray to bring a minimised one back from.
    fn open_window(self: &Arc<Self>, display: &Display) {
        const GUI: &str = "RvRvpnGui.exe";
        const COOKIE: &str = "/tmp/linmin-xauthority";
        // Before the old one ends, so that its end is not taken for this one's.
        let number = self.windows.fetch_add(1, Ordering::SeqCst) + 1;
        let _ = self.run_for(self.wine().args(["taskkill", "/F", "/IM", GUI]), Duration::from_secs(5));
        if let Err(e) = put_private(Path::new(COOKIE), &display.xauthority, 0o600) {
            eprintln!("[!] {GUI}: {e:#}");
            return self.emit(&Event::WindowClosed);
        }
        let child = self
            .wine()
            // The session's own desktop started without a display, and a desktop
            // keeps its driver: the window gets one of its own.
            .args(["explorer", "/desktop=root", GUI])
            .current_dir(self.prefix.radmin_dir())
            .env("DISPLAY", &display.name)
            .env("XAUTHORITY", COOKIE)
            .env("LIBGL_ALWAYS_SOFTWARE", "1")
            .env("GALLIUM_DRIVER", "llvmpipe")
            .spawn();
        match child {
            Ok(mut child) => {
                let host = Arc::clone(self);
                std::thread::spawn(move || {
                    let _ = child.wait();
                    if host.windows.load(Ordering::SeqCst) == number {
                        host.emit(&Event::WindowClosed);
                    }
                });
            }
            Err(e) => {
                eprintln!("[!] {GUI}: {e}");
                self.emit(&Event::WindowClosed);
            }
        }
    }
}
