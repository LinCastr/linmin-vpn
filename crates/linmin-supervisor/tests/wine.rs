//! End to end with the real runtime: a fresh prefix, the Radmin installer, the
//! service, the relay and teardown. Slow (minutes) and needs two files, so it
//! only runs when asked:
//!
//! ```sh
//! LINMIN_E2E_RUNTIME=/path/to/runtime LINMIN_E2E_INSTALLER=/path/to/Radmin_VPN_….exe \
//!     cargo test -p linmin-supervisor --test wine -- --ignored --nocapture
//! ```
//!
//! Everything runs in its own user and network namespace with no way out, so no
//! root is needed and no machine gets registered with Radmin.

use std::io::{Read, Write};
use std::os::unix::fs::symlink;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use linmin_ipc::{Extra, Fault, FaultCode, Finding, Nat, Notice, Options, Phase, Request, Response, Runtime, Snapshot, read_message, write_message};

struct Session {
    dir: PathBuf,
    child: Child,
}

fn required(var: &str) -> PathBuf {
    std::env::var_os(var).unwrap_or_else(|| panic!("set {var}")).into()
}

impl Session {
    fn start(name: &str, sandboxed: bool) -> Self {
        let installer = required("LINMIN_E2E_INSTALLER");
        let dir = std::env::temp_dir().join(format!("linmin-e2e-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for sub in ["run", "bin", "data/radmin-vpn-linux", "data/linmin-vpn"] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
        }
        let file = installer.file_name().unwrap();
        std::fs::copy(&installer, dir.join("data/radmin-vpn-linux").join(file)).unwrap();
        // The real linmin-vpnd on a private bus; see that program.
        let supervisor = Path::new(env!("CARGO_BIN_EXE_linmin-supervisor"));
        let bus = supervisor.with_file_name("examples/test-bus");
        assert!(bus.exists() && supervisor.with_file_name("linmin-vpnd").exists(), "run `cargo build --workspace --bins --examples` first");
        if !sandboxed {
            // A system that forbids user namespaces, as far as we can tell.
            symlink("/bin/false", dir.join("bin/bwrap")).unwrap();
        }

        let child = Command::new("unshare")
            .args(["--user", "--map-root-user", "--net", "--mount", "--pid", "--fork", "--kill-child"])
            // sysfs shows the network namespace it was mounted from.
            .args(["sh", "-c", "mount -t sysfs sysfs /sys && mount -t proc proc /proc && exec \"$0\" \"$@\""])
            .args([&bus, &dir, supervisor])
            .env_clear()
            .env("PATH", format!("{}:/usr/bin:/bin:/usr/sbin:/sbin", dir.join("bin").display()))
            .env("HOME", &dir)
            .env("XDG_DATA_HOME", dir.join("data"))
            .env("XDG_RUNTIME_DIR", dir.join("run"))
            .env("LINMIN_RUNTIME_DIR", required("LINMIN_E2E_RUNTIME"))
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        let me = Self { dir, child };
        me.wait("the supervisor", 10, || UnixStream::connect(me.socket()).is_ok());
        me
    }

    /// Runs a command in the session's network, as its root.
    fn inside(&self, command: &str) {
        let children = format!("/proc/{0}/task/{0}/children", self.child.id());
        let child = std::fs::read_to_string(children).unwrap();
        let status = Command::new("nsenter")
            .args(["--target", child.trim(), "--user", "--net", "--preserve-credentials", "sh", "-c", command])
            .status()
            .unwrap();
        assert!(status.success());
    }

    fn socket(&self) -> PathBuf {
        self.dir.join("run/linmin-vpn/supervisor.sock")
    }

    fn call(&self, req: &Request) -> Response {
        let mut s = UnixStream::connect(self.socket()).unwrap();
        write_message(&mut s, req).unwrap();
        read_message(&s).unwrap()
    }

    fn snapshot(&self) -> Snapshot {
        match self.call(&Request::Snapshot) {
            Response::Snapshot(s) => *s,
            other => panic!("{other:?}"),
        }
    }

    fn phase(&self) -> Phase {
        self.snapshot().phase
    }

    fn wait(&self, what: &str, seconds: u64, done: impl Fn() -> bool) {
        let start = Instant::now();
        while !done() {
            let log = std::fs::read_to_string(self.dir.join("data/linmin-vpn/session.log"));
            assert!(
                start.elapsed() < Duration::from_secs(seconds),
                "timed out waiting for {what}; session log:\n{}",
                log.unwrap_or_default()
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        eprintln!("{what}: {:.1} s", start.elapsed().as_secs_f32());
    }

    fn wait_service(&self, seconds: u64) {
        let relay = self.dir.join("run/linmin-vpn/session/relay.sock");
        self.wait("the service", seconds, || {
            if let Phase::Failed(f) = self.phase() {
                panic!("{f:?}");
            }
            relay.exists()
        });
    }

    /// Opens a relay and waits for the service to say something through it.
    fn relay_answers(&self) -> bool {
        let relay = self.dir.join("run/linmin-vpn/session/relay.sock");
        let Ok(mut s) = UnixStream::connect(relay) else { return false };
        s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
        matches!(s.read(&mut [0u8; 512]), Ok(n) if n > 0)
    }

    fn stop(&self) {
        assert_eq!(self.call(&Request::Stop), Response::Done);
        self.wait("teardown", 25, || self.phase() == Phase::Off);
        self.assert_clean();
    }

    fn assert_clean(&self) {
        assert_eq!(self.leftovers(), Vec::<String>::new());
        assert!(!self.dir.join("run/linmin-vpn/session").exists());
    }

    fn kill_service(&self) {
        let found: Vec<_> = self.processes().into_iter().filter(|(_, line)| line.contains("RvControlSvc.exe")).collect();
        assert!(!found.is_empty(), "{:?}", self.processes());
        for (pid, _) in found {
            assert!(Command::new("kill").args(["-9", &pid]).status().unwrap().success());
        }
    }

    fn leftovers(&self) -> Vec<String> {
        self.processes().into_iter().map(|(_, line)| line).collect()
    }

    /// What belongs to this session's prefix or sandbox: process ids and command lines.
    fn processes(&self) -> Vec<(String, String)> {
        let marker = self.dir.to_string_lossy().into_owned();
        std::fs::read_dir("/proc")
            .unwrap()
            .flatten()
            .filter(|e| {
                std::fs::read(e.path().join("environ"))
                    .is_ok_and(|env| String::from_utf8_lossy(&env).contains(&format!("WINEPREFIX={marker}")))
            })
            .map(|e| {
                let line = std::fs::read_to_string(e.path().join("cmdline")).unwrap_or_default();
                (e.file_name().to_string_lossy().into_owned(), line)
            })
            .collect()
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
#[ignore = "needs the runtime and the Radmin installer"]
fn from_nothing_to_teardown_and_back() {
    let s = Session::start("cycle", true);
    let snap = s.snapshot();
    assert!(matches!(snap.runtime, Runtime::Ready { .. }));
    assert_eq!(snap.notices, [], "this test needs bubblewrap");

    let options = Options { blocked_ports: vec![8080], ..Options::default() };
    assert_eq!(s.call(&Request::Start(options)), Response::Done);
    s.wait_service(300);
    let prefix = s.dir.join("data/radmin-vpn-linux/wineprefix");
    assert!(prefix.join("drive_c/Program Files (x86)/Radmin VPN/RvControlSvc.exe").is_file());
    let mac = std::fs::read(prefix.join("radmin_mac")).unwrap();

    // The relay comes and goes many times in a session.
    s.wait("the first relay", 60, || s.relay_answers());
    for _ in 0..3 {
        assert!(s.relay_answers(), "the relay did not come back");
    }

    // The part only the real servers can do: say who we are. The service writes
    // at its own offset, so wait for the last line it has to say.
    let path = prefix.join("drive_c/ProgramData/Famatech/Radmin VPN/service.log");
    let enabled: Vec<u8> = "adapter enabled".encode_utf16().flat_map(u16::to_le_bytes).collect();
    s.wait("the adapter", 30, || {
        std::fs::read(&path).unwrap().windows(enabled.len()).any(|w| w == enabled)
    });
    let mut log = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
    let lines = "INFO\tRegistered as 7/26.1.2.3.\r\nINFO\tVPN adapter ready\r\n";
    log.write_all(&lines.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<_>>()).unwrap();
    s.wait("the VPN", 10, || s.phase() == Phase::On);
    assert_eq!(s.snapshot().ip, Some("26.1.2.3".parse().unwrap()));
    // Nothing filters in this namespace, and offline Radmin opens no port.
    s.wait("the firewall", 10, || s.snapshot().firewall == Extra::Active("no firewall".into()));
    s.wait("the port mapping", 30, || !matches!(s.snapshot().port_mapping, Extra::Off | Extra::Working));
    let Extra::Failed(f) = s.snapshot().port_mapping else { panic!("a router?") };
    assert_eq!(f.code, FaultCode::NoOpenPort, "{f}");

    s.wait("the blocked port", 10, || s.snapshot().blocked == Extra::Active("8080".into()));
    // Allowed everywhere by systemd, but not in a new namespace. The kernel answers
    // for our own address.
    s.inside("echo 0 0 >/proc/sys/net/ipv4/ping_group_range && ip link set lo up");
    let ping = s.call(&Request::Ping { ip: "26.1.2.3".parse().unwrap() });
    assert!(matches!(ping, Response::Ping(Some(ms)) if ms < 100.0), "{ping:?}");
    let refused = s.call(&Request::ResetRadmin { keep_identity: true });
    assert!(matches!(refused, Response::Error(_)), "not while it is on");
    let Response::Logs(logs) = s.call(&Request::Logs) else { panic!("no logs") };
    assert!(logs[0].text.contains("Connecting") && logs[1].text.contains("Registered as 7/26.1.2.3"));

    // The health check: all well here, except for having no internet.
    let start = Instant::now();
    let health = |req: &Request| match s.call(req) {
        Response::Health(h) => h,
        other => panic!("{other:?}"),
    };
    let found = health(&Request::CheckHealth);
    eprintln!("the health check: {:.1} s", start.elapsed().as_secs_f32());
    let expected = [
        Finding::Interface { up: true, mtu: 1500 },
        Finding::Address(Some("26.1.2.3".parse().unwrap())),
        Finding::RadminService { answers: true },
        Finding::Isolation { active: true },
        Finding::Route { elsewhere: None },
        Finding::Firewall(Extra::Active("no firewall".into())),
        Finding::PortMapping(Extra::Failed(f)),
        Finding::Nat(Nat::Unknown),
        Finding::Blocked(Extra::Active("8080".into())),
    ];
    assert_eq!(found.findings, expected);

    // Someone else takes the route; the fix takes it back.
    let steal = "ip link add other type dummy && ip addr add 10.9.9.9/24 dev other && ip link set other up && \
                 ip route add 26.0.0.0/9 via 10.9.9.1 && ip route add 26.128.0.0/9 via 10.9.9.1";
    s.inside(steal);
    let stolen = Finding::Route { elsewhere: Some("10.9.9.9".parse().unwrap()) };
    assert!(health(&Request::CheckHealth).findings.contains(&stolen));
    assert!(health(&Request::Tune).findings.contains(&Finding::Route { elsewhere: None }));

    // From one network to another: the service connects again.
    let says = |text: &str| {
        let text: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        std::fs::read(&path).unwrap_or_default().windows(text.len()).any(|w| w == text)
    };
    assert!(!says("Switched Off") && !s.snapshot().reconnecting);
    s.inside("ip route add default via 10.9.9.1");
    std::thread::sleep(Duration::from_secs(5));
    assert!(!says("Switched Off"), "a first network is no change");
    s.inside("ip addr add 10.9.9.10/24 dev other && ip route replace default via 10.9.9.1 src 10.9.9.10");
    s.wait("switching off and on", 15, || says("Switched Off"));
    assert!(s.snapshot().reconnecting);
    let lines = "INFO\tConnected to server (1)\r\n";
    log.write_all(&lines.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<_>>()).unwrap();
    s.wait("the servers again", 5, || !s.snapshot().reconnecting);
    assert_eq!(s.phase(), Phase::On);

    // The service dies: a new session starts by itself, and the user can end it.
    s.kill_service();
    s.wait("the end of the session", 30, || {
        let now = s.snapshot();
        assert!(!matches!(now.phase, Phase::Failed(_) | Phase::Off), "{:?}", now.phase);
        matches!(now.phase, Phase::Starting(_)) && now.reconnecting
    });
    s.wait_service(90);
    assert!(s.snapshot().reconnecting);
    s.stop();

    // Again, on the existing prefix, as the same machine.
    assert_eq!(s.call(&Request::Start(Options::default())), Response::Done);
    s.wait_service(60);
    assert_eq!(std::fs::read(prefix.join("radmin_mac")).unwrap(), mac);
    s.stop();
    reset_and_back(&s, &prefix, &mac);
}

/// A new installation that is the same machine to Radmin, and the old one again.
fn reset_and_back(s: &Session, prefix: &Path, mac: &[u8]) {
    let hive = prefix.join("system.reg");
    // What the servers would have given it, in the sizes they use: the service
    // must take them for a registration it made itself.
    let password = "\"ServerPassword\"=hex:0a,0b,0c,0d,0e,0f,10,11,12,13,14,15,16,17,18,19,1a,1b,1c,1d";
    let values = [
        "\"Alias\"=\"RESET-TEST\"",
        "\"IPv4\"=dword:1a010203",
        "\"IPv6\"=hex:fd,fd,00,00,00,00,00,00,00,00,00,00,1a,01,02,03",
        "\"RID\"=hex(b):07,00,00,00,00,00,00,00",
    ];
    let key = r"[Software\\Wow6432Node\\Famatech\\RadminVPN\\1.0";
    let given = format!("\n{key}] 1\n{}\n\n{key}\\\\Registration] 1\n{password}\n", values.join("\n"));
    std::fs::OpenOptions::new().append(true).open(&hive).unwrap().write_all(given.as_bytes()).unwrap();
    let text = std::fs::read_to_string(&hive).unwrap();
    let machine = text.lines().find(|l| l.starts_with("\"MachineGuid\"=")).expect("a machine id").to_string();
    std::fs::write(prefix.join("old"), "").unwrap();
    assert!(!s.snapshot().can_undo_reset);
    assert_eq!(s.call(&Request::ResetRadmin { keep_identity: true }), Response::Done);
    assert!(s.snapshot().can_undo_reset);
    assert!(!hive.exists());

    assert_eq!(s.call(&Request::Start(Options::default())), Response::Done);
    s.wait_service(300);
    s.wait("the relay after a reset", 60, || s.relay_answers());
    s.stop();
    let Response::Logs(logs) = s.call(&Request::Logs) else { panic!("no logs") };
    assert!(logs[1].text.contains("RID: 7") && logs[1].text.contains("IP: 26.1.2.3"), "{}", logs[1].text);
    // Wine has read the registry and written it anew by now.
    let new = std::fs::read_to_string(&hive).unwrap().replace("\\\n  ", "");
    for kept in values.into_iter().chain([password, &machine]) {
        let found: Vec<_> = new.lines().filter(|l| l.starts_with(&kept[..5])).collect();
        assert_eq!(new.matches(kept).count(), 1, "{kept}: {found:?}");
    }
    assert_eq!(std::fs::read(prefix.join("radmin_mac")).unwrap(), mac);
    assert!(!prefix.join("old").exists() && !prefix.join("radmin_identity").exists());

    assert_eq!(s.call(&Request::UndoReset), Response::Done);
    assert!(prefix.join("old").exists());
    let snapshot = s.snapshot();
    assert!(!snapshot.can_undo_reset && matches!(snapshot.runtime, Runtime::Ready { .. }));
}

/// No network at all must end in an explanation, not in a hang. Without a
/// sandbox, to cover that path too: it must be announced, and clean up as well.
#[test]
#[ignore = "needs the runtime and the Radmin installer"]
fn unreachable_servers_are_reported() {
    let s = Session::start("unreachable", false);
    assert_eq!(s.snapshot().notices, [Notice::NoSandbox]);
    assert_eq!(s.call(&Request::Start(Options::default())), Response::Done);
    s.wait("the failure", 300, || matches!(s.phase(), Phase::Failed(_)));
    let Phase::Failed(Fault { code, message }) = s.phase() else { unreachable!() };
    assert_eq!(code, FaultCode::HandshakeRejected, "{message}");
    s.assert_clean();
}

/// A runtime with one file changed must not run.
#[test]
#[ignore = "needs the runtime and the Radmin installer"]
fn a_damaged_runtime_is_refused() {
    let good = required("LINMIN_E2E_RUNTIME");
    let bad = std::env::temp_dir().join(format!("linmin-e2e-bad-{}", std::process::id()));
    std::fs::create_dir_all(bad.join("components")).unwrap();
    symlink(good.join("wine"), bad.join("wine")).unwrap();
    for f in std::fs::read_dir(good.join("components")).unwrap().flatten() {
        std::fs::copy(f.path(), bad.join("components").join(f.file_name())).unwrap();
    }
    std::fs::write(bad.join("components/tap_bridge"), "not it").unwrap();
    let verify = Command::new(env!("CARGO_BIN_EXE_linmin-supervisor"))
        .args(["runtime", "verify"])
        .env("LINMIN_RUNTIME_DIR", &bad)
        .env("XDG_DATA_HOME", &bad)
        .output()
        .unwrap();
    std::fs::remove_dir_all(&bad).unwrap();
    assert!(!verify.status.success());
    let error = String::from_utf8_lossy(&verify.stderr);
    assert!(error.contains("tap_bridge does not match"), "{error}");
}
