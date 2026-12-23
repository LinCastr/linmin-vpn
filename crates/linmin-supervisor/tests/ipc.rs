//! Drives a real supervisor process over its socket, in a throwaway home. No
//! Wine, network or privileges needed: this covers the boundary itself.

use std::io::Write;
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use linmin_ipc::{FaultCode, NetworkId, Options, Phase, Request, Response, Runtime, read_message, write_message};

struct Supervisor {
    dir: PathBuf,
    child: Child,
}

impl Supervisor {
    fn start(name: &str) -> Self {
        Self::start_in(name, |_| {})
    }

    /// `prepare` gets the home before the supervisor starts.
    fn start_in(name: &str, prepare: impl FnOnce(&std::path::Path)) -> Self {
        let dir = std::env::temp_dir().join(format!("linmin-ipc-{name}-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("run")).unwrap();
        prepare(&dir);
        let mut me = Self { child: Self::command(&dir).spawn().unwrap(), dir };
        me.wait(|me| UnixStream::connect(me.socket()).is_ok());
        me
    }

    fn command(dir: &std::path::Path) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_linmin-supervisor"));
        c.env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", dir)
            .env("XDG_RUNTIME_DIR", dir.join("run"))
            .stdin(Stdio::null());
        c
    }

    fn socket(&self) -> PathBuf {
        self.dir.join("run/linmin-vpn/supervisor.sock")
    }

    fn call(&self, req: &Request) -> Response {
        let mut s = UnixStream::connect(self.socket()).unwrap();
        write_message(&mut s, req).unwrap();
        read_message(&s).unwrap()
    }

    fn raw(&self, bytes: &[u8]) -> Response {
        let mut s = UnixStream::connect(self.socket()).unwrap();
        s.write_all(bytes).unwrap();
        s.shutdown(Shutdown::Write).unwrap();
        read_message(&s).unwrap()
    }

    fn wait(&mut self, done: impl Fn(&mut Self) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !done(self) {
            assert!(Instant::now() < deadline, "timed out");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Supervisor {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn fault(r: Response) -> FaultCode {
    match r {
        Response::Error(f) => f.code,
        other => panic!("expected a fault, got {other:?}"),
    }
}

#[test]
fn a_fresh_supervisor_reports_off_and_a_missing_runtime() {
    let s = Supervisor::start("fresh");
    let Response::Snapshot(snap) = s.call(&Request::Snapshot) else { panic!() };
    assert_eq!(snap.phase, Phase::Off);
    assert_eq!((snap.runtime, snap.runtime_outdated), (Runtime::Missing, false));
    assert_eq!(snap.networks, None);
    assert_eq!(fault(s.call(&Request::Start(Options::default()))), FaultCode::RuntimeMissing);
}

#[test]
fn the_runtime_of_an_earlier_version_is_told_apart_and_kept() {
    let old = |dir: &std::path::Path| dir.join(".local/share/linmin-vpn/runtime/0.0.1");
    let s = Supervisor::start_in("outdated", |dir| std::fs::create_dir_all(old(dir)).unwrap());
    let Response::Snapshot(snap) = s.call(&Request::Snapshot) else { panic!() };
    assert_eq!((snap.runtime, snap.runtime_outdated), (Runtime::Missing, true));
    assert_eq!(fault(s.call(&Request::Start(Options::default()))), FaultCode::RuntimeMissing);
    // It goes only once the new one is there.
    assert!(old(&s.dir).is_dir());
}

#[test]
fn network_commands_need_a_connection() {
    let s = Supervisor::start("offline");
    let join = Request::JoinNetwork { name: "room".into(), password: "secret".into(), public: false };
    assert_eq!(fault(s.call(&join)), FaultCode::NotConnected);
    let leave = Request::LeaveNetwork { id: NetworkId([1; 16]) };
    assert_eq!(fault(s.call(&leave)), FaultCode::NotConnected);
    let chat = Request::Chat { with: linmin_ipc::ChatWith::Node(1) };
    assert_eq!(fault(s.call(&chat)), FaultCode::NotConnected);
}

#[test]
fn bad_clients_get_an_answer_and_do_no_harm() {
    let s = Supervisor::start("bad");
    assert_eq!(fault(s.raw(b"garbage\n")), FaultCode::BadRequest);
    assert_eq!(fault(s.raw(b"{\"v\":1,\"method\":\"hel")), FaultCode::BadRequest);
    assert_eq!(fault(s.raw(b"{\"v\":2,\"method\":\"hello\"}\n")), FaultCode::ProtocolMismatch);
    drop(UnixStream::connect(s.socket()).unwrap());
    // A client that never speaks must not block the others.
    let _silent = UnixStream::connect(s.socket()).unwrap();
    for _ in 0..200 {
        assert!(matches!(s.call(&Request::Hello), Response::Hello { .. }));
    }
}

#[test]
fn only_one_runs_and_shutdown_is_clean() {
    let mut s = Supervisor::start("single");
    let second = Supervisor::command(&s.dir).output().unwrap();
    assert!(!second.status.success());
    assert!(String::from_utf8_lossy(&second.stderr).contains("already running"));

    assert_eq!(s.call(&Request::Shutdown), Response::Done);
    s.wait(|s| s.child.try_wait().unwrap().is_some());
    assert!(!s.socket().exists());
}
