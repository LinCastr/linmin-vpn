//! Serves the app over the socket from launchd. A session belongs to the
//! connection that opened it, and ends with it, even when the app crashed.

use std::net::Ipv4Addr;
use std::os::fd::{AsFd, FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use linmin_ipc::{Fault, FaultCode, HelperReply, HelperRequest, peer_uid, read_message, send_descriptor, write_message};

use super::feth::{self, Interface};
use super::filter::{self, Filter};

const IDLE_EXIT: Duration = Duration::from_secs(60);
const MAX_BLOCKED: usize = 64;
/// Connections at once. The app needs two.
const MAX_CLIENTS: u64 = 16;

static TERMINATED: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: libc::c_int) {
    TERMINATED.store(true, Ordering::Relaxed);
}

#[derive(Default)]
struct State {
    session: Option<Session>,
    clients: u64,
    last_call: Option<Instant>,
}

struct Session {
    owner: u64,
    // Dropped in this order: nothing is unblocked while the interface is there.
    _interface: Interface,
    filter: Filter,
    blocked_ports: Vec<u16>,
    blocked_peers: Vec<Ipv4Addr>,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.filter.clear();
    }
}

unsafe extern "C" {
    fn launch_activate_socket(name: *const libc::c_char, fds: *mut *mut libc::c_int, count: *mut usize) -> libc::c_int;
}

/// The socket named in our service file.
fn listener() -> Result<UnixListener> {
    let (mut fds, mut count) = (std::ptr::null_mut(), 0);
    // SAFETY: on success launchd gives an array of `count` descriptors that are
    // ours now, and which we free.
    unsafe {
        let error = launch_activate_socket(c"Listener".as_ptr(), &mut fds, &mut count);
        if error != 0 {
            bail!("only launchd starts this service: {}", std::io::Error::from_raw_os_error(error));
        }
        let mut sockets: Vec<OwnedFd> = (0..count).map(|i| OwnedFd::from_raw_fd(*fds.add(i))).collect();
        libc::free(fds.cast());
        sockets.pop().map(UnixListener::from).context("launchd gave no socket")
    }
}

/// Whoever is logged in at the screen, as polkit's "active session" on Linux.
/// The console belongs to root when that is nobody.
fn allowed(uid: u32) -> bool {
    uid == 0 || std::fs::metadata("/dev/console").is_ok_and(|console| console.uid() == uid)
}

pub fn serve() -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        bail!("must run as root; launchd starts it when needed");
    }
    let handler = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
    unsafe {
        libc::signal(libc::SIGTERM, handler);
        libc::signal(libc::SIGINT, handler);
    }
    let listener = listener()?;
    // launchd runs one of us at a time, so what is there now is from a crash.
    cleanup();
    let state = Arc::new(Mutex::new(State { last_call: Some(Instant::now()), ..State::default() }));
    {
        let state = Arc::clone(&state);
        std::thread::spawn(move || {
            static NEXT: AtomicU64 = AtomicU64::new(1);
            for stream in listener.incoming().flatten() {
                {
                    let mut s = state.lock().unwrap();
                    if s.clients >= MAX_CLIENTS {
                        continue;
                    }
                    s.clients += 1;
                }
                let state = Arc::clone(&state);
                std::thread::spawn(move || {
                    let client = NEXT.fetch_add(1, Ordering::Relaxed);
                    follow(&stream, client, &state);
                    let mut s = state.lock().unwrap();
                    if s.session.as_ref().is_some_and(|x| x.owner == client) {
                        s.session = None;
                    }
                    s.clients -= 1;
                    s.last_call = Some(Instant::now());
                });
            }
        });
    }
    loop {
        std::thread::sleep(Duration::from_millis(500));
        let mut s = state.lock().unwrap();
        let idle = s.session.is_none() && s.clients == 0 && s.last_call.is_none_or(|t| t.elapsed() > IDLE_EXIT);
        if idle || TERMINATED.load(Ordering::Relaxed) {
            s.session = None;
            return Ok(());
        }
    }
}

/// Puts back what a crashed service left behind.
pub fn cleanup() {
    feth::remove();
    Filter::default().clear();
}

/// Answers one client until it leaves.
fn follow(stream: &UnixStream, client: u64, state: &Mutex<State>) {
    let known = peer_uid(stream).is_some_and(allowed);
    while let Ok(request) = read_message::<HelperRequest>(stream) {
        let opening = matches!(request, HelperRequest::Open { .. });
        let mut frames = None;
        let result = if known || request == HelperRequest::Status {
            answer(request, client, &mut state.lock().unwrap(), &mut frames)
        } else {
            Err(Fault::new(FaultCode::NotAuthorized, "only for who is logged in at this Mac's screen"))
        };
        if opening && send_descriptor(stream, frames.as_ref().map(AsFd::as_fd)).is_err() {
            return;
        }
        let reply = result.map_or_else(HelperReply::Error, HelperReply::Done);
        let mut out = stream;
        if write_message(&mut out, &reply).is_err() {
            return;
        }
    }
}

fn answer(request: HelperRequest, client: u64, s: &mut State, frames: &mut Option<OwnedFd>) -> Result<String, Fault> {
    let failed = |e: anyhow::Error| Fault::new(FaultCode::NetworkFailed, format!("{e:#}"));
    let filtered = |e: anyhow::Error| Fault::new(FaultCode::FirewallFailed, format!("{e:#}"));
    let done = |()| String::new();
    match request {
        HelperRequest::Status => return Ok(env!("CARGO_PKG_VERSION").into()),
        HelperRequest::Open { mac } => {
            if s.session.as_ref().is_some_and(|x| x.owner != client) {
                return Err(Fault::new(FaultCode::InterfaceBusy, "another user of this Mac has the VPN on"));
            }
            s.session = None;
            let (interface, socket) = Interface::open(mac).map_err(failed)?;
            *frames = Some(socket);
            s.session = Some(Session {
                owner: client,
                _interface: interface,
                filter: Filter::default(),
                blocked_ports: Vec::new(),
                blocked_peers: Vec::new(),
            });
            return Ok(String::new());
        }
        _ => {}
    }
    let session = s.session.as_mut().filter(|x| x.owner == client);
    let session = session.ok_or_else(|| Fault::new(FaultCode::NotAuthorized, "the session is not yours"))?;
    let refused = |what: &str| Fault::new(FaultCode::BadRequest, format!("up to {MAX_BLOCKED} {what}"));
    match request {
        HelperRequest::AddV4(ip) => feth::add_v4(ip).map(done).map_err(failed),
        HelperRequest::AddV6(ip) => feth::add_v6(ip).map(done).map_err(failed),
        HelperRequest::SetMtu { mtu } => feth::set_mtu(mtu).map(done).map_err(failed),
        HelperRequest::PrioritizeRoute { on: true } => feth::route().map(done).map_err(failed),
        HelperRequest::SetFirewall { open: true } => filter::firewall().map_err(filtered),
        HelperRequest::BlockPorts { ports } => {
            if ports.len() > MAX_BLOCKED || ports.contains(&0) {
                return Err(refused("ports from 1 to 65535"));
            }
            session.filter.block(&ports, &session.blocked_peers).map_err(filtered)?;
            session.blocked_ports = ports;
            Ok(String::new())
        }
        HelperRequest::BlockPeers { peers } => {
            if peers.len() > MAX_BLOCKED || peers.iter().any(|p| p.octets()[0] != 26) {
                return Err(refused("addresses in 26.0.0.0/8"));
            }
            session.filter.block(&session.blocked_ports, &peers).map_err(filtered)?;
            session.blocked_peers = peers;
            Ok(String::new())
        }
        HelperRequest::Close => {
            s.session = None;
            Ok(String::new())
        }
        HelperRequest::PrioritizeRoute { on: false } | HelperRequest::SetFirewall { open: false } => Ok(String::new()),
        HelperRequest::Status | HelperRequest::Open { .. } => unreachable!("answered above"),
    }
}

#[cfg(test)]
mod tests {
    use linmin_ipc::{HELPER_SOCKET, receive_descriptor};

    use super::*;

    /// The installed service, started by launchd. CI installs it first.
    #[test]
    #[ignore = "needs root and the installed service, and changes the network"]
    fn a_session_ends_with_its_connection() {
        let exists = || crate::run::run("ifconfig", &[super::super::DEV]).is_ok();
        let mut stream = UnixStream::connect(HELPER_SOCKET).unwrap();
        let mut call = |request| {
            write_message(&mut stream, &request).unwrap();
            let frames = matches!(request, HelperRequest::Open { .. }).then(|| receive_descriptor(&stream).unwrap());
            (read_message::<HelperReply>(&stream).unwrap(), frames.flatten())
        };
        let done = HelperReply::Done(String::new());
        assert_eq!(call(HelperRequest::Status).0, HelperReply::Done(env!("CARGO_PKG_VERSION").into()));
        assert!(matches!(call(HelperRequest::SetMtu { mtu: 1400 }).0, HelperReply::Error(_)), "no session yet");
        let (reply, frames) = call(HelperRequest::Open { mac: [2, 26, 26, 0, 0, 1] });
        assert_eq!((reply, frames.is_some()), (done.clone(), true));
        assert_eq!(call(HelperRequest::AddV4([26, 0, 0, 1].into())).0, done);
        assert!(matches!(call(HelperRequest::AddV4([10, 0, 0, 1].into())).0, HelperReply::Error(_)));
        assert!(exists());

        let mut other = UnixStream::connect(HELPER_SOCKET).unwrap();
        write_message(&mut other, &HelperRequest::Open { mac: [2; 6] }).unwrap();
        assert!(receive_descriptor(&other).unwrap().is_none(), "somebody else has it");

        drop(stream);
        let deadline = Instant::now() + Duration::from_secs(10);
        while exists() {
            assert!(Instant::now() < deadline, "the interface outlives its connection");
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}
