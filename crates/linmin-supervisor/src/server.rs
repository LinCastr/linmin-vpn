//! Accept loop: one thread, one request and one answer per connection.

use std::fs::File;
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use linmin_ipc::{Fault, FaultCode, Request, Response, ensure_runtime_dir, read_message, socket_path, write_message};

use crate::session::Session;

/// A client that connects and says nothing does not get to hold a thread.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Set by SIGTERM/SIGINT (`systemctl stop`, logout).
static TERMINATED: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: libc::c_int) {
    TERMINATED.store(true, Ordering::Relaxed);
}

pub fn run() -> Result<()> {
    let dir = ensure_runtime_dir().context("runtime directory")?;
    let lock = File::create(dir.join("supervisor.lock"))?;
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        bail!("another supervisor is already running");
    }
    let handler = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
    unsafe {
        libc::signal(libc::SIGTERM, handler);
        libc::signal(libc::SIGINT, handler);
    }

    // The lock is ours, so a socket still on disk belongs to a dead process.
    let path = socket_path();
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).with_context(|| format!("bind {}", path.display()))?;

    let session = Arc::new(Session::new());
    {
        let session = Arc::clone(&session);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let session = Arc::clone(&session);
                std::thread::spawn(move || serve(&stream, &session));
            }
        });
    }
    while !session.finished() && !TERMINATED.load(Ordering::Relaxed) {
        session.tick();
        std::thread::sleep(Duration::from_millis(500));
    }
    let _ = std::fs::remove_file(&path);
    session.close();
    Ok(())
}

fn serve(stream: &UnixStream, session: &Arc<Session>) {
    let _ = stream.set_read_timeout(Some(REQUEST_TIMEOUT));
    let _ = stream.set_write_timeout(Some(REQUEST_TIMEOUT));
    let answer = if !same_user(stream) {
        Response::Error(Fault::new(FaultCode::NotAuthorized, "this supervisor serves another user"))
    } else {
        match read_message::<Request>(stream) {
            Ok(req) => session.handle(req).unwrap_or_else(Response::Error),
            Err(f) => Response::Error(f),
        }
    };
    let mut w = stream;
    let _ = write_message(&mut w, &answer);
}

/// The socket lives in a 0700 directory; this also holds if that ever changes.
fn same_user(stream: &UnixStream) -> bool {
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast(),
            &mut len,
        )
    };
    rc == 0 && cred.uid == unsafe { libc::getuid() }
}
