//! Accept loop: one thread, one request and one answer per connection.

use std::fs::File;
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use linmin_ipc::{Fault, FaultCode, Request, Response, ensure_runtime_dir, read_message, same_user, socket_path, write_message};

use crate::native::Native;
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

    if std::env::var_os("LINMIN_NATIVE").is_some() {
        serve_with(listener, path, Arc::new(Native::new()))
    } else {
        serve_with(listener, path, Arc::new(Session::new()))
    }
}

/// What the accept loop needs from either engine.
trait Engine: Send + Sync + 'static {
    fn request(self: &Arc<Self>, req: Request) -> Result<Response, Fault>;
    fn follow_latencies(&self);
    fn tick(&self);
    fn finished(&self) -> bool;
    fn close(&self);
}

macro_rules! engine {
    ($($engine:ty),*) => {$(
        impl Engine for $engine {
            fn request(self: &Arc<Self>, req: Request) -> Result<Response, Fault> {
                self.handle(req)
            }
            fn follow_latencies(&self) {
                <$engine>::follow_latencies(self)
            }
            fn tick(&self) {
                <$engine>::tick(self)
            }
            fn finished(&self) -> bool {
                <$engine>::finished(self)
            }
            fn close(&self) {
                <$engine>::close(self)
            }
        }
    )*};
}
engine!(Session, Native);

fn serve_with<E: Engine>(listener: UnixListener, path: std::path::PathBuf, session: Arc<E>) -> Result<()> {
    {
        let session = Arc::clone(&session);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let session = Arc::clone(&session);
                std::thread::spawn(move || serve(&stream, &session));
            }
        });
    }
    {
        let session = Arc::clone(&session);
        std::thread::spawn(move || session.follow_latencies());
    }
    while !session.finished() && !TERMINATED.load(Ordering::Relaxed) {
        session.tick();
        std::thread::sleep(Duration::from_millis(500));
    }
    let _ = std::fs::remove_file(&path);
    session.close();
    Ok(())
}

fn serve<E: Engine>(stream: &UnixStream, session: &Arc<E>) {
    let _ = stream.set_read_timeout(Some(REQUEST_TIMEOUT));
    let _ = stream.set_write_timeout(Some(REQUEST_TIMEOUT));
    let answer = if !same_user(stream) {
        Response::Error(Fault::new(FaultCode::NotAuthorized, "this supervisor serves another user"))
    } else {
        match read_message::<Request>(stream) {
            Ok(req) => session.request(req).unwrap_or_else(Response::Error),
            Err(f) => Response::Error(f),
        }
    };
    let mut w = stream;
    let _ = write_message(&mut w, &answer);
}
