//! Client side: finding, starting and calling the supervisor.

use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::{Fault, FaultCode, Request, Response, read_message, same_user, socket_path, write_message};

/// The systemd user units installed by desktop packages and the headless bundle.
const UNIT: &str = "linmin-vpn-supervisor.service";
const HEADLESS_UNIT: &str = "linmin-vpn-headless-supervisor.service";
const HEADLESS_BIN: &str = "/usr/local/lib/linmin-vpn/linmin-supervisor";
const BINARY: &str = "linmin-supervisor";

/// Commands the service answers can take 15 s; leave room for that.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(20);

fn unavailable(e: impl std::fmt::Display) -> Fault {
    Fault::new(FaultCode::SupervisorUnavailable, format!("supervisor: {e}"))
}

/// Sends one request and waits for its answer. Service-side failures come back
/// as `Err`, so callers have a single error path.
pub fn call(req: &Request) -> Result<Response, Fault> {
    call_timeout(req, DEFAULT_TIMEOUT)
}

pub fn call_timeout(req: &Request, timeout: Duration) -> Result<Response, Fault> {
    let mut s = UnixStream::connect(socket_path()).map_err(unavailable)?;
    // Requests carry passwords. Without a session runtime directory the socket is
    // under `/tmp`, where another user may have put one first.
    if !same_user(&s) {
        return Err(Fault::new(FaultCode::NotAuthorized, "the supervisor socket belongs to another user"));
    }
    s.set_read_timeout(Some(timeout)).map_err(unavailable)?;
    s.set_write_timeout(Some(timeout)).map_err(unavailable)?;
    write_message(&mut s, req).map_err(unavailable)?;
    match read_message(&s)? {
        Response::Error(f) => Err(f),
        r => Ok(r),
    }
}

pub fn is_running() -> bool {
    UnixStream::connect(socket_path()).is_ok()
}

/// Makes sure a supervisor of this protocol version is listening, starting one
/// if needed. A leftover one from before an update is asked to leave first; it
/// refuses while the VPN is on, and then that is the error reported.
pub fn ensure_running() -> Result<(), Fault> {
    static REPLACED: AtomicBool = AtomicBool::new(false);
    match call_timeout(&Request::Hello, Duration::from_secs(3)) {
        Ok(Response::Hello { version }) if version == env!("CARGO_PKG_VERSION") => return Ok(()),
        // Same protocol, other release: replace it when idle, else keep it. Once:
        // if the next one differs too, that is the one installed.
        Ok(_) if REPLACED.load(Ordering::Relaxed) => return Ok(()),
        Ok(_) => match call_timeout(&Request::Shutdown, Duration::from_secs(3)) {
            Ok(_) => {
                REPLACED.store(true, Ordering::Relaxed);
                wait_until(|| !is_running())?;
            }
            Err(_) => return Ok(()),
        },
        Err(e) if e.code == FaultCode::SupervisorUnavailable => {}
        Err(e) => return Err(e),
    }
    if !start_unit() {
        spawn()?;
    }
    wait_until(is_running)
}

fn wait_until(done: impl Fn() -> bool) -> Result<(), Fault> {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !done() {
        if Instant::now() > deadline {
            return Err(unavailable("did not start or stop in time (see `journalctl --user`)"));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(())
}

/// Prefers the systemd unit: its cgroup and journal make the session easy to
/// inspect. An explicit `LINMIN_SUPERVISOR` always wins (development).
fn start_unit() -> bool {
    if std::env::var_os("LINMIN_SUPERVISOR").is_some() {
        return false;
    }
    // A copy in the user's home has its own supervisor and may be another version.
    if !same_data_home() {
        return false;
    }
    let ours = find_component(BINARY).and_then(|p| p.canonicalize().ok());
    let unit = match ours.as_deref() {
        Some(bin) if bin == std::path::Path::new(HEADLESS_BIN) => HEADLESS_UNIT,
        Some(bin) if !["/usr/lib", "/usr/libexec"].iter().any(|dir| bin.starts_with(dir)) => return false,
        _ => UNIT,
    };
    Command::new("systemctl")
        .args(["--user", "--quiet", "start", unit])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Whether the unit would look for the data folder where we would. It does not
/// get our environment, and in another place it would set up a new Radmin identity.
fn same_data_home() -> bool {
    let manager = Command::new("systemctl").args(["--user", "show-environment"]).stderr(Stdio::null()).output();
    let ours = std::env::var("XDG_DATA_HOME").ok();
    manager.is_ok_and(|out| out.status.success() && data_home_in(&String::from_utf8_lossy(&out.stdout)) == ours.as_deref())
}

fn data_home_in(environment: &str) -> Option<&str> {
    environment.lines().find_map(|line| line.strip_prefix("XDG_DATA_HOME="))
}

/// Finds one of the programs that ship with the app.
pub fn find_component(name: &str) -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    [
        dir.join(name),
        dir.join("../lib/linmin-vpn").join(name),
        PathBuf::from("/usr/lib/linmin-vpn").join(name),
        PathBuf::from("/usr/libexec/linmin-vpn").join(name),
    ]
    .into_iter()
    .find(|p| p.is_file())
}

/// Starts the supervisor directly, in a session of its own so it outlives us.
fn spawn() -> Result<(), Fault> {
    let bin = std::env::var_os("LINMIN_SUPERVISOR")
        .map(PathBuf::from)
        .or_else(|| find_component(BINARY))
        .ok_or_else(|| unavailable(format!("{BINARY} is not installed next to linmin-vpn")))?;
    let mut cmd = Command::new(&bin);
    cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    unsafe {
        cmd.pre_exec(|| if libc::setsid() < 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) });
    }
    let mut child = cmd.spawn().map_err(|e| unavailable(format!("{}: {e}", bin.display())))?;
    std::thread::spawn(move || child.wait());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_managers_data_home() {
        assert_eq!(data_home_in("HOME=/home/a\nXDG_DATA_HOME=/data/share\n"), Some("/data/share"));
        assert_eq!(data_home_in("HOME=/home/a\nMY_XDG_DATA_HOME=/x\n"), None);
    }

    #[test]
    fn a_socket_of_this_user_is_trusted() {
        let (a, _b) = UnixStream::pair().unwrap();
        assert!(same_user(&a));
    }
}
