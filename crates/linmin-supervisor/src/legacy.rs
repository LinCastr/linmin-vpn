//! Ends a session that version 0.1.5 or older left running.
//!
//! Those versions ran the upstream launcher as a process of its own, which
//! outlived the app and an update of it. Nothing else could turn it off now.

use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use crate::ports;

/// Its own cleanup stops Wine; the same time that 0.1.5 gave it.
const GRACE: Duration = Duration::from_secs(20);

/// `pid_file` is where the old app noted its launcher.
pub fn end(pid_file: &Path, prefix: &Path) {
    let Some(pid) = fs::read_to_string(pid_file).ok().and_then(|s| s.trim().parse::<i32>().ok()) else { return };
    if pid > 1 && is_launcher(pid) {
        eprintln!("linmin-supervisor: ending the session of an older version");
        stop(pid);
        // Wine's server leaves the launcher's process group.
        for server in ports::wineservers(prefix) {
            unsafe { libc::kill(server, libc::SIGKILL) };
        }
    }
    let _ = fs::remove_file(pid_file);
}

fn words(pid: i32) -> Vec<String> {
    let line = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
    line.split(|&b| b == 0).map(|w| String::from_utf8_lossy(w).into_owned()).collect()
}

/// The number may belong to something else by now: only the launcher, started the
/// way the old app did and leading its own group, counts.
fn is_launcher(pid: i32) -> bool {
    let words = words(pid);
    ["--no-ui", "--no-broadcast-routes"].iter().all(|arg| words.iter().any(|w| w == arg))
        && unsafe { libc::getpgid(pid) } == pid
}

fn group(leader: i32) -> Vec<i32> {
    ports::processes().filter(|&pid| unsafe { libc::getpgid(pid) } == leader).collect()
}

fn stop(leader: i32) {
    // Only the script that cleans up gets the signal, as with Ctrl+C in it: its
    // helpers must live until it is done.
    let scripts: Vec<i32> =
        group(leader).into_iter().filter(|&p| words(p).iter().any(|w| w.ends_with("usr/bin/run.sh"))).collect();
    let targets = if scripts.is_empty() { vec![-leader] } else { scripts };
    for target in targets {
        unsafe { libc::kill(target, libc::SIGINT) };
    }
    let deadline = Instant::now() + GRACE;
    while is_launcher(leader) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(100));
    }
    // Whoever is left. Fails when nobody is.
    unsafe { libc::kill(-leader, libc::SIGKILL) };
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    use std::process::Command;

    fn sleeper(args: &[&str]) -> std::process::Child {
        let child =
            Command::new("sh").args(["-c", "sleep 60 & wait", "launcher"]).args(args).process_group(0).spawn().unwrap();
        // `spawn` may return a moment before /proc has the command line.
        while words(child.id() as i32).len() < 4 + args.len() {
            std::thread::sleep(Duration::from_millis(1));
        }
        child
    }

    #[test]
    fn only_the_old_launcher_is_ended() {
        let file = std::env::temp_dir().join(format!("linmin-launcher-{}.pid", std::process::id()));
        let nowhere = Path::new("/nonexistent");

        let mut other = sleeper(&["--no-ui"]);
        fs::write(&file, other.id().to_string()).unwrap();
        end(&file, nowhere);
        assert!(!file.exists());
        assert!(other.try_wait().unwrap().is_none(), "a stranger with that number lives on");
        unsafe { libc::kill(-(other.id() as i32), libc::SIGKILL) };
        other.wait().unwrap();

        let mut old = sleeper(&["--no-ui", "--no-broadcast-routes"]);
        let pid = old.id() as i32;
        fs::write(&file, format!("{pid}\n")).unwrap();
        // Reaped as the old app's parent would.
        let waiter = std::thread::spawn(move || old.wait().unwrap());
        end(&file, nowhere);
        assert!(waiter.join().unwrap().signal().is_some());
        assert!(!file.exists() && group(pid).iter().all(|&p| !is_launcher(p)));
    }
}
