//! Runs the system's own network tools, with fixed names and typed arguments.

use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};

/// Not the caller's PATH: this process is root.
const PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin:/run/current-system/sw/bin";

/// Where the legacy `iptables` keeps its lock. It creates the file when nobody did
/// since the start of the system.
const LOCK: &str = "/run/xtables.lock";

/// Our unit shows `/run` read-only, so there it could not, and would give up. Then
/// nobody else uses it either, and a lock in our private `/tmp` does.
fn own_lock() -> bool {
    !std::path::Path::new(LOCK).exists() && unsafe { libc::access(c"/run".as_ptr(), libc::W_OK) } != 0
}

pub fn output(program: &str, args: &[&str]) -> Result<String> {
    let lock = own_lock().then_some(("XTABLES_LOCKFILE", "/tmp/xtables.lock"));
    let out = Command::new(program)
        .args(args)
        .env_clear()
        .envs(lock)
        .env("PATH", PATH)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .output()
        .with_context(|| program.to_string())?;
    if !out.status.success() {
        let error = String::from_utf8_lossy(&out.stderr);
        bail!("{program} {}: {}", args.join(" "), error.trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

pub fn run(program: &str, args: &[&str]) -> Result<()> {
    output(program, args).map(|_| ())
}

#[cfg(target_os = "linux")]
pub fn exists(program: &str) -> bool {
    PATH.split(':').any(|dir| std::path::Path::new(dir).join(program).is_file())
}
