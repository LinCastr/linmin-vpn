//! Runs the system's own network tools, with fixed names and typed arguments.

use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};

/// Not the caller's PATH: this process is root.
const PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin:/run/current-system/sw/bin";

pub fn output(program: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(program)
        .args(args)
        .env_clear()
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

pub fn exists(program: &str) -> bool {
    PATH.split(':').any(|dir| std::path::Path::new(dir).join(program).is_file())
}
