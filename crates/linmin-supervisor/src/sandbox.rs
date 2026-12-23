//! The bubblewrap sandbox around the Wine host.
//!
//! Wine and the Radmin binaries see the system read-only, an empty home with
//! only the prefix in it, a private `/tmp`, their own process tree, and no D-Bus
//! or desktop sockets. They keep the host's network: a VPN is the point.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;

/// Directories the host may write to and read from. Absolute, and at the same
/// path on both sides.
pub struct Mounts<'a> {
    pub writable: &'a [PathBuf],
    pub read_only: &'a [PathBuf],
}

/// What keeps Wine apart from the rest of the system.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Isolation {
    Bubblewrap,
    /// This process already runs in Flatpak's sandbox, which allows no other.
    Flatpak,
    /// bubblewrap is missing, or the system forbids user namespaces.
    None,
}

/// Where the supervisor's own binary shows up inside.
const SELF: &str = "/linmin-supervisor";

/// The parts of `/etc` a networked program needs. Not the whole of it.
const ETC: [&str; 19] = [
    "alternatives", "ca-certificates", "crypto-policies", "fonts", "gai.conf", "group", "host.conf", "hosts",
    "ld.so.cache", "ld.so.conf", "ld.so.conf.d", "localtime", "machine-id", "nsswitch.conf", "passwd",
    "pki", "resolv.conf", "services", "ssl",
];

/// Targets that `/etc/resolv.conf` is commonly a link to.
const RESOLVERS: [&str; 4] =
    ["/run/systemd/resolve", "/run/NetworkManager", "/run/resolvconf", "/run/connman"];

/// Finds out once, by creating a throwaway sandbox.
pub fn isolation() -> Isolation {
    static FOUND: OnceLock<Isolation> = OnceLock::new();
    *FOUND.get_or_init(|| {
        if Path::new("/.flatpak-info").exists() {
            return Isolation::Flatpak;
        }
        let works = Command::new("bwrap")
            .args(["--unshare-user", "--unshare-pid", "--ro-bind", "/", "/", "--proc", "/proc"])
            .arg("/usr/bin/env")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if works { Isolation::Bubblewrap } else { Isolation::None }
    })
}

/// `bwrap … linmin-supervisor host`.
pub fn command(exe: &Path, home: &Path, m: &Mounts) -> Command {
    let mut c = Command::new("bwrap");
    c.args(arguments(exe, home, m));
    c
}

fn arguments(exe: &Path, home: &Path, m: &Mounts) -> Vec<OsString> {
    let mut a: Vec<OsString> = Vec::new();
    let mut add = |words: &[&dyn AsRef<std::ffi::OsStr>]| {
        a.extend(words.iter().map(|w| w.as_ref().to_os_string()));
    };
    // Not --unshare-ipc: the X server would look up Wine's shared memory by a
    // number that means another segment on its side.
    add(&[&"--die-with-parent", &"--unshare-user", &"--unshare-pid"]);
    add(&[&"--unshare-cgroup-try", &"--cap-drop", &"ALL"]);
    add(&[&"--ro-bind", &"/usr", &"/usr"]);
    for dir in ["/bin", "/sbin", "/lib", "/lib64"] {
        match std::fs::read_link(dir) {
            Ok(target) => add(&[&"--symlink", &target, &dir]),
            Err(_) => add(&[&"--ro-bind-try", &dir, &dir]),
        }
    }
    // NixOS and Guix keep the libraries elsewhere.
    for dir in ["/nix/store", "/gnu/store", "/run/current-system"] {
        add(&[&"--ro-bind-try", &dir, &dir]);
    }
    for name in ETC {
        let path = Path::new("/etc").join(name);
        add(&[&"--ro-bind-try", &path, &path]);
    }
    for dir in RESOLVERS {
        add(&[&"--ro-bind-try", &dir, &dir]);
    }
    add(&[&"--proc", &"/proc", &"--dev", &"/dev", &"--dev-bind-try", &"/dev/net/tun", &"/dev/net/tun"]);
    // Wine reads interface details from here.
    add(&[&"--ro-bind", &"/sys", &"/sys"]);
    add(&[&"--tmpfs", &"/tmp", &"--ro-bind-try", &"/tmp/.X11-unix", &"/tmp/.X11-unix"]);
    add(&[&"--tmpfs", &home]);
    for dir in m.read_only {
        // The installer is gone once Radmin is in the prefix.
        add(&[&"--ro-bind-try", &dir, &dir]);
    }
    for dir in m.writable {
        add(&[&"--bind", &dir, &dir]);
    }
    add(&[&"--ro-bind", &exe, &SELF, &"--chdir", &"/", &"--", &SELF, &"host"]);
    a
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn home_is_hidden_before_the_prefix_is_bound() {
        let home = Path::new("/home/someone");
        let prefix = [home.join("data/prefix")];
        let runtime = [home.join("data/runtime")];
        let mounts = Mounts { writable: &prefix, read_only: &runtime };
        let args: Vec<String> = arguments(Path::new("/opt/exe"), home, &mounts)
            .into_iter()
            .map(|a| a.into_string().unwrap())
            .collect();
        let at = |words: &[&str]| args.windows(words.len()).position(|w| w == words);
        let hidden = at(&["--tmpfs", "/home/someone"]).expect("home is hidden");
        // Order matters to bwrap: a later mount covers an earlier one.
        assert!(hidden < at(&["--bind", "/home/someone/data/prefix", "/home/someone/data/prefix"]).unwrap());
        assert!(hidden < at(&["--ro-bind-try", "/home/someone/data/runtime", "/home/someone/data/runtime"]).unwrap());
        assert!(at(&["--tmpfs", "/tmp"]).is_some());
        // Nothing that reaches the desktop session or the system bus.
        assert!(!args.iter().any(|a| a.contains("dbus") || a.contains("/run/user")));
        assert_eq!(args[args.len() - 3..], ["--", SELF, "host"]);
    }
}
