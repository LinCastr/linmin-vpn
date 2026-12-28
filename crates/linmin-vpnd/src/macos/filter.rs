//! What is kept away from this machine, with macOS's packet filter (`pf`), and
//! what its application firewall is set to.

use std::io::Write;
use std::net::Ipv4Addr;
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};

use super::DEV;

/// Inside Apple's own anchor point, so that `/etc/pf.conf` stays untouched.
const ANCHOR: &str = "com.apple/linmin-vpn";
/// How the main rules hand over to it.
const PARENT: &str = "anchor \"com.apple/*\"";
const APP_FIREWALL: &str = "/usr/libexec/ApplicationFirewall/socketfilterfw";

/// Both a port and a peer list may be empty.
fn rules(ports: &[u16], peers: &[Ipv4Addr]) -> String {
    let mut out = String::new();
    for peer in peers {
        out += &format!("block drop in quick on {DEV} inet from {peer} to any\n");
    }
    if !ports.is_empty() {
        let ports: Vec<String> = ports.iter().map(u16::to_string).collect();
        out += &format!("block drop in quick on {DEV} proto {{ tcp udp }} from any to any port {{ {} }}\n", ports.join(" "));
    }
    out
}

/// What `pfctl -E` answers with, to say later that we need the filter no more.
fn token(answer: &str) -> Option<String> {
    let number = answer.lines().find_map(|l| l.trim().strip_prefix("Token : "))?.trim();
    number.bytes().all(|b| b.is_ascii_digit()).then(|| number.to_string())
}

/// `pfctl` talks on both outputs, also when all is well.
fn pfctl(args: &[&str], input: &str) -> Result<String> {
    let mut child = Command::new("/sbin/pfctl")
        .args(args)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("pfctl")?;
    // Dropped right away, so that it sees the end.
    child.stdin.take().context("pfctl")?.write_all(input.as_bytes()).context("pfctl")?;
    let out = child.wait_with_output().context("pfctl")?;
    let text = String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned();
    if !out.status.success() {
        bail!("pfctl {}: {}", args.join(" "), text.trim());
    }
    Ok(text)
}

/// The filter, on for as long as something is blocked.
#[derive(Default)]
pub struct Filter {
    token: Option<String>,
}

impl Filter {
    /// Blocks these, in place of what an earlier call did.
    pub fn block(&mut self, ports: &[u16], peers: &[Ipv4Addr]) -> Result<()> {
        if ports.is_empty() && peers.is_empty() {
            self.clear();
            return Ok(());
        }
        // Without that line our rules would load and do nothing.
        if !pfctl(&["-s", "rules"], "")?.contains(PARENT) {
            bail!("/etc/pf.conf lacks the line {PARENT}");
        }
        pfctl(&["-a", ANCHOR, "-f", "-"], &rules(ports, peers))?;
        if self.token.is_none() {
            self.token = Some(token(&pfctl(&["-E"], "")?).context("pfctl gave no token")?);
        }
        Ok(())
    }

    /// Also what a crashed session left, except that the filter then stays on
    /// without any rule of ours until the next start of the system.
    pub fn clear(&mut self) {
        let _ = pfctl(&["-a", ANCHOR, "-F", "rules"], "");
        if let Some(token) = self.token.take() {
            let _ = pfctl(&["-X", &token], "");
        }
    }
}

/// The application firewall decides by program, not by network, and asks the user
/// about each one. There is nothing to open for the VPN alone.
pub fn firewall() -> Result<String> {
    let out = Command::new(APP_FIREWALL).arg("--getglobalstate").env_clear().output().context("application firewall")?;
    let text = String::from_utf8_lossy(&out.stdout);
    if text.contains("State = 0") {
        return Ok("no firewall".into());
    }
    bail!("the macOS firewall is on: allow each game when macOS asks, or in System Settings")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_name_our_interface_only() {
        let peer = Ipv4Addr::new(26, 1, 2, 3);
        assert_eq!(rules(&[], &[]), "");
        assert_eq!(
            rules(&[22, 8096], &[peer]),
            "block drop in quick on feth2600 inet from 26.1.2.3 to any\n\
             block drop in quick on feth2600 proto { tcp udp } from any to any port { 22 8096 }\n"
        );
    }

    #[test]
    fn finds_the_token() {
        assert_eq!(token("No ALTQ support in kernel\npf enabled\nToken : 1234567890\n").as_deref(), Some("1234567890"));
        assert_eq!(token("pf enabled"), None);
        assert_eq!(token("Token : -k all"), None);
    }
}
