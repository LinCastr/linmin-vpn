//! A text file for bug reports: versions, settings, the connection check and the
//! logs, without what says who anyone is.
//!
//! Names, addresses and ids become labels, the same one each time, so that the
//! story in a log can still be followed. The logs may
//! say things nobody thought of here, so the file also asks to be read before it
//! is sent.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::process::Command;
#[cfg(feature = "desktop")]
use std::path::PathBuf;

use linmin_ipc::{Extra, Health, Phase, Snapshot, Verdict};

use crate::{backend, health, setup};

/// Labels for what is taken out.
#[derive(Default)]
struct Labels {
    names: HashMap<String, usize>,
    addresses: HashMap<IpAddr, usize>,
    /// Replaced wherever they stand, longest first.
    known: Vec<(String, String)>,
}

impl Labels {
    fn new(snapshot: &Snapshot, user: &str, host: &str) -> Self {
        let mut me = Self::default();
        me.know(user, "[user]".into());
        me.know(host, "[this machine]".into());
        me.know(&snapshot.alias, "[this machine]".into());
        for network in snapshot.networks.iter().flatten() {
            let label = me.name(&network.name);
            me.know(&network.name, label);
            for node in &network.nodes {
                let label = me.name(&node.alias);
                me.know(&node.alias, label);
            }
        }
        me.known.sort_by_key(|(name, _)| std::cmp::Reverse(name.len()));
        me
    }

    /// One or two letters would match half of the text. Where names stand by
    /// themselves, the callers replace those too.
    fn know(&mut self, name: &str, label: String) {
        let name = name.trim();
        if name.chars().count() > 2 && !self.known.iter().any(|(n, _)| n.eq_ignore_ascii_case(name)) {
            self.known.push((name.into(), label));
        }
    }

    fn name(&mut self, name: &str) -> String {
        if let Some((_, label)) = self.known.iter().find(|(n, _)| n.eq_ignore_ascii_case(name.trim())) {
            return label.clone();
        }
        let next = self.names.len() + 1;
        format!("[name {}]", self.names.entry(name.trim().to_lowercase()).or_insert(next))
    }

    fn address(&mut self, ip: IpAddr) -> String {
        let kind = match ip {
            // These say nothing about anyone.
            _ if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() => return ip.to_string(),
            IpAddr::V4(Ipv4Addr::BROADCAST) => return ip.to_string(),
            IpAddr::V4(v4) if matches!(v4.octets(), [26, 0, 0, 0] | [26, 255, 255, 255]) => return ip.to_string(),
            IpAddr::V4(v4) if v4.octets()[0] == 26 => "VPN",
            IpAddr::V4(v4) if v4.is_private() || v4.is_link_local() => "local",
            IpAddr::V4(_) => "public",
            IpAddr::V6(_) => "IPv6",
        };
        let next = self.addresses.len() + 1;
        format!("[{kind} address {}]", self.addresses.entry(ip).or_insert(next))
    }

    /// For any text in the logs.
    fn clean(&mut self, text: &str) -> String {
        let mut text = self.numbers(text);
        for (name, label) in &self.known {
            text = replace_word(&text, name, label);
        }
        text
    }

    /// Radmin's log quotes names, but not always.
    fn clean_radmin(&mut self, line: &str) -> String {
        let mut line = line.to_string();
        // A name may have quotes in it: up to the last one.
        if let (Some(start), Some(end)) = (line.find('\''), line.rfind('\''))
            && start < end
        {
            let label = self.name(&line[start + 1..end]);
            line.replace_range(start..=end, &format!("'{label}'"));
        }
        // `123/'NAME'`, `123/NAME to the end` and `123/26.1.2.3`.
        let mut from = 0;
        while let Some(slash) = line[from..].find('/').map(|i| from + i) {
            let digits = line[..slash].bytes().rev().take_while(u8::is_ascii_digit).count();
            from = slash + 1;
            if digits == 0 {
                continue;
            }
            let rest = &line[slash + 1..];
            if !rest.starts_with(|c: char| c == '\'' || c.is_ascii_digit()) {
                let label = self.name(rest);
                line.truncate(slash + 1);
                line.push_str(&label);
            }
            line.replace_range(slash - digits..slash, "#");
            from = from - digits + 1;
        }
        self.clean(&line)
    }

    /// Takes out everything that is an address or an id by its form.
    fn numbers(&mut self, text: &str) -> String {
        let part = |c: char| c.is_ascii_alphanumeric() || matches!(c, ':' | '.' | '-');
        let mut out = String::with_capacity(text.len());
        let mut rest = text;
        while !rest.is_empty() {
            let end = rest.find(|c| !part(c)).unwrap_or(rest.len());
            if end == 0 {
                let c = rest.chars().next().expect("not empty");
                out.push(c);
                rest = &rest[c.len_utf8()..];
                continue;
            }
            out.push_str(&self.word(&rest[..end]));
            rest = &rest[end..];
        }
        out
    }

    fn word(&mut self, word: &str) -> String {
        let bare = word.trim_end_matches(['.', ':', '-']);
        let tail = &word[bare.len()..];
        let hex = |s: &str| s.bytes().all(|b| b.is_ascii_hexdigit());
        if let Ok(ip) = word.parse::<Ipv6Addr>().or_else(|_| bare.parse()) {
            return self.address(ip.into());
        }
        let pairs: Vec<&str> = bare.split([':', '-']).collect();
        if pairs.len() == 6 && pairs.iter().all(|p| p.len() == 2 && hex(p)) {
            return format!("[MAC]{tail}");
        }
        let groups: Vec<usize> = bare.split('-').map(str::len).collect();
        let digits = bare.replace('-', "");
        if hex(&digits) && (groups == [8, 4, 4, 4, 12] || digits.len() >= 16) {
            return format!("[id]{tail}");
        }
        // An IPv4 address, maybe with a port behind it or something before it.
        let mut out = String::new();
        let mut rest = word;
        while let Some(start) = rest.find(|c: char| c.is_ascii_digit()) {
            let run = &rest[start..];
            let end = run.find(|c: char| !c.is_ascii_digit() && c != '.').unwrap_or(run.len());
            let number = run[..end].trim_end_matches('.');
            out.push_str(&rest[..start]);
            let alone = !out.ends_with(|c: char| c.is_ascii_alphanumeric())
                && !run[number.len()..].starts_with(|c: char| c.is_ascii_alphanumeric());
            match number.parse::<Ipv4Addr>() {
                Ok(ip) => out.push_str(&self.address(ip.into())),
                // An account's number.
                Err(_) if alone && number.len() >= 7 && !number.contains('.') => out.push_str("[number]"),
                Err(_) => out.push_str(number),
            }
            rest = &run[number.len()..];
        }
        out + rest
    }
}

/// Replaces `name` where it is not a part of a longer word, whatever its case.
fn replace_word(text: &str, name: &str, label: &str) -> String {
    let inside = |c: Option<char>| c.is_some_and(char::is_alphanumeric);
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    while at < text.len() {
        let here = text.get(at..at + name.len()).is_some_and(|t| t.eq_ignore_ascii_case(name));
        if here
            && !inside(text[..at].chars().next_back())
            && !inside(text[at + name.len()..].chars().next())
        {
            out.push_str(label);
            at += name.len();
            continue;
        }
        let c = text[at..].chars().next().expect("on a boundary, before the end");
        out.push(c);
        at += c.len_utf8();
    }
    out
}

/// Radmin repeats itself for hours: one line for each run of the same message.
fn without_repeats(log: &str) -> Vec<String> {
    let message = |line: &str| line.split_once('\t').map_or(line, |(_, m)| m).to_string();
    let mut out: Vec<(String, usize)> = Vec::new();
    for line in log.lines() {
        match out.last_mut() {
            Some((last, times)) if message(last) == message(line) => *times += 1,
            _ => out.push((line.into(), 1)),
        }
    }
    out.into_iter()
        .map(|(line, times)| if times > 1 { format!("{line} ({times} times)") } else { line })
        .collect()
}

fn first_line(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_default().lines().next().unwrap_or_default().trim().to_string()
}

/// What a program says, or nothing.
fn answer(program: &str, args: &[&str]) -> String {
    let out = Command::new(program).args(args).output();
    out.map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string()).unwrap_or_default()
}

fn hostname() -> String {
    if cfg!(target_os = "macos") {
        // Without the ".local", which then stays behind on its own.
        return answer("hostname", &["-s"]);
    }
    first_line("/proc/sys/kernel/hostname")
}

fn system() -> String {
    if cfg!(target_os = "macos") {
        return format!("macOS {}, {}", answer("sw_vers", &["-productVersion"]), std::env::consts::ARCH);
    }
    let release = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
    let name = release.lines().find_map(|l| l.strip_prefix("PRETTY_NAME=")).unwrap_or("unknown").trim_matches('"');
    format!("{name}, Linux {}, {}", first_line("/proc/sys/kernel/osrelease"), std::env::consts::ARCH)
}

fn installed(programs: &[&str]) -> String {
    let path = std::env::var("PATH").unwrap_or_default();
    let dirs = || path.split(':').chain(["/usr/sbin", "/sbin"]);
    let found: Vec<&str> =
        programs.iter().copied().filter(|p| dirs().any(|d| Path::new(d).join(p).is_file())).collect();
    found.join(", ")
}

fn extra(e: &Extra) -> String {
    match e {
        Extra::Off => "off".into(),
        Extra::Working => "working".into(),
        Extra::Active(what) => format!("active ({what})"),
        Extra::Failed(f) => format!("failed: {:?}: {}", f.code, f.message),
    }
}

fn settings_summary(o: &linmin_ipc::Options) -> String {
    let broadcast = match &o.broadcast_peers {
        linmin_ipc::BroadcastPeers::All => "all".to_owned(),
        linmin_ipc::BroadcastPeers::Include(ids) => format!("include ({})", ids.len()),
        linmin_ipc::BroadcastPeers::Exclude(ids) => format!("exclude ({})", ids.len()),
    };
    let hosts = if o.hosts.enabled {
        let suffix = if o.hosts.suffix == linmin_ipc::Hosts::default().suffix {
            "default suffix"
        } else {
            "custom suffix"
        };
        format!("on ({suffix})")
    } else {
        "off".to_owned()
    };
    format!(
        "firewall={}, port_mapping={}, force_relay={}, lan_broadcast={}, broadcast_peers={}, hosts={}, blocked_ports={}, blocked_peers={}",
        o.firewall,
        o.port_mapping,
        o.force_relay,
        o.lan_broadcast,
        broadcast,
        hosts,
        o.blocked_ports.len(),
        o.blocked_peers.len(),
    )
}

/// Everything the report says. Uses `found` when a check was just made.
pub fn text(found: Option<Health>) -> String {
    let snapshot = backend::fetch();
    let found = found.map_or_else(|| backend::check(&linmin_ipc::Request::CheckHealth), Ok);
    let logs = backend::logs();
    let env = |name: &str| std::env::var(name).unwrap_or_default();
    let config = setup::load();

    let known = snapshot.clone().unwrap_or_default();
    let mut labels = Labels::new(&known, &env("USER"), &hostname());

    let mut head = String::new();
    let _ = writeln!(head, "Version: {}", env!("CARGO_PKG_VERSION"));
    let _ = writeln!(head, "System: {}", system());
    let _ = writeln!(head, "Desktop: {} ({})", env("XDG_CURRENT_DESKTOP"), env("XDG_SESSION_TYPE"));
    let _ = writeln!(head, "Programs: {}", installed(&["bwrap", "nft", "iptables", "firewall-cmd", "ufw", "wl-copy", "xclip"]));
    let _ = writeln!(head, "Network service: {:?}", setup::service_state());
    let _ = writeln!(head, "Settings: {}", settings_summary(&config.network));
    match &snapshot {
        Ok(s) => {
            let phase = match &s.phase {
                Phase::Failed(f) => format!("failed: {:?}: {}", f.code, f.message),
                other => format!("{other:?}").to_lowercase(),
            };
            let _ = writeln!(head, "VPN: {phase}");
            let _ = writeln!(head, "Firewall: {}", extra(&s.firewall));
            let _ = writeln!(head, "Blocked ports: {}", extra(&s.blocked));
            let _ = writeln!(head, "Blocked people: {}", extra(&s.blocked_peers));
            for network in s.networks.iter().flatten() {
                let online = network.nodes.iter().filter(|n| n.online).count();
                let _ = writeln!(head, "Network: {online} of {} online", network.nodes.len());
            }
        }
        Err(f) => {
            let _ = writeln!(head, "Background service: {f}");
        }
    }
    let mut out = String::from("Linmin VPN report\nNames and addresses were taken out. Read it before you send it.\n\n");
    out += &labels.clean(&in_home(&head));

    out += "\nConnection check\n";
    match found {
        Ok(mut found) => {
            for peer in &mut found.peers {
                peer.alias = labels.name(&peer.alias);
            }
            for line in health::lines(&found) {
                let mark = match line.verdict {
                    Verdict::Good => "ok  ",
                    Verdict::Note => "note",
                    Verdict::Warning => "warn",
                    Verdict::Bad => "BAD ",
                };
                let _ = writeln!(out, "{mark}  {}", labels.clean(&in_home(&line.title)));
                if !line.advice.is_empty() {
                    let _ = writeln!(out, "      {}", labels.clean(&in_home(&line.advice)));
                }
            }
        }
        Err(f) => {
            let _ = writeln!(out, "{}", labels.clean(&in_home(&f.message)));
        }
    }
    match logs {
        Ok(logs) => {
            for log in logs {
                let _ = writeln!(out, "\n{}", log.name);
                for line in without_repeats(&log.text) {
                    let line = in_home(&line);
                    let line = if log.name == "service.log" { labels.clean_radmin(&line) } else { labels.clean(&line) };
                    let _ = writeln!(out, "{line}");
                }
            }
        }
        Err(f) => {
            let _ = writeln!(out, "\nNo logs: {}", labels.clean(&in_home(&f.message)));
        }
    }
    out
}

fn in_home(text: &str) -> String {
    let home = crate::home();
    // Not "/", for a system user without one.
    if home.components().count() < 2 { text.into() } else { text.replace(&*home.to_string_lossy(), "~") }
}

/// Where downloads go, or the home folder.
#[cfg(feature = "desktop")]
fn folder() -> PathBuf {
    let downloads = crate::home().join("Downloads");
    if cfg!(target_os = "macos") && downloads.is_dir() {
        return downloads;
    }
    let asked = Command::new("xdg-user-dir").arg("DOWNLOAD").output().ok();
    asked
        .map(|out| PathBuf::from(String::from_utf8_lossy(&out.stdout).trim()))
        .filter(|dir| dir.is_absolute() && dir.is_dir())
        .unwrap_or_else(crate::home)
}

/// Writes the report into a new file.
#[cfg(feature = "desktop")]
pub fn save(found: Option<Health>) -> std::io::Result<PathBuf> {
    use std::io::Write;
    let text = text(found);
    let folder = folder();
    for number in 1.. {
        let name = if number == 1 { "linmin-vpn-report.txt".into() } else { format!("linmin-vpn-report-{number}.txt") };
        let path = folder.join(name);
        match std::fs::File::create_new(&path) {
            Ok(mut file) => return file.write_all(text.as_bytes()).map(|()| path),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    unreachable!("some number is free")
}

#[cfg(test)]
mod tests {
    use super::*;
    use linmin_ipc::{Network, Node};

    fn labels() -> Labels {
        let node = |alias: &str| Node { alias: alias.into(), ..Default::default() };
        let snapshot = Snapshot {
            alias: "MY-PC".into(),
            networks: Some(vec![Network {
                name: "Friday night".into(),
                nodes: vec![node("ANA"), node("BO"), node("Zoë's PC")],
                ..Default::default()
            }]),
            ..Default::default()
        };
        Labels::new(&snapshot, "maria", "my-pc")
    }

    #[test]
    fn radmins_log_loses_everyone_and_stays_readable() {
        let mut l = labels();
        let mut clean = |line: &str| l.clean_radmin(line);
        assert_eq!(clean("10:00\tINFO\tConnected to 11/'ANA' via TcpRelay/incoming"), "10:00\tINFO\tConnected to #/'[name 2]' via TcpRelay/incoming");
        assert_eq!(clean("Channel to 11/'ana' is replaced by UDP/incoming"), "Channel to #/'[name 2]' is replaced by UDP/incoming");
        assert_eq!(clean("Connected to 9/'x's / 'y' via TCP/outgoing"), "Connected to #/'[name 5]' via TCP/outgoing");
        assert_eq!(clean("Our role in network 'Friday night' changed to Member by 12/Joe - at home"), "Our role in network '[name 1]' changed to Member by #/[name 6]");
        assert_eq!(clean("Registered as 7/26.1.2.3."), "Registered as #/[VPN address 1].");
        assert_eq!(clean("RID: 123456789 id:123456789 at 0x100000009"), "RID: [number] id:[number] at 0x100000009");
        assert_eq!(clean("Service version: 2.1.4951.1"), "Service version: 2.1.4951.1");
        assert_eq!(clean("Node 14/'BO' disconnected. Error: 0x2746"), "Node #/'[name 3]' disconnected. Error: 0x2746");
        assert_eq!(clean("3/José 4/x"), "#/[name 7]");
    }

    #[test]
    fn addresses_and_ids_go_wherever_they_stand() {
        let mut l = labels();
        let mut clean = |text: &str| l.clean(text);
        assert_eq!(clean("Route: traffic leaves from 10.9.9.9"), "Route: traffic leaves from [local address 1]");
        assert_eq!(clean("ip=26.1.2.3:25565, 10.9.9.9/24"), "ip=[VPN address 2]:25565, [local address 1]/24");
        assert_eq!(clean("peer203.0.113.7 v26.1.2.3"), "peer[public address 3] v[VPN address 2]");
        assert_eq!(clean("fdfd::1a01:203, ::1 [fe80::1]:80 fe80::1%eth0"), "[IPv6 address 4], ::1 [[IPv6 address 5]]:80 [IPv6 address 5]%eth0");
        assert_eq!(clean("127.0.0.1 0.0.0.0 224.0.2.60 26.0.0.0/8 26.255.255.255"), "127.0.0.1 0.0.0.0 224.0.2.60 26.0.0.0/8 26.255.255.255");
        assert_eq!(clean("02:04:42:a9:34:1f {00000002-0000-0000-0000-4E6574446576}"), "[MAC] {[id]}");
        assert_eq!(clean(&"ab".repeat(16)), "[id]");
        assert_eq!(clean("at 10:00:05.123 on 2026-12-23, 60% of 1500 bytes…"), "at 10:00:05.123 on 2026-12-23, 60% of 1500 bytes…");
    }

    #[test]
    fn names_go_as_whole_words_in_any_case() {
        let mut l = labels();
        assert_eq!(l.clean("My-PC, /home/maria/x, mariana, banana, Ana: ok"), "[this machine], /home/[user]/x, mariana, banana, [name 2]: ok");
        assert_eq!(l.clean("ZOë's PC é"), "[name 4] é");
        // Too short to look for, but known where it stands alone.
        assert_eq!(l.name("BO"), "[name 3]");
    }

    #[test]
    fn a_message_that_repeats_is_there_once() {
        let log = "1\tINFO\tSwitched On\n2\tINFO\tSwitched On\n3\tINFO\tOther\n4\tINFO\tSwitched On";
        assert_eq!(without_repeats(log), ["1\tINFO\tSwitched On (2 times)", "3\tINFO\tOther", "4\tINFO\tSwitched On"]);
    }

    #[test]
    fn settings_summary_omits_private_hosts_suffix_and_ids() {
        let options = linmin_ipc::Options {
            firewall: true,
            port_mapping: false,
            force_relay: true,
            lan_broadcast: true,
            hosts: linmin_ipc::Hosts {
                enabled: false,
                suffix: "secret-team.internal".into(),
            },
            broadcast_peers: linmin_ipc::BroadcastPeers::Include([123456, 789012].into()),
            blocked_ports: vec![22, 8080],
            blocked_peers: vec![Ipv4Addr::new(26, 0, 0, 99)],
        };
        let off = settings_summary(&options);
        assert!(!off.contains("secret-team.internal"));
        assert!(!off.contains("123456"));
        assert!(!off.contains("26.0.0.99"));
        assert!(off.contains("hosts=off"));
        assert!(off.contains("broadcast_peers=include (2)"));
        assert!(off.contains("blocked_ports=2"));
        assert!(off.contains("blocked_peers=1"));

        let mut on_options = options;
        on_options.hosts.enabled = true;
        let on = settings_summary(&on_options);
        assert!(!on.contains("secret-team.internal"));
        assert!(on.contains("hosts=on (custom suffix)"));
    }
}
