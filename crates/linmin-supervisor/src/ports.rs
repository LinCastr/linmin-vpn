//! Who listens where: the programs that peers can and cannot reach.
//!
//! shortcut: Linux only. macOS has no `/proc`, so there the lists are empty; ask
//! `libproc` once somebody misses them.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use linmin_ipc::Listener;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Protocol {
    Tcp,
    Udp,
}

/// Where programs wait for connections, apart from the VPN itself.
pub struct Programs {
    /// Listening on an address that peers cannot use: this machine's own
    /// (`127.0.0.1`) or the one on the local network. Only the user's.
    pub out_of_reach: Vec<Listener>,
    pub within_reach: Vec<Listener>,
}

/// A socket that waits, and whose it is.
struct Open {
    listener: Listener,
    protocol: Protocol,
    reachable: bool,
}

/// `skip` is the VPN itself: its sockets are no program peers could join.
pub fn programs(skip: u32) -> Programs {
    let others = processes().filter(|&pid| pid != skip as i32);
    let mut owners: HashMap<u64, i32> = HashMap::new();
    for pid in others {
        for inode in sockets(pid) {
            // Of a game under Wine or Proton both the game and `wineserver`
            // hold the socket; the game's name says more.
            let owner = owners.entry(inode).or_insert(pid);
            if name(*owner) == "wineserver" {
                *owner = pid;
            }
        }
    }
    let open: Vec<Open> =
        [("tcp", Protocol::Tcp), ("tcp6", Protocol::Tcp), ("udp", Protocol::Udp), ("udp6", Protocol::Udp)]
            .into_iter()
            .flat_map(|(file, protocol)| parse(&table(file), protocol))
            .map(|s| Open {
                listener: Listener {
                    program: owners.get(&s.inode).map(|&pid| name(pid)).unwrap_or_default(),
                    port: s.port,
                    address: s.address,
                },
                protocol: s.protocol,
                reachable: reachable(s.address),
            })
            .collect();
    sort_out(&open, &random_ports())
}

/// Only for finding devices, by mDNS, LLMNR, UPnP and WS-Discovery: nobody joins there.
const ANNOUNCEMENTS: [u16; 4] = [1900, 3702, 5353, 5355];

fn sort_out(open: &[Open], random: &std::ops::RangeInclusive<u16>) -> Programs {
    let pick = |keep: &dyn Fn(&Open) -> bool| {
        let mut found: Vec<Listener> = open.iter().filter(|o| keep(o)).map(|o| o.listener.clone()).collect();
        found.sort();
        found.dedup();
        found
    };
    let elsewhere: HashSet<(&str, u16)> =
        open.iter().filter(|o| o.reachable).map(|o| (o.listener.program.as_str(), o.listener.port)).collect();
    Programs {
        out_of_reach: pick(&|o| {
            let l = &o.listener;
            // Ports below 1024 are the system's. One that the system picked is how
            // programs talk to themselves; nobody could join there.
            !o.reachable
                && !l.program.is_empty()
                && l.port >= 1024
                && !random.contains(&l.port)
                && !l.address.is_multicast()
                && !elsewhere.contains(&(l.program.as_str(), l.port))
        }),
        within_reach: pick(&|o| {
            // Some games do let the system pick, like Minecraft when a world is
            // opened to the LAN. For UDP that is also what every client has.
            let picked = o.protocol == Protocol::Udp && random.contains(&o.listener.port);
            o.reachable && !picked && !ANNOUNCEMENTS.contains(&o.listener.port)
        }),
    }
}

/// Whether a peer's packet can arrive at a socket bound to this address.
fn reachable(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ip) => ip.is_unspecified() || ip.octets()[0] == 26,
        // Also takes IPv4, unless a program asks otherwise. Radmin's own IPv6
        // addresses are private ones.
        IpAddr::V6(ip) => ip.is_unspecified() || ip.is_unique_local(),
    }
}

/// Where the kernel takes a port from when a program does not name one.
fn random_ports() -> std::ops::RangeInclusive<u16> {
    let text = fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range").unwrap_or_default();
    let mut ends = text.split_whitespace().filter_map(|n| n.parse().ok());
    ends.next().unwrap_or(32768)..=ends.next().unwrap_or(60999)
}

fn table(name: &str) -> String {
    fs::read_to_string(format!("/proc/net/{name}")).unwrap_or_default()
}

fn name(pid: i32) -> String {
    fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default().trim().to_string()
}

pub fn processes() -> impl Iterator<Item = i32> {
    fs::read_dir("/proc").into_iter().flatten().flatten().filter_map(|e| e.file_name().to_str()?.parse().ok())
}

/// The sockets a process holds, by inode. None if it is another user's.
fn sockets(pid: i32) -> Vec<u64> {
    let fds = fs::read_dir(format!("/proc/{pid}/fd")).into_iter().flatten().flatten();
    fds.filter_map(|fd| fs::read_link(fd.path()).ok()?.to_str()?.strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok())
        .collect()
}

/// A socket that waits for others.
struct Waiting {
    address: IpAddr,
    port: u16,
    inode: u64,
    protocol: Protocol,
}

/// Reads a `/proc/net/{tcp,udp}{,6}` table. Only sockets that wait for others:
/// listening for TCP, not connected for UDP.
fn parse(table: &str, protocol: Protocol) -> Vec<Waiting> {
    let state = match protocol {
        Protocol::Tcp => "0A",
        Protocol::Udp => "07",
    };
    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let (address, port) = f.get(1)?.split_once(':')?;
            let waiting = Waiting {
                address: parse_address(address)?,
                port: u16::from_str_radix(port, 16).ok()?,
                inode: f.get(9)?.parse().ok()?,
                protocol,
            };
            (f[3] == state).then_some(waiting)
        })
        .collect()
}

/// Groups of 8 hex digits, each a word in the machine's byte order.
fn parse_address(hex: &str) -> Option<IpAddr> {
    let word = |i: usize| Some(u32::from_str_radix(hex.get(i * 8..(i + 1) * 8)?, 16).ok()?.to_ne_bytes());
    if hex.len() == 8 {
        return Some(Ipv4Addr::from(word(0)?).into());
    }
    let mut octets = [0; 16];
    for (i, chunk) in octets.chunks_mut(4).enumerate() {
        chunk.copy_from_slice(&word(i)?);
    }
    Some(Ipv6Addr::from(octets).to_canonical())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_both_kinds_of_address() {
        let ip = |hex: &str| parse_address(hex).unwrap().to_string();
        assert_eq!(ip("0A01A8C0"), "192.168.1.10");
        assert_eq!(ip("00000000000000000000000000000000"), "::");
        assert_eq!(ip("00000000000000000000000001000000"), "::1");
        assert_eq!(ip("0000000000000000FFFF00000100007F"), "127.0.0.1");
        assert_eq!(parse_address("0100"), None);
        assert_eq!(parse_address("0000000000000000"), None);
    }

    #[test]
    fn only_programs_that_peers_cannot_reach_are_named() {
        let on = |protocol, program: &str, port, address: &str| {
            let address: IpAddr = address.parse().unwrap();
            let listener = Listener { program: program.into(), port, address };
            Open { listener, protocol, reachable: reachable(address) }
        };
        let waiting = |program: &str, port, address: &str| on(Protocol::Tcp, program, port, address);
        let all = vec![
            waiting("java", 25565, "127.0.0.1"),
            waiting("java", 25565, "::1"),
            waiting("lan-only", 7777, "192.168.1.10"),
            // Everywhere, or on the VPN.
            waiting("terraria", 7777, "0.0.0.0"),
            waiting("valheim", 2456, "::"),
            waiting("zomboid", 16261, "26.1.2.3"),
            // On this machine's address too, but not only there.
            waiting("terraria", 7777, "127.0.0.1"),
            // Not something to join.
            waiting("editor", 40000, "127.0.0.1"),
            waiting("cups", 631, "127.0.0.1"),
            waiting("browser", 5353, "224.0.0.251"),
            on(Protocol::Udp, "browser", 5353, "0.0.0.0"),
            on(Protocol::Udp, "chat", 45000, "0.0.0.0"),
            // A world opened to the LAN.
            waiting("minecraft", 45000, "::"),
            // Another user's.
            waiting("", 8096, "0.0.0.0"),
            waiting("", 5432, "127.0.0.1"),
        ];
        let found = sort_out(&all, &(32768..=60999));
        let named: Vec<String> =
            found.out_of_reach.iter().map(|l| format!("{} {}", l.program, l.address)).collect();
        assert_eq!(named, ["java 127.0.0.1", "java ::1", "lan-only 192.168.1.10"]);
        let named: Vec<String> = found.within_reach.iter().map(|l| format!("{} {}", l.program, l.port)).collect();
        assert_eq!(named, [" 8096", "minecraft 45000", "terraria 7777", "valheim 2456", "zomboid 16261"]);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn finds_this_very_program() {
        let random = random_ports();
        let Some(socket) = (20000..random.start().to_owned())
            .find_map(|port| std::net::TcpListener::bind(("127.0.0.1", port)).ok())
        else {
            return;
        };
        let port = socket.local_addr().unwrap().port();
        let found = |port| programs(0).out_of_reach.iter().any(|l| l.port == port);
        assert!(found(port));
        drop(socket);
        // Sibling tests spawn helper subprocesses via fork+exec; wait briefly
        // in case a child held a duplicate fd between fork and execve.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while found(port) {
            assert!(std::time::Instant::now() < deadline, "port {port} remained listed after close");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
}
