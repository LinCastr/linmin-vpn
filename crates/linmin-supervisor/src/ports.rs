//! Which ports the Radmin service listens on.
//!
//! Wine keeps every socket in `wineserver`, so its descriptors matched against
//! the kernel's socket tables give the answer, without asking Radmin.

use std::collections::HashSet;
use std::fs;
use std::net::Ipv4Addr;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Protocol {
    Tcp,
    Udp,
}

impl Protocol {
    pub fn name(self) -> &'static str {
        match self {
            Protocol::Tcp => "tcp",
            Protocol::Udp => "udp",
        }
    }
}

/// Ports peers could reach Radmin on, sorted.
pub fn of_radmin(prefix: &Path) -> Vec<(Protocol, u16)> {
    let inodes = sockets_of_wineserver(prefix);
    let read = |name: &str| fs::read_to_string(format!("/proc/net/{name}")).unwrap_or_default();
    let mut ports = parse(&read("tcp"), Protocol::Tcp, &inodes);
    ports.extend(parse(&read("udp"), Protocol::Udp, &inodes));
    ports.sort();
    ports.dedup();
    ports
}

pub fn processes() -> impl Iterator<Item = i32> {
    fs::read_dir("/proc").into_iter().flatten().flatten().filter_map(|e| e.file_name().to_str()?.parse().ok())
}

/// The `wineserver` processes that serve this prefix.
pub fn wineservers(prefix: &Path) -> Vec<i32> {
    let ours = format!("WINEPREFIX={}", prefix.display());
    let is_ours = |pid: &i32| {
        fs::read_to_string(format!("/proc/{pid}/comm")).is_ok_and(|c| c.trim() == "wineserver")
            && fs::read(format!("/proc/{pid}/environ"))
                .is_ok_and(|env| env.split(|&b| b == 0).any(|var| var == ours.as_bytes()))
    };
    processes().filter(is_ours).collect()
}

fn sockets_of_wineserver(prefix: &Path) -> HashSet<u64> {
    let mut inodes = HashSet::new();
    for pid in wineservers(prefix) {
        for fd in fs::read_dir(format!("/proc/{pid}/fd")).into_iter().flatten().flatten() {
            let inode: Option<u64> = fs::read_link(fd.path()).ok().and_then(|target| {
                target.to_str()?.strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok()
            });
            inodes.extend(inode);
        }
    }
    inodes
}

/// Reads a `/proc/net/{tcp,udp}` table. Only sockets that wait for others:
/// listening for TCP, not connected for UDP.
fn parse(table: &str, protocol: Protocol, inodes: &HashSet<u64>) -> Vec<(Protocol, u16)> {
    let waiting = match protocol {
        Protocol::Tcp => "0A",
        Protocol::Udp => "07",
    };
    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let (address, port) = f.get(1)?.split_once(':')?;
            let address = Ipv4Addr::from(u32::from_str_radix(address, 16).ok()?.to_le_bytes());
            let port = u16::from_str_radix(port, 16).ok()?;
            let inode: u64 = f.get(9)?.parse().ok()?;
            // Not the ones only this machine or the VPN itself can reach.
            let outside = !address.is_loopback() && address.octets()[0] != 26;
            (f[3] == waiting && outside && port >= 1024 && inodes.contains(&inode)).then_some((protocol, port))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_only_our_reachable_listeners() {
        let table = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:C350 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 11 1
   1: 0100007F:C351 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12 1
   2: 00000000:C352 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 99 1
   3: 0A01A8C0:C353 08080808:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 13 1
   4: 0302011A:C354 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 14 1
   5: 00000000:0087 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 15 1
";
        let inodes = (11..=15).collect();
        assert_eq!(parse(table, Protocol::Tcp, &inodes), [(Protocol::Tcp, 50000)]);
    }

    /// Plays wineserver for the test below.
    #[test]
    #[ignore = "started by `finds_the_ports_of_the_prefix`"]
    fn listener() {
        let tcp = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
        let _local = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let udp = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        println!("ports {} {}", tcp.local_addr().unwrap().port(), udp.local_addr().unwrap().port());
        let _ = std::io::stdin().read_line(&mut String::new());
    }

    #[test]
    fn finds_the_ports_of_the_prefix() {
        use std::io::{BufRead, BufReader};
        use std::process::{Command, Stdio};
        let dir = std::env::temp_dir().join(format!("linmin-ports-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        // The kernel names a process after the path it was started by.
        let program = dir.join("wineserver");
        std::os::unix::fs::symlink(std::env::current_exe().unwrap(), &program).unwrap();
        let mut child = Command::new(&program)
            .args(["--exact", "ports::tests::listener", "--ignored", "--nocapture"])
            .env("WINEPREFIX", &dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let line = BufReader::new(child.stdout.take().unwrap())
            .lines()
            .map_while(Result::ok)
            .find_map(|l| l.split_once("ports ").map(|(_, p)| p.to_string()))
            .unwrap();
        let numbers: Vec<u16> = line.split(' ').map(|n| n.parse().unwrap()).collect();
        let found = of_radmin(&dir);
        let elsewhere = of_radmin(Path::new("/nonexistent"));
        child.kill().unwrap();
        child.wait().unwrap();
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(found, [(Protocol::Tcp, numbers[0]), (Protocol::Udp, numbers[1])]);
        assert_eq!(elsewhere, []);
    }
}
