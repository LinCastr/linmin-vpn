//! Measurements that need no privilege: pings, path MTU, NAT type.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, ToSocketAddrs, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant};

use linmin_ipc::{Nat, Ping, jitter};

/// IPv4 header (20) and ICMP header (8).
const OVERHEAD: u32 = 28;
const PINGS: u16 = 10;
/// No path has a smaller one (RFC 791 asks for 576 of every host).
const MIN_MTU: u32 = 576;
/// Asked only when the user runs a check. They learn this machine's public
/// address and nothing else.
pub const STUN_SERVERS: [&str; 2] = ["stun.cloudflare.com:3478", "stun.l.google.com:19302"];

/// With an identifier for its packets.
fn icmp_socket() -> io::Result<(UdpSocket, u16)> {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    #[cfg(target_os = "linux")]
    let (option, value) = (libc::IP_MTU_DISCOVER, libc::IP_PMTUDISC_PROBE);
    #[cfg(target_os = "macos")]
    let (option, value) = (libc::IP_DONTFRAG, 1);
    // SAFETY: plain calls; the descriptor is owned right away. UdpSocket only
    // stands for "a datagram socket": connect, send and recv are the same.
    let socket = unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, libc::IPPROTO_ICMP);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        UdpSocket::from_raw_fd(fd)
    };
    let size = size_of_val(&value) as libc::socklen_t;
    // SAFETY: the pointer and length describe one live integer.
    unsafe {
        libc::fcntl(socket.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
        if libc::setsockopt(socket.as_raw_fd(), libc::IPPROTO_IP, option, (&raw const value).cast(), size) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let id = (std::process::id() as u16).wrapping_add(NEXT.fetch_add(1, Ordering::Relaxed));
    Ok((socket, id))
}

/// A packet of `size` bytes in total. Linux puts in an id of its own; macOS leaves
/// both that and the checksum to us.
fn echo_request(size: u32, id: u16, sequence: u16) -> Vec<u8> {
    let mut packet = vec![0u8; (size - OVERHEAD + 8) as usize];
    // Type 8, echo request.
    packet[0] = 8;
    packet[4..6].copy_from_slice(&id.to_be_bytes());
    packet[6..8].copy_from_slice(&sequence.to_be_bytes());
    // The rest is zero, which changes no sum.
    let sum = 0x0800 + u32::from(id) + u32::from(sequence);
    let sum = (sum & 0xffff) + (sum >> 16);
    let sum = !((sum & 0xffff) + (sum >> 16)) as u16;
    packet[2..4].copy_from_slice(&sum.to_be_bytes());
    packet
}

fn is_answer(packet: &[u8], id: u16, sequence: u16) -> bool {
    // macOS leaves the IP header on. An answer starts with a 0, never with a 4.
    let packet = match packet.first() {
        Some(first) if first >> 4 == 4 => packet.get(usize::from(first & 15) * 4..).unwrap_or_default(),
        _ => packet,
    };
    // Linux gives each socket its own answers, macOS gives every socket all of them.
    let ours = cfg!(target_os = "linux") || packet.get(4..6) == Some(&id.to_be_bytes());
    packet.len() >= 8 && packet[0] == 0 && ours && packet[6..8] == sequence.to_be_bytes()
}

/// The delay to many peers at once, for the list. Measured the same way as the
/// ping page does it, so that the two agree.
#[derive(Default)]
pub struct Latencies {
    /// Of each peer, the last rounds; `None` for one it did not answer.
    rounds: HashMap<Ipv4Addr, VecDeque<Option<f32>>>,
    sequence: u16,
}

impl Latencies {
    /// How many rounds count. One odd answer, like the first one, which waits for
    /// ARP, does not show.
    const ROUNDS: usize = 3;

    /// One ping to each of `peers`. Takes as long as `patience`, unless all answer.
    pub fn measure(&mut self, peers: &[Ipv4Addr], patience: Duration) -> io::Result<()> {
        self.rounds.retain(|ip, _| peers.contains(ip));
        let (socket, id) = icmp_socket()?;
        self.sequence = self.sequence.wrapping_add(1);
        let packet = echo_request(OVERHEAD + 56, id, self.sequence);
        let mut waiting = HashMap::new();
        for &ip in peers {
            waiting.insert(ip, Instant::now());
            // Not delivered is not answered.
            let _ = socket.send_to(&packet, (ip, 0));
        }
        let mut answered = HashMap::new();
        let deadline = Instant::now() + patience;
        while !waiting.is_empty()
            && let Some(left) = deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero())
        {
            socket.set_read_timeout(Some(left))?;
            let mut answer = [0u8; 2048];
            // An error is about one peer, or the end of the wait.
            let Ok((n, from)) = socket.recv_from(&mut answer) else { continue };
            if let IpAddr::V4(ip) = from.ip()
                && is_answer(&answer[..n], id, self.sequence)
                && let Some(sent) = waiting.remove(&ip)
            {
                answered.insert(ip, sent.elapsed().as_secs_f32() * 1000.0);
            }
        }
        for &ip in peers {
            let rounds = self.rounds.entry(ip).or_default();
            if rounds.len() == Self::ROUNDS {
                rounds.pop_front();
            }
            rounds.push_back(answered.get(&ip).copied());
        }
        Ok(())
    }

    /// In whole milliseconds, for those who answer.
    pub fn current(&self) -> HashMap<Ipv4Addr, u32> {
        let middle = |rounds: &VecDeque<Option<f32>>| {
            let mut times: Vec<f32> = rounds.iter().flatten().copied().collect();
            times.sort_by(f32::total_cmp);
            times.get(times.len().checked_sub(1)? / 2).map(|ms| (ms.round() as u32).max(1))
        };
        self.rounds.iter().filter_map(|(ip, rounds)| Some((*ip, middle(rounds)?))).collect()
    }
}

/// Unprivileged ICMP echo. Packets never get fragmented on the way.
pub struct Pinger {
    socket: UdpSocket,
    id: u16,
    sequence: u16,
}

impl Pinger {
    pub fn new(to: Ipv4Addr) -> io::Result<Self> {
        let (socket, id) = icmp_socket()?;
        socket.connect((to, 0))?;
        Ok(Self { socket, id, sequence: 0 })
    }

    /// Sends one packet of `size` bytes in total. `None` when it got lost, or
    /// was too big to leave.
    pub fn echo(&mut self, size: u32, timeout: Duration) -> Option<Duration> {
        self.sequence += 1;
        let packet = echo_request(size, self.id, self.sequence);
        let sent = Instant::now();
        self.socket.send(&packet).ok()?;
        let mut answer = [0u8; 2048];
        loop {
            let left = timeout.checked_sub(sent.elapsed()).filter(|d| !d.is_zero())?;
            self.socket.set_read_timeout(Some(left)).ok()?;
            let n = self.socket.recv(&mut answer).ok()?;
            // A late answer to an earlier packet does not count.
            if is_answer(&answer[..n], self.id, self.sequence) {
                return Some(sent.elapsed());
            }
        }
    }

    /// One ordinary ping, in milliseconds.
    pub fn ping(&mut self) -> Option<f32> {
        self.echo(OVERHEAD + 56, Duration::from_secs(1)).map(|t| t.as_secs_f32() * 1000.0)
    }

    pub fn measure(&mut self) -> Option<Ping> {
        let mut times: Vec<f32> = Vec::new();
        for i in 0..PINGS {
            // Silence at the start is silence: do not make the user wait for it.
            if i == 3 && times.is_empty() {
                return None;
            }
            times.extend(self.ping());
            std::thread::sleep(Duration::from_millis(50));
        }
        Some(Ping {
            average_ms: times.iter().sum::<f32>() / times.len() as f32,
            loss_percent: (100 * (PINGS as usize - times.len()) / PINGS as usize) as u8,
            jitter_ms: jitter(&times),
        })
    }

    /// The largest packet that gets through, if `mtu` does not. Only meaningful
    /// towards a host that answers pings.
    pub fn path_mtu(&mut self, mtu: u32) -> Option<u32> {
        let mut passes = |size| (0..3).any(|_| self.echo(size, Duration::from_millis(700)).is_some());
        // The small one again, so that a peer that just left is no black hole.
        if passes(mtu) || !passes(MIN_MTU) {
            return None;
        }
        let (mut good, mut bad) = (MIN_MTU, mtu);
        while bad - good > 8 {
            let middle = good.midpoint(bad);
            if passes(middle) { good = middle } else { bad = middle }
        }
        Some(good)
    }
}

/// The address a packet to `to` would leave from. Sends nothing.
pub fn source_towards(to: Ipv4Addr) -> Option<Ipv4Addr> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    socket.connect((to, 9)).ok()?;
    match socket.local_addr().ok()?.ip() {
        IpAddr::V4(ip) => Some(ip),
        IpAddr::V6(_) => None,
    }
}

/// Asks two servers how they see the same socket. `router` is the outside
/// address the router claims to have, when it said.
pub fn nat(servers: [&str; 2], router: Option<IpAddr>) -> Nat {
    let Ok(socket) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) else { return Nat::Unknown };
    let seen = servers.map(|s| {
        let server = s.to_socket_addrs().ok()?.find(SocketAddr::is_ipv4)?;
        stun(&socket, server)
    });
    let [Some(first), Some(second)] = seen else { return Nat::Unknown };
    let local = source_towards(*first.ip());
    judge(first, second, local, router)
}

fn judge(first: SocketAddrV4, second: SocketAddrV4, local: Option<Ipv4Addr>, router: Option<IpAddr>) -> Nat {
    if local == Some(*first.ip()) {
        Nat::None
    } else if first != second {
        Nat::Strict
    } else if router.is_some_and(|r| r != IpAddr::V4(*first.ip())) {
        Nat::Double
    } else {
        Nat::Friendly
    }
}

const STUN_COOKIE: [u8; 4] = 0x2112_a442u32.to_be_bytes();

/// One STUN binding request (RFC 8489): our address as `server` sees it.
fn stun(socket: &UdpSocket, server: SocketAddr) -> Option<SocketAddrV4> {
    let mut request = [0u8; 20];
    request[1] = 1;
    request[4..8].copy_from_slice(&STUN_COOKIE);
    // SAFETY: fills the 12 bytes it is given.
    if unsafe { libc::getentropy(request[8..].as_mut_ptr().cast(), 12) } != 0 {
        return None;
    }
    for _ in 0..3 {
        socket.send_to(&request, server).ok()?;
        let deadline = Instant::now() + Duration::from_millis(700);
        while let Some(left) = deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()) {
            socket.set_read_timeout(Some(left)).ok()?;
            let mut answer = [0u8; 548];
            let Ok((n, from)) = socket.recv_from(&mut answer) else { break };
            if from == server
                && let Some(address) = parse_stun(&answer[..n], &request[8..])
            {
                return Some(address);
            }
        }
    }
    None
}

fn parse_stun(answer: &[u8], transaction: &[u8]) -> Option<SocketAddrV4> {
    // Binding success, to our request.
    if answer.get(..2)? != [1, 1] || answer.get(4..8)? != STUN_COOKIE || answer.get(8..20)? != transaction {
        return None;
    }
    let mut rest = &answer[20..];
    loop {
        let kind = u16::from_be_bytes(rest.get(..2)?.try_into().ok()?);
        let length = u16::from_be_bytes(rest.get(2..4)?.try_into().ok()?) as usize;
        let value = rest.get(4..4 + length)?;
        // XOR-MAPPED-ADDRESS, IPv4: hidden from routers that rewrite addresses.
        if kind == 0x20 && length == 8 && value[1] == 1 {
            let port = u16::from_be_bytes([value[2] ^ STUN_COOKIE[0], value[3] ^ STUN_COOKIE[1]]);
            let ip: [u8; 4] = std::array::from_fn(|i| value[4 + i] ^ STUN_COOKIE[i]);
            return Some(SocketAddrV4::new(ip.into(), port));
        }
        rest = rest.get(4 + length.next_multiple_of(4)..)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Answers one client, claiming to see it at `address`.
    fn stun_server(address: SocketAddrV4) -> String {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let name = socket.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            let mut request = [0u8; 64];
            let (n, from) = socket.recv_from(&mut request).unwrap();
            assert_eq!((n, &request[..4]), (20, &[0, 1, 0, 0][..]));
            let mut answer = vec![1, 1, 0, 20];
            answer.extend(&request[4..20]);
            // Something else first, with padding: SOFTWARE "abc".
            answer.extend([0x80, 0x22, 0, 3, b'a', b'b', b'c', 0]);
            answer.extend([0, 0x20, 0, 8, 0, 1]);
            answer.extend((address.port() ^ 0x2112).to_be_bytes());
            answer.extend(address.ip().octets().iter().zip(STUN_COOKIE).map(|(a, b)| a ^ b));
            // One that is not from this exchange must be ignored.
            socket.send_to(&[0u8; 20], from).unwrap();
            socket.send_to(&answer, from).unwrap();
        });
        name
    }

    #[test]
    fn tells_nats_apart() {
        let seen = |ports: [u16; 2], router: Option<&str>| {
            let [a, b] = ports.map(|p| stun_server(SocketAddrV4::new([198, 51, 100, 7].into(), p)));
            nat([&a, &b], router.map(|r| r.parse().unwrap()))
        };
        assert_eq!(seen([4000, 4000], None), Nat::Friendly);
        assert_eq!(seen([4000, 4000], Some("198.51.100.7")), Nat::Friendly);
        assert_eq!(seen([4000, 4000], Some("100.64.1.2")), Nat::Double);
        assert_eq!(seen([4000, 4001], None), Nat::Strict);
        let public = SocketAddrV4::new([198, 51, 100, 7].into(), 4000);
        assert_eq!(judge(public, public, Some(*public.ip()), None), Nat::None);
        assert_eq!(nat(["127.0.0.1:1", "127.0.0.1:1"], None), Nat::Unknown);
    }

    #[test]
    fn damaged_stun_answers_are_ignored() {
        let mut answer = vec![1, 1, 0, 8, 0x21, 0x12, 0xa4, 0x42];
        answer.extend([7; 12]);
        for tail in [&[][..], &[0, 0x20], &[0, 0x20, 0, 8, 0, 1], &[0, 0x20, 0xff, 0xff, 1]] {
            assert_eq!(parse_stun(&[&answer[..], tail].concat(), &[7; 12]), None);
        }
    }

    #[test]
    fn one_odd_answer_does_not_show() {
        let ip = Ipv4Addr::new(26, 0, 0, 2);
        let shown = |rounds: &[Option<f32>]| {
            let rounds = [(ip, rounds.iter().copied().collect())].into();
            Latencies { rounds, sequence: 0 }.current().get(&ip).copied()
        };
        assert_eq!(shown(&[Some(51.0), Some(24.4)]), Some(24));
        assert_eq!(shown(&[Some(24.0), Some(300.0), Some(26.0)]), Some(26));
        assert_eq!(shown(&[None, None, Some(30.0)]), Some(30));
        assert_eq!(shown(&[Some(0.2)]), Some(1));
        assert_eq!(shown(&[None, None, None]), None);
    }

    #[test]
    fn echo_requests_add_up_and_answers_are_recognized() {
        for (id, sequence) in [(0, 0), (0x1234, 7), (0xffff, 0xffff)] {
            let mut packet = echo_request(OVERHEAD + 56, id, sequence);
            assert_eq!(packet.len(), 64);
            let sum: u32 = packet.chunks(2).map(|b| u32::from(u16::from_be_bytes([b[0], b[1]]))).sum();
            assert_eq!((sum & 0xffff) + (sum >> 16), 0xffff);
            assert!(!is_answer(&packet, id, sequence), "a question is no answer");
            packet[0] = 0;
            assert!(is_answer(&packet, id, sequence));
            let mut with_header = vec![0x45; 20];
            with_header.extend(&packet);
            assert!(is_answer(&with_header, id, sequence));
            assert!(!is_answer(&packet, id, sequence.wrapping_add(1)));
        }
        assert!(!is_answer(&[], 0, 0) && !is_answer(&[0x4f; 8], 0, 0));
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn pings_this_very_machine() {
        assert_eq!(Pinger::new(Ipv4Addr::LOCALHOST).unwrap().measure().unwrap().loss_percent, 0);
        let mut all = Latencies::default();
        all.measure(&[Ipv4Addr::LOCALHOST], Duration::from_secs(1)).unwrap();
        assert_eq!(all.current().len(), 1);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn measures_loss_and_black_holes() {
        // In a network of its own, where it may set the MTU and drop packets.
        let out = std::process::Command::new("unshare")
            .args(["--user", "--map-root-user", "--net", "sh", "-c"])
            .arg(
                "echo 0 0 >/proc/sys/net/ipv4/ping_group_range && ip link set lo mtu 1500 up && \
                 nft add table ip t && nft 'add chain ip t i { type filter hook input priority 0; }' && \
                 nft add rule ip t i ip daddr 127.0.0.2 meta length gt 1380 drop && \
                 nft add rule ip t i ip daddr 127.0.0.3 drop && \
                 exec \"$0\" --exact probe::tests::inside --ignored --nocapture",
            )
            .arg(std::env::current_exe().unwrap())
            .output()
            .unwrap();
        let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        assert!(out.status.success() && text.contains("1 passed"), "{text}");
    }

    #[test]
    #[ignore = "started by `measures_loss_and_black_holes`"]
    fn inside() {
        let mut good = Pinger::new(Ipv4Addr::LOCALHOST).unwrap();
        assert_eq!(good.measure().unwrap().loss_percent, 0);
        assert_eq!(good.path_mtu(1500), None);
        let mut hole = Pinger::new([127, 0, 0, 2].into()).unwrap();
        assert!(hole.measure().is_some());
        let found = hole.path_mtu(1500).unwrap();
        assert!((1372..=1380).contains(&found), "{found}");
        let mut silent = Pinger::new([127, 0, 0, 3].into()).unwrap();
        assert_eq!(silent.measure(), None);
        // All of them at once: who is silent takes nothing from the others.
        let [good, hole, silent] = [1, 2, 3].map(|last| Ipv4Addr::new(127, 0, 0, last));
        let mut all = Latencies::default();
        all.measure(&[silent, good, hole], Duration::from_millis(200)).unwrap();
        assert_eq!(all.current(), [(good, 1), (hole, 1)].into());
        all.measure(&[good], Duration::from_millis(200)).unwrap();
        assert_eq!(all.current(), [(good, 1)].into(), "who left is forgotten");
        assert_eq!(source_towards([26, 1, 1, 1].into()), None);
    }
}
