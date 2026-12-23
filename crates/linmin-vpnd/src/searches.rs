//! Copies the LAN searches of this machine's games to the VPN.
//!
//! Older games find each other by broadcast, or by multicast. The kernel sends
//! such a packet out of one interface, the local network's, so friends on the VPN
//! never see it. While this is on, each one this machine sends goes to the VPN as
//! well, with our VPN address as its source, so that answers find the way back.
//! The local network keeps getting its own.
//!
//! Only packets that this machine sends are copied. What other devices send, a
//! printer or a TV, stays at home, and so nothing can go in circles either.

use std::collections::HashSet;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::Error;
use std::mem::{size_of, zeroed};
use std::net::{Ipv4Addr, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};

use crate::link;

/// How often to look for groups that games joined, and whether to stop.
const TICK: Duration = Duration::from_millis(200);
const GROUPS_EVERY: Duration = Duration::from_secs(2);
/// A program may send the same thing out of every interface it finds.
const REPEAT: Duration = Duration::from_secs(1);
/// What the kernel allows for one socket by default.
const MAX_GROUPS: usize = 20;

/// Services at home that search the same way. Friends have no use for them, and
/// they tell what is on this network. Ports below 1024 are left out as well.
const NOT_GAMES: [u16; 16] = [
    1716,  // KDE Connect
    1900,  // UPnP
    3289,  // Epson
    3702,  // WS-Discovery: printers and file sharing
    5353,  // mDNS
    5355,  // LLMNR
    5678,  // MikroTik
    6771,  // BitTorrent
    7359,  // Jellyfin
    8610,  // Canon
    8612,  // Canon
    17500, // Dropbox
    21027, // Syncthing
    27036, // Steam's own, for streaming at home; games use other ports
    32412, // Plex
    57621, // Spotify
];

/// The VPN's address, which Radmin may change. 0 when there is none.
#[derive(Clone, Default)]
pub struct Address(Arc<AtomicU32>);

impl Address {
    pub fn set(&self, ip: Option<Ipv4Addr>) {
        self.0.store(ip.map_or(0, u32::from), Ordering::Relaxed);
    }

    fn get(&self) -> Option<Ipv4Addr> {
        Some(self.0.load(Ordering::Relaxed)).filter(|&ip| ip != 0).map(Ipv4Addr::from)
    }
}

/// Copies until it is dropped.
pub struct Copier {
    stop: Arc<AtomicBool>,
}

impl Copier {
    pub fn start(address: Address) -> Result<Self> {
        let vpn = link::index().context("the interface is gone")?;
        let wire = Wire::open(vpn).context("listen for LAN searches")?;
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        std::thread::spawn(move || copy(&wire, &address, &stopped));
        Ok(Self { stop })
    }
}

impl Drop for Copier {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn copy(wire: &Wire, address: &Address, stop: &AtomicBool) {
    let mut buffer = vec![0; 1 << 16];
    let mut recent = Recent::default();
    let mut groups = Groups::new(wire.vpn);
    let mut complained = false;
    while !stop.load(Ordering::Relaxed) {
        groups.follow();
        let Some((length, from)) = wire.receive(&mut buffer) else { continue };
        let Some(ours) = address.get() else { continue };
        let Some((packet, to)) = translate(&buffer[..length], ours) else { continue };
        let source = Ipv4Addr::new(buffer[12], buffer[13], buffer[14], buffer[15]);
        if !is_ours(source) || recent.repeats(&packet, from) {
            continue;
        }
        if let Err(e) = wire.send(&packet, to)
            // Larger than the VPN takes; no search is.
            && e.raw_os_error() != Some(libc::EMSGSIZE)
            && !std::mem::replace(&mut complained, true)
        {
            eprintln!("linmin-vpnd: LAN searches: {e}");
        }
    }
}

/// Whether a program of this machine sent it, and not a virtual machine or a
/// container that shares the interface.
fn is_ours(source: Ipv4Addr) -> bool {
    // The kernel only lets a program take an address that is here.
    !source.is_loopback() && !source.is_unspecified() && UdpSocket::bind((source, 0)).is_ok()
}

/// Whether to leave a group to the local network.
fn stays_home(group: Ipv4Addr) -> bool {
    // The network's own housekeeping, UPnP, and the one that has a route.
    group.octets()[..3] == [224, 0, 0] || group == Ipv4Addr::new(239, 255, 255, 250) || group == link::DISCOVERY_GROUP
}

/// The packet for the VPN, and where it goes. `None` if it should stay.
///
/// The kernel's filter lets only UDP packets through that are for everyone on
/// the network, but everything is checked again here.
fn translate(packet: &[u8], ours: Ipv4Addr) -> Option<(Vec<u8>, Ipv4Addr)> {
    let word = |at: usize| Some(u16::from_be_bytes([*packet.get(at)?, *packet.get(at + 1)?]));
    let header = usize::from(packet.first()? & 0xf) * 4;
    let total = usize::from(word(2)?);
    if packet[0] >> 4 != 4 || header < 20 || total > packet.len() || total < header + 8 || packet[9] != 17 {
        return None;
    }
    // A piece of a larger packet.
    if word(6)? & 0x3fff != 0 {
        return None;
    }
    let port = word(header + 2)?;
    if port < 1024 || NOT_GAMES.contains(&port) || usize::from(word(header + 4)?) != total - header {
        return None;
    }
    let to = match Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]) {
        Ipv4Addr::BROADCAST => Ipv4Addr::BROADCAST,
        group if group.is_multicast() => Some(group).filter(|&g| !stays_home(g))?,
        // The local network's own broadcast address. The VPN has another.
        _ => link::BROADCAST,
    };

    let mut out = packet[..total].to_vec();
    out[12..16].copy_from_slice(&ours.octets());
    out[16..20].copy_from_slice(&to.octets());
    out[10..12].fill(0);
    let sum = checksum(0, &out[..header]);
    out[10..12].copy_from_slice(&sum.to_be_bytes());

    // The kernel often leaves this one to the network card, so it is not there
    // to be corrected. It covers the addresses too.
    out[header + 6..header + 8].fill(0);
    let pseudo = sum_words(17 + (total - header) as u32, &out[12..20]);
    let sum = checksum(pseudo, &out[header..]);
    // 0 would mean that there is none.
    let sum = if sum == 0 { 0xffff } else { sum };
    out[header + 6..header + 8].copy_from_slice(&sum.to_be_bytes());
    Some((out, to))
}

fn sum_words(start: u32, bytes: &[u8]) -> u32 {
    bytes.chunks(2).fold(start, |sum, w| sum + u32::from(u16::from_be_bytes([w[0], *w.get(1).unwrap_or(&0)])))
}

fn checksum(start: u32, bytes: &[u8]) -> u16 {
    let mut sum = sum_words(start, bytes);
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Packets that went out lately, to copy each only once however many interfaces
/// it left from.
#[derive(Default)]
struct Recent(Vec<(u64, i32, Instant)>);

impl Recent {
    fn repeats(&mut self, packet: &[u8], interface: i32) -> bool {
        self.0.retain(|(_, _, when)| when.elapsed() < REPEAT);
        // Ports, length and content. The header has a number that changes, and
        // the checksum depends on nothing else.
        let header = usize::from(packet[0] & 0xf) * 4;
        let mut hasher = DefaultHasher::new();
        packet[header..].hash(&mut hasher);
        let hash = hasher.finish();
        match self.0.iter_mut().find(|(known, ..)| *known == hash) {
            // The same program asking again.
            Some((_, first, when)) if *first == interface => *when = Instant::now(),
            Some(_) => return true,
            None => self.0.push((hash, interface, Instant::now())),
        }
        false
    }
}

/// The sockets that see what leaves this machine and write to the VPN.
struct Wire {
    socket: OwnedFd,
    vpn: i32,
}

impl Wire {
    fn open(vpn: i32) -> std::io::Result<Self> {
        // SAFETY: plain system calls, with structures that outlive them.
        unsafe {
            // Protocol 0: nothing arrives before the filter is in place.
            let fd = libc::socket(libc::AF_PACKET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
            if fd < 0 {
                return Err(Error::last_os_error());
            }
            let socket = OwnedFd::from_raw_fd(fd);
            let mut program = filter(vpn);
            let program = libc::sock_fprog { len: program.len() as u16, filter: program.as_mut_ptr() };
            set(&socket, libc::SOL_SOCKET, libc::SO_ATTACH_FILTER, &program)?;
            let wait = libc::timeval { tv_sec: 0, tv_usec: TICK.as_micros() as _ };
            set(&socket, libc::SOL_SOCKET, libc::SO_RCVTIMEO, &wait)?;
            let mut all: libc::sockaddr_ll = zeroed();
            all.sll_family = libc::AF_PACKET as u16;
            // Sent packets are only shown to those who ask for all protocols.
            all.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
            if libc::bind(fd, (&raw const all).cast(), size_of::<libc::sockaddr_ll>() as u32) != 0 {
                return Err(Error::last_os_error());
            }
            Ok(Self { socket, vpn })
        }
    }

    /// The next packet, from its IP header on, and the interface it left from.
    fn receive(&self, buffer: &mut [u8]) -> Option<(usize, i32)> {
        // SAFETY: the kernel writes at most the lengths it is given.
        unsafe {
            let mut from: libc::sockaddr_ll = zeroed();
            let mut length = size_of::<libc::sockaddr_ll>() as u32;
            let n = libc::recvfrom(
                self.socket.as_raw_fd(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                0,
                (&raw mut from).cast(),
                &mut length,
            );
            match usize::try_from(n) {
                Ok(n) => Some((n, from.sll_ifindex)),
                Err(_) => {
                    // The interface went down, say; the timeout sets the pace otherwise.
                    if Error::last_os_error().kind() != std::io::ErrorKind::WouldBlock {
                        std::thread::sleep(TICK);
                    }
                    None
                }
            }
        }
    }

    fn send(&self, packet: &[u8], to: Ipv4Addr) -> std::io::Result<()> {
        let [_, b, c, d] = to.octets();
        let mac = if to.is_multicast() { [0x01, 0x00, 0x5e, b & 0x7f, c, d] } else { [0xff; 6] };
        // SAFETY: as above.
        let sent = unsafe {
            let mut address: libc::sockaddr_ll = zeroed();
            address.sll_family = libc::AF_PACKET as u16;
            address.sll_protocol = (libc::ETH_P_IP as u16).to_be();
            address.sll_ifindex = self.vpn;
            address.sll_halen = 6;
            address.sll_addr[..6].copy_from_slice(&mac);
            libc::sendto(
                self.socket.as_raw_fd(),
                packet.as_ptr().cast(),
                packet.len(),
                libc::MSG_DONTWAIT,
                (&raw const address).cast(),
                size_of::<libc::sockaddr_ll>() as u32,
            )
        };
        if sent < 0 { Err(Error::last_os_error()) } else { Ok(()) }
    }
}

/// # Safety
/// `value` must be what the option takes.
unsafe fn set<T>(socket: &impl AsRawFd, level: i32, option: i32, value: &T) -> std::io::Result<()> {
    let length = size_of::<T>() as u32;
    match unsafe { libc::setsockopt(socket.as_raw_fd(), level, option, (&raw const *value).cast(), length) } {
        0 => Ok(()),
        _ => Err(Error::last_os_error()),
    }
}

/// Runs in the kernel for every packet, so that the rest of the machine's traffic
/// never gets here: sent by this machine, not on the VPN, IPv4, UDP, and for
/// everyone on the network.
fn filter(vpn: i32) -> Vec<libc::sock_filter> {
    const DROP: u8 = u8::MAX;
    const WORD: u32 = libc::BPF_LD | libc::BPF_W | libc::BPF_ABS;
    const BYTE: u32 = libc::BPF_LD | libc::BPF_B | libc::BPF_ABS;
    const EQUAL: u32 = libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K;
    const AT_LEAST: u32 = libc::BPF_JMP | libc::BPF_JGE | libc::BPF_K;
    const HAS_BIT: u32 = libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K;
    const RETURN: u32 = libc::BPF_RET | libc::BPF_K;
    /// `linux/if_packet.h`
    const PACKET_OUTGOING: u32 = 4;
    let about = |what: i32| (libc::SKF_AD_OFF + what) as u32;
    // Code, operand, and how many steps to skip if so and if not.
    let steps = [
        (WORD, about(libc::SKF_AD_PKTTYPE), 0, 0),
        (EQUAL, PACKET_OUTGOING, 0, DROP),
        (WORD, about(libc::SKF_AD_IFINDEX), 0, 0),
        (EQUAL, vpn as u32, DROP, 0),
        (WORD, about(libc::SKF_AD_PROTOCOL), 0, 0),
        (EQUAL, libc::ETH_P_IP as u32, 0, DROP),
        (BYTE, 9, 0, 0),
        (EQUAL, libc::IPPROTO_UDP as u32, 0, DROP),
        // On Ethernet and Wi-Fi the frame says whether it is for everyone. Only
        // that tells a local network's broadcast address from any other.
        (WORD, about(libc::SKF_AD_HATYPE), 0, 0),
        (EQUAL, u32::from(libc::ARPHRD_ETHER), 0, 2),
        (BYTE, libc::SKF_LL_OFF as u32, 0, 0),
        (HAS_BIT, 1, 2, 0),
        // Elsewhere, another VPN for one, the IP address has to do.
        (BYTE, 16, 0, 0),
        (AT_LEAST, 224, 0, DROP),
        (RETURN, u32::MAX, 0, 0),
        (RETURN, 0, 0, 0),
    ];
    let last = steps.len() - 1;
    let steps = steps.into_iter().enumerate().map(|(i, (code, k, yes, no))| {
        let skip = |n: u8| if n == DROP { (last - i - 1) as u8 } else { n };
        libc::sock_filter { code: code as u16, jt: skip(yes), jf: skip(no), k }
    });
    steps.collect()
}

/// Lets the searches of friends in. The kernel takes a multicast packet only on
/// an interface where somebody joined its group, and games join on one: the
/// local network's.
struct Groups {
    vpn: i32,
    /// Holds the memberships; they end with it.
    member: Option<UdpSocket>,
    joined: HashSet<Ipv4Addr>,
    looked: Option<Instant>,
}

impl Groups {
    fn new(vpn: i32) -> Self {
        let member = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).ok();
        Self { vpn, member, joined: HashSet::new(), looked: None }
    }

    fn follow(&mut self) {
        if self.looked.is_some_and(|t| t.elapsed() < GROUPS_EVERY) {
            return;
        }
        self.looked = Some(Instant::now());
        let table = std::fs::read_to_string("/proc/net/igmp").unwrap_or_default();
        let wanted = groups_elsewhere(&table, self.vpn);
        for group in self.joined.difference(&wanted).copied().collect::<Vec<_>>() {
            self.change(group, false);
            self.joined.remove(&group);
        }
        for group in wanted.difference(&self.joined).copied().collect::<Vec<_>>() {
            if self.joined.len() < MAX_GROUPS && self.change(group, true) {
                self.joined.insert(group);
            }
        }
    }

    fn change(&self, group: Ipv4Addr, join: bool) -> bool {
        let Some(member) = &self.member else { return false };
        let request = libc::ip_mreqn {
            imr_multiaddr: libc::in_addr { s_addr: u32::from(group).to_be() },
            imr_address: libc::in_addr { s_addr: 0 },
            imr_ifindex: self.vpn,
        };
        let option = if join { libc::IP_ADD_MEMBERSHIP } else { libc::IP_DROP_MEMBERSHIP };
        // SAFETY: both options take an `ip_mreqn`.
        unsafe { set(member, libc::IPPROTO_IP, option, &request) }.is_ok()
    }
}

/// The groups in `/proc/net/igmp` that some program joined on another interface.
fn groups_elsewhere(table: &str, vpn: i32) -> HashSet<Ipv4Addr> {
    let mut groups = HashSet::new();
    let mut interface = None;
    for line in table.lines().skip(1) {
        let first = line.split_whitespace().next().unwrap_or_default();
        // An interface's line starts at the margin, its groups below do not.
        if !line.starts_with(char::is_whitespace) {
            interface = first.parse::<i32>().ok();
        } else if interface.is_some_and(|i| i != vpn)
            && let Ok(group) = u32::from_str_radix(first, 16)
        {
            groups.insert(Ipv4Addr::from(group.to_ne_bytes()));
        }
    }
    groups.retain(|&g| g.is_multicast() && !stays_home(g));
    groups
}

#[cfg(test)]
mod tests {
    use super::*;

    const OURS: Ipv4Addr = Ipv4Addr::new(26, 1, 2, 3);

    fn packet(to: [u8; 4], port: u16, payload: &[u8]) -> Vec<u8> {
        let total = (28 + payload.len()) as u16;
        let mut p = vec![0x45, 0, 0, 0, 0x12, 0x34, 0x40, 0, 64, 17, 0xde, 0xad, 192, 168, 1, 10];
        p[2..4].copy_from_slice(&total.to_be_bytes());
        p.extend(to);
        p.extend(6112u16.to_be_bytes());
        p.extend(port.to_be_bytes());
        p.extend((total - 20).to_be_bytes());
        p.extend([0xbe, 0xef]);
        p.extend(payload);
        p
    }

    #[test]
    fn a_search_gets_our_address_and_new_checksums() {
        for payload in [&b"who is there"[..], b"odd", b""] {
            // What the kernel adds after the end does not count.
            let mut sent = packet([192, 168, 1, 255], 6112, payload);
            let length = sent.len();
            sent.extend([0; 6]);
            let (copy, to) = translate(&sent, OURS).unwrap();
            assert_eq!(to, Ipv4Addr::new(26, 255, 255, 255));
            assert_eq!(copy.len(), length);
            assert_eq!(copy[12..20], [26, 1, 2, 3, 26, 255, 255, 255]);
            assert_eq!(&copy[28..], payload);
            // A right checksum makes the sum come out as zero.
            assert_eq!(checksum(0, &copy[..20]), 0);
            let pseudo = sum_words(17 + (length as u32 - 20), &copy[12..20]);
            assert_eq!(checksum(pseudo, &copy[20..]), 0);
        }
    }

    #[test]
    fn destinations() {
        let to = |ip| translate(&packet(ip, 6112, b"x"), OURS).map(|(_, to)| to.octets());
        assert_eq!(to([255; 4]), Some([255; 4]));
        assert_eq!(to([239, 1, 2, 3]), Some([239, 1, 2, 3]));
        assert_eq!(to([224, 0, 0, 251]), None);
        assert_eq!(to([239, 255, 255, 250]), None);
        assert_eq!(to([224, 0, 2, 60]), None);
    }

    #[test]
    fn services_at_home_stay_at_home() {
        for port in [67, 137, 138, 1023, 1900, 5353, 57621] {
            assert!(translate(&packet([255; 4], port, b"x"), OURS).is_none(), "{port}");
        }
        assert!(translate(&packet([255; 4], 27015, b"x"), OURS).is_some());
    }

    #[test]
    fn damaged_packets_are_left_alone() {
        let good = packet([255; 4], 6112, b"hello");
        for length in 0..good.len() {
            assert!(translate(&good[..length], OURS).is_none(), "{length}");
        }
        let with = |at: usize, value: u8| {
            let mut p = good.clone();
            p[at] = value;
            translate(&p, OURS)
        };
        assert!(with(0, 0x65).is_none(), "IPv6");
        assert!(with(0, 0x44).is_none() && with(0, 0x4f).is_none(), "header length");
        assert!(with(6, 0x20).is_none() && with(7, 1).is_none(), "fragments");
        assert!(with(9, 6).is_none(), "TCP");
        assert!(with(25, 200).is_none(), "UDP length");
    }

    #[test]
    fn one_copy_for_all_interfaces() {
        let (packet, _) = translate(&packet([255; 4], 6112, b"x"), OURS).unwrap();
        let mut recent = Recent::default();
        assert!(!recent.repeats(&packet, 2));
        assert!(recent.repeats(&packet, 3));
        assert!(!recent.repeats(&packet, 2), "asking again is not a repeat");
        assert!(recent.repeats(&packet, 3));
    }

    #[test]
    fn follows_groups_of_other_interfaces() {
        let table = "Idx\tDevice    : Count Querier\tGroup    Users Timer\tReporter
1\tlo        :     1      V3
\t\t\t\t010000E0     1 0:00000000\t\t0
3\twlan0     :     3      V2
\t\t\t\tFB0000E0     5 0:00000000\t\t0
\t\t\t\t030201EF     1 0:00000000\t\t0
9\tradminvpn0:     1      V3
\t\t\t\t040201EF     1 0:00000000\t\t0
";
        let expected = if cfg!(target_endian = "little") { vec![Ipv4Addr::new(239, 1, 2, 3)] } else { vec![] };
        assert_eq!(groups_elsewhere(table, 9), expected.into_iter().collect());
        assert!(groups_elsewhere("", 9).is_empty());
    }
}
