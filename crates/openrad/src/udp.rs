//! UDP rendezvous and reliable datagram channel.
//! Socket reachability is never authentication; the caller still runs peer SH.
use anyhow::{bail, ensure, Context, Result};
use std::{
    borrow::Cow,
    collections::{BTreeMap, VecDeque},
    net::{IpAddr, SocketAddr, UdpSocket},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

fn u16be(b: &[u8], at: usize) -> Result<u16> {
    let end = at.checked_add(2).context("datagram offset overflow")?;
    b.get(at..end)
        .and_then(|s| <&[u8; 2]>::try_from(s).ok())
        .map(|s| u16::from_be_bytes(*s))
        .context("truncated datagram u16")
}

fn u32be(b: &[u8], at: usize) -> Result<u32> {
    let end = at.checked_add(4).context("datagram offset overflow")?;
    b.get(at..end)
        .and_then(|s| <&[u8; 4]>::try_from(s).ok())
        .map(|s| u32::from_be_bytes(*s))
        .context("truncated datagram u32")
}
pub fn mapped(a: SocketAddr) -> SocketAddr {
    match a {
        SocketAddr::V4(v) => SocketAddr::new(IpAddr::V6(v.ip().to_ipv6_mapped()), v.port()),
        _ => a,
    }
}
fn canonical(a: SocketAddr) -> SocketAddr {
    match a {
        SocketAddr::V6(v) => v
            .ip()
            .to_ipv4_mapped()
            .map(|ip| SocketAddr::new(ip.into(), v.port()))
            .unwrap_or(a),
        _ => a,
    }
}
pub fn punch(nonce: u16, remote_port: u16, local_port: u16, kind: u8) -> [u8; 7] {
    let mut b = [0; 7];
    b[..2].copy_from_slice(&nonce.to_be_bytes());
    b[2..4].copy_from_slice(&remote_port.to_be_bytes());
    b[4..6].copy_from_slice(&local_port.to_be_bytes());
    b[6] = kind;
    b
}
pub fn valid_punch(b: &[u8], nonce: u16) -> bool {
    b.len() == 7
        && u16be(b, 0).is_ok_and(|v| v == nonce)
        && u16be(b, 2).is_ok_and(|v| v != 0)
        && u16be(b, 4).is_ok_and(|v| v != 0)
        && matches!(b.get(6), Some(b'P' | b'A' | b'C'))
}

/// Parse a correlated UDP endpoint discovery response.
pub fn mapped_response(data: &[u8], transaction: &[u8; 16]) -> Result<SocketAddr> {
    ensure!(
        data.len() >= 20 && u16be(data, 0)? == 0x0101 && data[4..20] == *transaction,
        "UES response correlation/type"
    );
    ensure!(
        u16be(data, 2)? as usize == data.len() - 20,
        "UES response length"
    );
    let mut at = 20;
    let mut mapped = None;
    while at < data.len() {
        ensure!(data.len() - at >= 4, "truncated UES attribute");
        let kind = u16be(data, at)?;
        let len = u16be(data, at + 2)? as usize;
        at += 4;
        ensure!(len <= data.len() - at, "truncated UES value");
        if kind == 1 {
            ensure!(
                mapped.is_none() && len == 8 && data[at] == 0 && data[at + 1] == 1,
                "invalid UES mapped address"
            );
            let ip =
                std::net::Ipv4Addr::new(data[at + 4], data[at + 5], data[at + 6], data[at + 7]);
            let port = u16be(data, at + 2)?;
            ensure!(
                port != 0 && !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast(),
                "invalid UES mapping"
            );
            mapped = Some(SocketAddr::new(ip.into(), port));
        }
        at += len;
    }
    mapped.ok_or_else(|| anyhow::anyhow!("missing UES mapping"))
}
/// How the two authenticated hosts saw this socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MappingAgreement {
    /// Both hosts reported the same mapping (endpoint-independent NAT).
    Agree,
    /// Only one host answered before the deadline.
    OneServer,
    /// The hosts reported different mappings (endpoint-dependent NAT). The
    /// first host's observation is still advertised: the peer's punches to it
    /// are harmless, and our punches can still open a path to a peer whose NAT
    /// filters by address only. No other port is predicted or probed.
    Varies,
}
impl MappingAgreement {
    pub fn label(self) -> &'static str {
        match self {
            Self::Agree => "two_servers_agree",
            Self::OneServer => "one_server",
            Self::Varies => "mapping_varies_by_destination",
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mapping {
    pub endpoint: SocketAddr,
    pub agreement: MappingAgreement,
}

/// Query two authenticated hosts concurrently on the same socket and compare
/// their observations. A lone answer is used only after the deadline.
pub fn discover_mapping(
    socket: &UdpSocket,
    hosts: &[std::net::Ipv4Addr],
    stop: &Option<Arc<AtomicBool>>,
) -> Result<Mapping> {
    let hosts: Vec<_> = hosts
        .iter()
        .copied()
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    ensure!(hosts.len() >= 2, "insufficient authenticated UES hosts");
    let choice = crate::crypto::random(3);
    let start = choice[0] as usize % hosts.len();
    let servers = std::array::from_fn(|index| {
        SocketAddr::new(
            hosts[(start + index) % hosts.len()].into(),
            17301 + (choice[index + 1] as u16 % 99),
        )
    });
    discover_mapping_at(socket, servers, stop, MAPPING_TIMEOUT)
}

const MAPPING_TIMEOUT: Duration = Duration::from_millis(2500);
/// Request offsets from the start of discovery. A lost request or reply is
/// resent quickly instead of costing the mapped UDP path for this attempt.
const MAPPING_RESENDS: [Duration; 4] = [
    Duration::ZERO,
    Duration::from_millis(400),
    Duration::from_millis(900),
    Duration::from_millis(1500),
];

fn discover_mapping_at(
    socket: &UdpSocket,
    servers: [SocketAddr; 2],
    stop: &Option<Arc<AtomicBool>>,
    duration: Duration,
) -> Result<Mapping> {
    socket.set_nonblocking(true)?;
    let transactions: [[u8; 16]; 2] = std::array::from_fn(|_| crate::crypto::random_array());
    let mut addresses = [None; 2];
    let started = Instant::now();
    let until = started + duration;
    let mut sends = 0;
    let mut data = [0; 2048];
    loop {
        ensure!(
            !stop.as_ref().is_some_and(|s| s.load(Ordering::Relaxed)),
            "cancelled"
        );
        if Instant::now() >= until {
            // One authenticated observation is the same mapping a single
            // server would have reported; it is better than no candidate.
            return match addresses {
                [Some(endpoint), None] | [None, Some(endpoint)] => Ok(Mapping {
                    endpoint,
                    agreement: MappingAgreement::OneServer,
                }),
                _ => bail!("UES mapping timeout"),
            };
        }
        if MAPPING_RESENDS
            .get(sends)
            .is_some_and(|offset| started.elapsed() >= *offset)
        {
            for (index, server) in servers.iter().enumerate() {
                if addresses[index].is_none() {
                    let request = [vec![0, 1, 0, 0], transactions[index].to_vec()].concat();
                    send_best_effort(socket.send_to(&request, mapped(*server)))?;
                }
            }
            sends += 1;
        }
        match socket.recv_from(&mut data) {
            Ok((n, source)) => {
                if let Some(index) = servers.iter().position(|s| *s == canonical(source)) {
                    if addresses[index].is_none() {
                        if let Ok(address) = mapped_response(&data[..n], &transactions[index]) {
                            addresses[index] = Some(address);
                        }
                    }
                }
                if let [Some(a), Some(b)] = addresses {
                    return Ok(Mapping {
                        endpoint: a,
                        agreement: if a == b {
                            MappingAgreement::Agree
                        } else {
                            MappingAgreement::Varies
                        },
                    });
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => return Err(e.into()),
        }
    }
}

/// Mapping is independent of coordinator reads and direct/relay handshakes.
/// Own and join this worker so a winning path or disconnect closes its socket.
pub(crate) struct MappingDiscovery {
    results: std::sync::mpsc::Receiver<Result<(UdpSocket, Mapping)>>,
    cancel: Arc<AtomicBool>,
    worker: Option<std::thread::JoinHandle<()>>,
}
impl MappingDiscovery {
    pub(crate) fn start(hosts: Vec<std::net::Ipv4Addr>) -> Result<Self> {
        let (sender, results) = std::sync::mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let stop = cancel.clone();
        let worker = std::thread::Builder::new()
            .name("udp-mapping".into())
            .spawn(move || {
                let result = (|| {
                    let socket = bind_dual_stack()?;
                    let mapping = discover_mapping(&socket, &hosts, &Some(stop))?;
                    Ok((socket, mapping))
                })();
                let _ = sender.send(result);
            })?;
        Ok(Self {
            results,
            cancel,
            worker: Some(worker),
        })
    }
    pub(crate) fn poll(&self) -> Option<Result<(UdpSocket, Mapping)>> {
        self.results.try_recv().ok()
    }
}
impl Drop for MappingDiscovery {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// Advertise only addresses on the interface used by the authenticated coordinator.
/// Interface inventory is local, not network discovery or probing.
pub fn bind_candidates(route_ip: IpAddr) -> Result<(UdpSocket, Vec<SocketAddr>)> {
    let socket = bind_dual_stack()?;
    let port = socket.local_addr()?.port();
    Ok((socket, local_candidates(route_ip, port)?))
}
pub fn local_candidates(route_ip: IpAddr, port: u16) -> Result<Vec<SocketAddr>> {
    candidates_from_inventory(interface_inventory()?, route_ip, port)
}

fn candidates_from_inventory(
    entries: Vec<(Vec<u8>, IpAddr)>,
    route_ip: IpAddr,
    port: u16,
) -> Result<Vec<SocketAddr>> {
    let interface = entries
        .iter()
        .find(|(_, ip)| *ip == route_ip)
        .map(|(name, _)| name.clone());
    let mut candidates: Vec<_> = entries
        .into_iter()
        .filter(|(name, ip)| {
            interface.as_ref() == Some(name)
                && !ip.is_unspecified()
                && !ip.is_multicast()
                && !ip.is_loopback()
                && !matches!(ip, IpAddr::V6(v) if v.is_unicast_link_local())
        })
        .map(|(_, ip)| SocketAddr::new(ip, port))
        .collect();
    candidates.sort();
    candidates.dedup();
    candidates.truncate(32);
    ensure!(!candidates.is_empty(), "no routable local UDP candidates");
    Ok(candidates)
}

#[cfg(unix)]
fn interface_inventory() -> Result<Vec<(Vec<u8>, IpAddr)>> {
    let mut head = std::ptr::null_mut();
    // SAFETY: libc initializes a linked list; it is read only until freeifaddrs below.
    ensure!(
        unsafe { libc::getifaddrs(&mut head) } == 0,
        "local interface inventory failed"
    );
    let mut entries = vec![];
    let mut at = head;
    while !at.is_null() {
        // SAFETY: at and its address/name pointers belong to the live getifaddrs list.
        unsafe {
            let entry = &*at;
            if !entry.ifa_addr.is_null() && !entry.ifa_name.is_null() {
                let ip = match (*entry.ifa_addr).sa_family as i32 {
                    libc::AF_INET => Some(IpAddr::V4(std::net::Ipv4Addr::from(
                        (*(entry.ifa_addr as *const libc::sockaddr_in))
                            .sin_addr
                            .s_addr
                            .to_ne_bytes(),
                    ))),
                    libc::AF_INET6 => Some(IpAddr::V6(std::net::Ipv6Addr::from(
                        (*(entry.ifa_addr as *const libc::sockaddr_in6))
                            .sin6_addr
                            .s6_addr,
                    ))),
                    _ => None,
                };
                if let Some(ip) = ip {
                    entries.push((
                        std::ffi::CStr::from_ptr(entry.ifa_name).to_bytes().to_vec(),
                        ip,
                    ));
                }
            }
            at = entry.ifa_next;
        }
    }
    // SAFETY: exactly once, after all borrowed pointers have been copied.
    unsafe { libc::freeifaddrs(head) };
    Ok(entries)
}

#[cfg(windows)]
#[path = "platform/windows_adapters.rs"]
mod windows_adapters;
#[cfg(windows)]
fn interface_inventory() -> Result<Vec<(Vec<u8>, IpAddr)>> {
    windows_adapters::inventory()
}

#[cfg(not(any(unix, windows)))]
fn interface_inventory() -> Result<Vec<(Vec<u8>, IpAddr)>> {
    bail!("local interface inventory is unavailable on this platform")
}

pub(crate) fn bind_dual_stack() -> std::io::Result<UdpSocket> {
    #[cfg(windows)]
    {
        let socket = socket2::Socket::new(
            socket2::Domain::IPV6,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )?;
        socket.set_only_v6(false)?;
        socket.bind(&SocketAddr::new(std::net::Ipv6Addr::UNSPECIFIED.into(), 0).into())?;
        Ok(socket.into())
    }
    #[cfg(not(windows))]
    UdpSocket::bind("[::]:0")
}

pub(crate) fn listen_dual_stack() -> std::io::Result<std::net::TcpListener> {
    #[cfg(windows)]
    {
        let socket = socket2::Socket::new(
            socket2::Domain::IPV6,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )?;
        socket.set_only_v6(false)?;
        socket.bind(&SocketAddr::new(std::net::Ipv6Addr::UNSPECIFIED.into(), 0).into())?;
        socket.listen(8)?;
        Ok(socket.into())
    }
    #[cfg(not(windows))]
    std::net::TcpListener::bind("[::]:0")
}

/// Sequence span a sender may keep unacknowledged. Counting the span from the
/// oldest unacknowledged command (not the number of pending commands) keeps an
/// openrad sender within the receiver's window even while one command is lost.
const SEND_WINDOW: usize = 256;
/// Receiver window: SEND_WINDOW plus one maximal fragmented message, since
/// `incoming` only advances past a message once all of its fragments arrived.
const RECEIVE_WINDOW: u16 = 512;
/// Stop draining the socket while this many messages await the caller; the
/// kernel buffer holds the rest instead of the channel failing.
const READY_HIGH_WATER: usize = 128;
const RETRY_INTERVAL: Duration = Duration::from_millis(400);
/// Transmissions of one command before a silent peer is declared lost.
const RETRY_LIMIT: u8 = 20;
/// A datagram from the peer this recently shows that it is still alive.
const ACTIVE_PEER: Duration = Duration::from_secs(5);
/// A datagram the kernel could not accept yet is retried soon, not after a full
/// retransmission interval.
const REFUSED_RETRY: Duration = Duration::from_millis(10);

/// Whether the kernel refused a datagram only for lack of send-buffer space.
/// A burst on a slow uplink fills the socket's send buffer while earlier
/// datagrams wait in the device queue, and a nonblocking socket then reports
/// this condition. It is congestion, not a dead peer: ENET retransmits what
/// stays unacknowledged, so the channel must not fail.
fn send_refused(error: &std::io::Error) -> bool {
    if error.kind() == std::io::ErrorKind::WouldBlock {
        return true;
    }
    #[cfg(unix)]
    if error.raw_os_error() == Some(libc::ENOBUFS) {
        return true;
    }
    #[cfg(windows)]
    // WSAENOBUFS
    if error.raw_os_error() == Some(10055) {
        return true;
    }
    false
}
/// The `last` timestamp that makes a command due again after `REFUSED_RETRY`.
fn refused_last(now: Instant) -> Instant {
    now.checked_sub(RETRY_INTERVAL - REFUSED_RETRY)
        .unwrap_or(now)
}
#[cfg(test)]
thread_local! {
    /// Makes this thread's datagram sends report a full kernel send buffer.
    static REFUSE_SENDS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
/// Send one best-effort datagram: congestion drops it, other errors surface.
fn send_best_effort(result: std::io::Result<usize>) -> Result<()> {
    match result {
        Ok(_) => Ok(()),
        Err(error) if send_refused(&error) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

struct Pending {
    command: Vec<u8>,
    last: Instant,
    tries: u8,
    /// When the command was first queued. A full kernel send buffer retries
    /// soon without counting as a failed attempt, so `tries` alone cannot
    /// bound sustained congestion; `queued` provides the wall-clock bound.
    queued: Instant,
}
struct Fragment {
    total: usize,
    count: u16,
    data: Vec<u8>,
    parts: Vec<(usize, usize)>,
    received: u128,
    received_count: u16,
}
#[cfg(windows)]
struct WindowsUdpEvent {
    event: windows_sys::Win32::Networking::WinSock::WSAEVENT,
}

#[cfg(windows)]
impl WindowsUdpEvent {
    fn new(socket: &UdpSocket) -> std::io::Result<Self> {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{
            WSACreateEvent, WSAEventSelect, WSAGetLastError, FD_READ, SOCKET_ERROR,
            WSA_INVALID_EVENT,
        };

        // SAFETY: the resulting manual-reset event belongs to this owner.
        let event = unsafe { WSACreateEvent() };
        if event == WSA_INVALID_EVENT {
            return Err(std::io::Error::from_raw_os_error(unsafe {
                WSAGetLastError()
            }));
        }
        let registration = Self { event };
        // The UDP socket was already configured as nonblocking during the
        // handshake. FD_READ avoids 2 ms polling on every established peer.
        if unsafe { WSAEventSelect(socket.as_raw_socket() as _, event, FD_READ as i32) }
            == SOCKET_ERROR
        {
            return Err(std::io::Error::from_raw_os_error(unsafe {
                WSAGetLastError()
            }));
        }
        Ok(registration)
    }

    fn wait(
        &self,
        socket: &UdpSocket,
        wake: &crate::wake::Wake,
        timeout: Duration,
    ) -> std::io::Result<()> {
        use std::os::windows::io::{AsRawSocket, RawHandle};
        use windows_sys::Win32::Networking::WinSock::{
            WSAEnumNetworkEvents, WSAGetLastError, SOCKET_ERROR, WSANETWORKEVENTS,
        };

        if wake.wait(Some(self.event as RawHandle), timeout)? {
            // WSAEnumNetworkEvents resets the event and records its errors.
            // The next pump drains recv() until WouldBlock, rearming FD_READ.
            let mut events: WSANETWORKEVENTS = unsafe { std::mem::zeroed() };
            if unsafe { WSAEnumNetworkEvents(socket.as_raw_socket() as _, self.event, &mut events) }
                == SOCKET_ERROR
            {
                return Err(std::io::Error::from_raw_os_error(unsafe {
                    WSAGetLastError()
                }));
            }
        }
        Ok(())
    }
}

#[cfg(windows)]
impl Drop for WindowsUdpEvent {
    fn drop(&mut self) {
        // SAFETY: WSACreateEvent succeeded, and this value owns the event.
        unsafe {
            windows_sys::Win32::Networking::WinSock::WSACloseEvent(self.event);
        }
    }
}

pub struct Enet {
    pub socket: UdpSocket,
    endpoint: SocketAddr,
    cookie: [u8; 4],
    remote_id: u16,
    connected: bool,
    incoming_nonce: Option<u16>,
    mtu: usize,
    outgoing: u16,
    incoming: u16,
    pending: BTreeMap<(u8, u16), Pending>,
    oldest_pending: Option<u16>,
    next_retry: Option<Instant>,
    ordered: BTreeMap<u16, (u16, Vec<u8>)>,
    fragments: BTreeMap<u16, Fragment>,
    ready: VecDeque<Vec<u8>>,
    started: Instant,
    deadline: Option<Instant>,
    last_receive: Instant,
    stop: Option<Arc<AtomicBool>>,
    #[cfg(windows)]
    socket_event: Option<WindowsUdpEvent>,
}
/// Punch quickly while both NATs are opening bindings, then settle down.
/// Punches are seven bytes, so the faster start costs almost nothing.
fn punch_interval(elapsed: Duration) -> Duration {
    if elapsed < Duration::from_secs(2) {
        Duration::from_millis(100)
    } else {
        Duration::from_millis(250)
    }
}
/// Learned peer-reflexive ports per rendezvous.
const MAX_LEARNED_ENDPOINTS: usize = 8;

/// Admit a punch source: an authenticated candidate, or a different port on
/// an authenticated candidate's IP address. An endpoint-dependent NAT gives
/// the peer's punches a port it could not advertise; the punch still has to
/// carry the server-correlated nonce, and peer SH authentication follows.
fn admit_source(
    endpoints: &[SocketAddr],
    learned: &mut Vec<SocketAddr>,
    source: SocketAddr,
) -> bool {
    if endpoints.contains(&source) || learned.contains(&source) {
        return true;
    }
    if learned.len() < MAX_LEARNED_ENDPOINTS && endpoints.iter().any(|e| e.ip() == source.ip()) {
        learned.push(source);
        return true;
    }
    false
}

impl Enet {
    /// Incoming role: authenticated candidate + server-correlated nonce, then ENET's
    /// CONNECT/VERIFY/ACK. This is transport setup, not peer authentication.
    pub fn accept(
        socket: UdpSocket,
        endpoints: &[SocketAddr],
        nonce: u16,
        duration: Duration,
        stop: Option<Arc<AtomicBool>>,
    ) -> Result<Self> {
        Self::accept_tracked(socket, endpoints, nonce, duration, stop, &|| {})
    }
    /// `progress` runs whenever a valid punch from the peer arrives.
    pub(crate) fn accept_tracked(
        socket: UdpSocket,
        endpoints: &[SocketAddr],
        nonce: u16,
        duration: Duration,
        stop: Option<Arc<AtomicBool>>,
        progress: &dyn Fn(),
    ) -> Result<Self> {
        ensure!(
            !endpoints.is_empty() && endpoints.len() <= 32 && nonce != 0,
            "UDP candidate/nonce limit"
        );
        socket.set_nonblocking(true)?;
        let started = Instant::now();
        let until = started + duration;
        let local_port = socket.local_addr()?.port();
        let mut next = Instant::now();
        let mut learned = Vec::new();
        let mut buffer = [0; 4096];
        let endpoint = loop {
            ensure!(
                !stop.as_ref().is_some_and(|s| s.load(Ordering::Relaxed)),
                "cancelled"
            );
            ensure!(Instant::now() < until, "incoming UDP rendezvous timeout");
            if Instant::now() >= next {
                for &a in endpoints.iter().chain(&learned) {
                    let _ = socket.send_to(&punch(nonce, a.port(), local_port, b'P'), mapped(a));
                }
                next = Instant::now() + punch_interval(started.elapsed());
            }
            match socket.recv_from(&mut buffer) {
                Ok((n, source))
                    if valid_punch(&buffer[..n], nonce)
                        && matches!(buffer[6], b'P' | b'A')
                        && admit_source(endpoints, &mut learned, canonical(source)) =>
                {
                    progress();
                    send_best_effort(
                        socket.send_to(&punch(nonce, source.port(), local_port, b'C'), source),
                    )?;
                    break canonical(source);
                }
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5))
                }
                Err(e) => return Err(e.into()),
            }
        };
        socket.connect(mapped(endpoint))?;
        let mut e = Self::new(socket, endpoint, Some(until), stop);
        e.incoming_nonce = Some(nonce);
        while !e.connected {
            e.pump()?;
            std::thread::sleep(Duration::from_millis(2));
        }
        Ok(e)
    }
    pub fn connect(
        socket: UdpSocket,
        endpoints: &[SocketAddr],
        nonce: u16,
        duration: Duration,
        stop: Option<Arc<AtomicBool>>,
    ) -> Result<Self> {
        Self::connect_tracked(socket, endpoints, nonce, duration, stop, &|| {})
    }
    /// `progress` runs whenever a valid punch from the peer arrives.
    pub(crate) fn connect_tracked(
        socket: UdpSocket,
        endpoints: &[SocketAddr],
        nonce: u16,
        duration: Duration,
        stop: Option<Arc<AtomicBool>>,
        progress: &dyn Fn(),
    ) -> Result<Self> {
        ensure!(
            endpoints.len() <= 32 && nonce != 0,
            "UDP candidate/nonce limit"
        );
        socket.set_nonblocking(true)?;
        let started = Instant::now();
        let until = started + duration;
        let local_port = socket.local_addr()?.port();
        let mut next = Instant::now();
        let mut learned = Vec::new();
        let mut buffer = [0; 4096];
        let mut received = 0;
        let mut matched = 0;
        let mut kinds = [0usize; 3];
        let endpoint = loop {
            ensure!(
                !stop.as_ref().is_some_and(|s| s.load(Ordering::Relaxed)),
                "cancelled"
            );
            let learned_ports = learned.len();
            ensure!(
                Instant::now() < until,
                "UDP rendezvous timeout (received={received}, matched={matched}, P/A/C={kinds:?}, learned={learned_ports})"
            );
            if Instant::now() >= next {
                for &a in endpoints.iter().chain(&learned) {
                    let _ = socket.send_to(&punch(nonce, a.port(), local_port, b'P'), mapped(a));
                }
                next = Instant::now() + punch_interval(started.elapsed());
            }
            match socket.recv_from(&mut buffer) {
                Ok((n, source)) => {
                    received += 1;
                    let a = canonical(source);
                    // Authenticated candidates, or another port on one of their
                    // addresses; no port guessing or unrelated hosts.
                    if !valid_punch(&buffer[..n], nonce)
                        || !admit_source(endpoints, &mut learned, a)
                    {
                        continue;
                    }
                    matched += 1;
                    progress();
                    kinds[match buffer[6] {
                        b'P' => 0,
                        b'A' => 1,
                        _ => 2,
                    }] += 1;
                    if buffer[6] == b'C' {
                        break a;
                    }
                    if buffer[6] == b'P' {
                        send_best_effort(
                            socket.send_to(&punch(nonce, a.port(), local_port, b'A'), source),
                        )?;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5))
                }
                Err(e) => return Err(e.into()),
            }
        };
        socket.connect(mapped(endpoint))?;
        let mut e = Self::new(socket, endpoint, Some(until), stop);
        let mut command = vec![0x82, 255, 0, 1];
        command.extend(0u16.to_be_bytes());
        command.extend((e.mtu as u16).to_be_bytes());
        for value in [32768u32, 1, 0, 0, 5000, 2, 2] {
            command.extend(value.to_be_bytes());
        }
        command.extend(e.cookie);
        e.queue(command)?;
        while !e.connected {
            e.pump()?;
            std::thread::sleep(Duration::from_millis(2));
        }
        Ok(e)
    }
    fn new(
        socket: UdpSocket,
        endpoint: SocketAddr,
        deadline: Option<Instant>,
        stop: Option<Arc<AtomicBool>>,
    ) -> Self {
        Self {
            socket,
            endpoint,
            cookie: crate::crypto::random_array(),
            remote_id: 0x7fff,
            connected: false,
            incoming_nonce: None,
            mtu: 1400,
            outgoing: 0,
            incoming: 0,
            pending: BTreeMap::new(),
            oldest_pending: None,
            next_retry: None,
            ordered: BTreeMap::new(),
            fragments: BTreeMap::new(),
            ready: VecDeque::new(),
            started: Instant::now(),
            deadline,
            last_receive: Instant::now(),
            stop,
            #[cfg(windows)]
            socket_event: None,
        }
    }
    pub fn endpoint(&self) -> SocketAddr {
        self.endpoint
    }
    pub fn set_stop(&mut self, stop: Option<Arc<AtomicBool>>) {
        self.stop = stop;
    }
    fn check_cancelled(&self) -> Result<()> {
        ensure!(
            !self
                .stop
                .as_ref()
                .is_some_and(|s| s.load(Ordering::Relaxed)),
            "cancelled"
        );
        Ok(())
    }
    pub fn sustain(&mut self) {
        self.deadline = None;
    }
    /// Whether the datagram was handed to the kernel; `false` means the send
    /// buffer was full (see `send_refused`).
    fn transmit(&self, command: &[u8]) -> Result<bool> {
        Self::transmit_to(&self.socket, self.remote_id, self.started, command)
    }
    fn transmit_to(
        socket: &UdpSocket,
        remote_id: u16,
        started: Instant,
        command: &[u8],
    ) -> Result<bool> {
        #[cfg(test)]
        if REFUSE_SENDS.with(|refuse| refuse.get()) {
            return Ok(false);
        }
        // Reliable datagrams include a CRC checksum.
        // The packet header is a checksum, while CONNECT carries its own cookie.
        let mut header = [0; 8];
        header[4..6].copy_from_slice(&(remote_id | 0x8000).to_be_bytes());
        header[6..8].copy_from_slice(&(started.elapsed().as_millis() as u16).to_be_bytes());
        let checksum = crate::session::checksum_slices(&header, command);
        header[..4].copy_from_slice(&checksum.to_be_bytes());
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            let mut parts = [
                libc::iovec {
                    iov_base: header.as_ptr().cast_mut().cast(),
                    iov_len: header.len(),
                },
                libc::iovec {
                    iov_base: command.as_ptr().cast_mut().cast(),
                    iov_len: command.len(),
                },
            ];
            let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
            message.msg_iov = parts.as_mut_ptr();
            message.msg_iovlen = parts.len() as _;
            // SAFETY: both slices and the iovec array live through sendmsg,
            // which reads them and emits one connected UDP datagram.
            let sent = unsafe { libc::sendmsg(socket.as_raw_fd(), &message, 0) };
            if sent < 0 {
                let error = std::io::Error::last_os_error();
                return if send_refused(&error) {
                    Ok(false)
                } else {
                    Err(error.into())
                };
            }
            ensure!(
                sent as usize == header.len() + command.len(),
                "short UDP datagram write"
            );
        }
        #[cfg(not(target_os = "linux"))]
        {
            let mut packet = Vec::with_capacity(header.len() + command.len());
            packet.extend_from_slice(&header);
            packet.extend_from_slice(command);
            match socket.send(&packet) {
                Ok(_) => {}
                Err(error) if send_refused(&error) => return Ok(false),
                Err(error) => return Err(error.into()),
            }
        }
        Ok(true)
    }
    fn queue(&mut self, command: Vec<u8>) -> Result<()> {
        ensure!(self.pending.len() < 256, "UDP send window exhausted");
        // Header (command, channel, reliable sequence): parse it before anything
        // reaches the wire, so a malformed command is never sent untracked.
        ensure!(command.len() >= 4, "truncated ENET command");
        let key = (command[1], u16be(&command, 2)?);
        // A refused datagram stays pending and is retransmitted shortly; only a
        // real socket error fails the channel.
        let sent = self.transmit(&command)?;
        let now = Instant::now();
        let last = if sent { now } else { refused_last(now) };
        if key.0 == 0 && self.oldest_pending.is_none() {
            self.oldest_pending = Some(key.1);
        }
        let retry = last + RETRY_INTERVAL;
        self.next_retry = Some(self.next_retry.map_or(retry, |next| next.min(retry)));
        self.pending.insert(
            key,
            Pending {
                command,
                last,
                tries: u8::from(sent),
                queued: now,
            },
        );
        Ok(())
    }
    fn remove_pending(&mut self, key: (u8, u16)) -> Option<Pending> {
        let removed = self.pending.remove(&key)?;
        if key.0 == 0 && self.oldest_pending == Some(key.1) {
            // Commands are queued in wrapping sequence order. Two tree lookups
            // find the next outstanding command, skipping any acknowledged holes.
            self.oldest_pending = self
                .pending
                .range((0, key.1)..=(0, u16::MAX))
                .next()
                .or_else(|| self.pending.range((0, 0)..(0, key.1)).next())
                .map(|((_, sequence), _)| *sequence);
        }
        if self.pending.is_empty() {
            self.next_retry = None;
        }
        // Otherwise the cached deadline may be earlier than necessary after an
        // ACK. Keep that conservative bound until the due pass recalculates it,
        // avoiding a timer scan on every acknowledgement.
        Some(removed)
    }
    fn in_flight(&self) -> usize {
        self.oldest_pending
            .map(|sequence| self.outgoing.wrapping_sub(sequence) as usize + 1)
            .unwrap_or(0)
    }
    /// Whether a message of `len` bytes fits the send window now. Callers drop
    /// the message when it does not, like congestion loss; tunnelled TCP recovers.
    pub fn has_room(&self, len: usize) -> bool {
        self.in_flight() + len.div_ceil(self.mtu - 32) <= SEND_WINDOW
    }
    pub fn send(&mut self, data: &[u8]) -> Result<()> {
        self.check_cancelled()?;
        ensure!(
            self.connected && !data.is_empty() && data.len() <= 65536,
            "UDP message size/state"
        );
        let fragment_size = self.mtu - 32;
        let count = data.len().div_ceil(fragment_size);
        ensure!(self.has_room(data.len()), "UDP send window exhausted");
        let start = self.outgoing.wrapping_add(1);
        for (index, part) in data.chunks(fragment_size).enumerate() {
            self.outgoing = self.outgoing.wrapping_add(1);
            let header_size = if count == 1 { 6 } else { 24 };
            let mut c = Vec::with_capacity(header_size + part.len());
            c.extend([if count == 1 { 0x86 } else { 0x88 }, 0]);
            c.extend(self.outgoing.to_be_bytes());
            if count > 1 {
                c.extend(start.to_be_bytes());
            }
            c.extend((part.len() as u16).to_be_bytes());
            if count > 1 {
                for v in [
                    count as u32,
                    index as u32,
                    data.len() as u32,
                    (index * fragment_size) as u32,
                ] {
                    c.extend(v.to_be_bytes());
                }
            }
            c.extend(part);
            self.queue(c)?;
        }
        Ok(())
    }
    pub fn receive(&mut self, max: usize) -> Result<Vec<u8>> {
        // Already assembled records bypass pump, including its stop check.
        self.check_cancelled()?;
        let until = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(data) = self.ready.pop_front() {
                ensure!(data.len() <= max, "UDP message limit");
                return Ok(data);
            }
            ensure!(Instant::now() < until, "UDP receive timeout");
            self.pump()?;
            if self.ready.is_empty() {
                self.wait_until(until, None)?;
            }
        }
    }
    pub fn ready(&mut self, timeout_ms: i32) -> Result<bool> {
        self.ready_wait(timeout_ms, None)
    }
    pub(crate) fn ready_or_wake(
        &mut self,
        timeout_ms: i32,
        wake: &crate::wake::Wake,
    ) -> Result<bool> {
        self.ready_wait(timeout_ms, Some(wake))
    }
    fn ready_wait(&mut self, timeout_ms: i32, wake: Option<&crate::wake::Wake>) -> Result<bool> {
        #[cfg(windows)]
        if wake.is_some() && self.socket_event.is_none() {
            self.socket_event = Some(WindowsUdpEvent::new(&self.socket)?);
        }
        let until = Instant::now() + Duration::from_millis(timeout_ms.max(0) as u64);
        loop {
            self.pump()?;
            if !self.ready.is_empty() {
                return Ok(true);
            }
            if Instant::now() >= until || wake.is_some_and(|w| w.is_pending()) {
                return Ok(false);
            }
            self.wait_until(until, wake)?;
        }
    }
    fn wait_until(&self, until: Instant, wake: Option<&crate::wake::Wake>) -> Result<()> {
        let now = Instant::now();
        let mut next = until.min(self.last_receive + Duration::from_secs(35));
        if let Some(deadline) = self.deadline {
            next = next.min(deadline);
        }
        if let Some(retry) = self.next_retry {
            next = next.min(retry);
        }
        let mut remaining = next.saturating_duration_since(now);
        // Public callers only expose an atomic stop flag. Peer workers provide a
        // local cancellation notification and can sleep until their next timer.
        if wake.is_none() {
            remaining = remaining.min(Duration::from_millis(50));
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            use std::os::fd::AsRawFd;
            if let Some(wake) = wake {
                wake.wait(Some(self.socket.as_raw_fd()), remaining)?;
            } else {
                let millis = remaining
                    .as_nanos()
                    .div_ceil(1_000_000)
                    .min(i32::MAX as u128) as i32;
                crate::session::readable(self.socket.as_raw_fd(), millis)?;
            }
        }
        #[cfg(windows)]
        {
            if let Some(wake) = wake {
                // UDP is already nonblocking, so Winsock can signal a waitable
                // socket event alongside the existing local cancellation event.
                if let Some(event) = &self.socket_event {
                    event.wait(&self.socket, wake, remaining)?;
                }
            } else {
                // Short-lived handshake callers do not have a local wake source.
                std::thread::sleep(remaining.min(Duration::from_millis(2)));
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        std::thread::sleep(remaining.min(Duration::from_millis(2)));
        Ok(())
    }
    fn pump(&mut self) -> Result<()> {
        self.check_cancelled()?;
        ensure!(
            self.deadline.is_none_or(|d| Instant::now() < d),
            "UDP handshake deadline"
        );
        // A busy process can resume with ACKs already waiting in the socket.
        // Consume them before expiring liveness or the final retry; otherwise a
        // scheduling stall can disconnect many healthy UDP peers together.
        let mut b = [0; 4096];
        for _ in 0..64 {
            if self.ready.len() >= READY_HIGH_WATER {
                break;
            }
            match self.socket.recv(&mut b) {
                Ok(n) => self.ingest(&b[..n])?,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            }
        }
        let now = Instant::now();
        ensure!(
            now.duration_since(self.last_receive) < Duration::from_secs(35),
            "UDP liveness timeout"
        );
        if self.next_retry.is_none_or(|next| now < next) {
            return Ok(());
        }
        let mut next_retry: Option<Instant> = None;
        // A peer that is still sending is alive: a command it has not
        // acknowledged after the usual retries (a full receive window, or a
        // burst of loss) keeps retrying instead of tearing down a working
        // direct channel. The wall-clock bound below still applies.
        let peer_active = now.duration_since(self.last_receive) < ACTIVE_PEER;
        for p in self.pending.values_mut() {
            let mut retry = p.last + RETRY_INTERVAL;
            if now >= retry {
                ensure!(
                    p.tries < RETRY_LIMIT || peer_active,
                    "UDP acknowledgement timeout"
                );
                // Bound sustained send-buffer congestion even when `tries`
                // never advances and liveness stays fresh from incoming data.
                ensure!(
                    now.duration_since(p.queued) < Duration::from_secs(35),
                    if p.tries >= RETRY_LIMIT {
                        "UDP acknowledgement timeout"
                    } else {
                        "UDP send congestion timeout"
                    }
                );
                if Self::transmit_to(&self.socket, self.remote_id, self.started, &p.command)? {
                    p.tries = p.tries.saturating_add(1);
                    p.last = now;
                } else {
                    // Not transmitted, so not a failed attempt: try again soon.
                    p.last = refused_last(now);
                }
                retry = p.last + RETRY_INTERVAL;
            }
            next_retry = Some(next_retry.map_or(retry, |next| next.min(retry)));
        }
        self.next_retry = next_retry;
        Ok(())
    }
    fn ingest(&mut self, b: &[u8]) -> Result<()> {
        if self
            .incoming_nonce
            .is_some_and(|nonce| valid_punch(b, nonce))
        {
            if matches!(b[6], b'P' | b'A') {
                send_best_effort(self.socket.send(&punch(
                    self.incoming_nonce.unwrap(),
                    self.endpoint.port(),
                    self.socket.local_addr()?.port(),
                    b'C',
                )))?;
            }
            return Ok(());
        }
        if b.len() < 8 {
            return Ok(());
        }
        if u32be(b, 0)? != crate::session::enet_checksum(b) {
            return Ok(());
        }
        let id = u16be(b, 4)?;
        if id & 0x7fff != 0 && !(self.incoming_nonce.is_some() && id & 0x7fff == 0x7fff) {
            return Ok(());
        }
        let time = if id & 0x8000 != 0 { u16be(b, 6)? } else { 0 };
        let mut at = if id & 0x8000 != 0 { 8 } else { 6 };
        const SIZES: [usize; 12] = [0, 8, 40, 36, 8, 4, 6, 8, 24, 8, 12, 16];
        for _ in 0..32 {
            if at == b.len() {
                break;
            }
            ensure!(b.len() - at >= 4, "truncated ENET command");
            let kind = (b[at] & 15) as usize;
            ensure!(kind > 0 && kind < SIZES.len(), "unknown ENET command");
            let size = SIZES[kind];
            ensure!(b.len() - at >= size, "truncated ENET command body");
            let c = &b[at..at + size];
            let channel = c[1];
            let seq = u16be(c, 2)?;
            at += size;
            let len = match kind {
                6 => u16be(c, 4)? as usize,
                7..=9 => u16be(c, 6)? as usize,
                _ => 0,
            };
            ensure!(len <= b.len() - at, "truncated ENET data");
            let payload = &b[at..at + len];
            at += len;
            if kind == 2 {
                ensure!(
                    self.incoming_nonce.is_some()
                        && id & 0x8000 != 0
                        && channel == 255
                        && seq == 1
                        && c[0] == 0x82
                        && u16be(c, 4)? < 0x7fff
                        && u32be(c, 12)? == 1
                        && u32be(c, 24)? == 5000
                        && u32be(c, 28)? == 2
                        && u32be(c, 32)? == 2,
                    "ENET incoming CONNECT mismatch"
                );
                if self.remote_id == 0x7fff {
                    self.remote_id = u16be(c, 4)?;
                    self.mtu = (u16be(c, 6)? as usize).clamp(576, self.mtu);
                    self.cookie.copy_from_slice(&c[36..40]);
                    let mut verify = vec![0x83, 255, 0, 1];
                    verify.extend(0u16.to_be_bytes());
                    verify.extend((self.mtu as u16).to_be_bytes());
                    for value in [32768u32, 1, 0, 0, 5000, 2, 2] {
                        verify.extend(value.to_be_bytes());
                    }
                    self.queue(verify)?;
                } else {
                    ensure!(
                        self.remote_id == u16be(c, 4)? && self.cookie == c[36..40],
                        "ENET changed CONNECT"
                    );
                }
            }
            if c[0] & 128 != 0 {
                ensure!(id & 0x8000 != 0, "ENET reliable command without timestamp");
                if kind == 3 {
                    ensure!(
                        self.incoming_nonce.is_none()
                            && channel == 255
                            && seq == 1
                            && c[0] == 0x83
                            && u32be(c, 12)? == 1
                            && u32be(c, 24)? == 5000
                            && u32be(c, 28)? == 2
                            && u32be(c, 32)? == 2,
                        "ENET verification mismatch"
                    );
                    self.remote_id = u16be(c, 4)?;
                    ensure!(self.remote_id < 0x7fff, "ENET peer id");
                    self.mtu = (u16be(c, 6)? as usize).clamp(576, self.mtu);
                    self.remove_pending((255, 1));
                    self.connected = true;
                }
            }
            // A reliable command outside the receive window is left unacknowledged
            // so the sender retransmits it, instead of failing the channel.
            let accepted = match kind {
                1 => {
                    let acknowledged = self.remove_pending((channel, u16be(c, 4)?));
                    if self.incoming_nonce.is_some()
                        && channel == 255
                        && u16be(c, 4)? == 1
                        && acknowledged.is_some()
                    {
                        self.connected = true;
                    }
                    true
                }
                2 | 3 | 5 | 10 | 11 => true,
                4 => bail!("UDP peer disconnected"),
                6 if channel == 0 => self.accept_ordered(seq, 1, Cow::Borrowed(payload)),
                8 if channel == 0 => self.fragment(c, payload)?,
                _ => bail!("unsupported ENET channel/command"),
            };
            if c[0] & 128 != 0 && accepted {
                let mut ack = [1, channel, 0, 0, 0, 0, 0, 0];
                ack[4..6].copy_from_slice(&seq.to_be_bytes());
                ack[6..8].copy_from_slice(&time.to_be_bytes());
                // A lost ACK only makes the sender retransmit, and duplicates of
                // delivered commands are acknowledged again.
                self.transmit(&ack)?;
            }
            self.last_receive = Instant::now();
        }
        ensure!(at == b.len(), "ENET command budget");
        Ok(())
    }
    /// Returns whether the command may be acknowledged: true once it is buffered
    /// or already delivered, false when it falls outside the receive window.
    fn accept_ordered(&mut self, start: u16, count: u16, data: Cow<'_, [u8]>) -> bool {
        let ahead = start.wrapping_sub(self.incoming);
        if ahead == 0 || ahead > 0x8000 {
            return true;
        }
        if !self.ordered_has_room(start) {
            return false;
        }
        if ahead == 1 {
            // Preserve first-arrival precedence if this sequence was already
            // buffered, while avoiding tree insertion on the usual in-order path.
            let (count, data) = self
                .ordered
                .remove(&start)
                .unwrap_or_else(|| (count, data.into_owned()));
            self.incoming = self.incoming.wrapping_add(count);
            self.ready.push_back(data);
        } else {
            self.ordered
                .entry(start)
                .or_insert_with(|| (count, data.into_owned()));
        }
        while let Some((n, data)) = self.ordered.remove(&self.incoming.wrapping_add(1)) {
            self.incoming = self.incoming.wrapping_add(n);
            self.ready.push_back(data);
        }
        // Retransmitted fragments of already buffered or delivered messages can
        // leave incomplete groups behind; forget those that can no longer complete.
        let incoming = self.incoming;
        self.fragments
            .retain(|start, _| !matches!(start.wrapping_sub(incoming), 0 | 0x8001..));
        true
    }
    fn ordered_has_room(&self, start: u16) -> bool {
        let ahead = start.wrapping_sub(self.incoming);
        // The next expected message is always taken: refusing it once the
        // reorder buffer is full would stall the channel for good.
        ahead <= RECEIVE_WINDOW
            && (ahead == 1 || (self.ordered.len() < 256 && self.ready.len() < 256))
    }
    fn fragment(&mut self, c: &[u8], payload: &[u8]) -> Result<bool> {
        let start = u16be(c, 4)?;
        let count = u32be(c, 8)?;
        let index = u32be(c, 12)?;
        let total = u32be(c, 16)? as usize;
        let offset = u32be(c, 20)? as usize;
        let ahead = start.wrapping_sub(self.incoming);
        if ahead == 0 || ahead > 0x8000 || self.ordered.contains_key(&start) {
            return Ok(true);
        }
        ensure!(
            (1..=128).contains(&count)
                && index < count
                && (1..=65536).contains(&total)
                && offset <= total
                && payload.len() <= total - offset,
            "UDP fragment bounds"
        );
        ensure!(
            u16be(c, 2)? == start.wrapping_add(index as u16),
            "UDP fragment sequence"
        );
        let full = !self.fragments.contains_key(&start) && self.fragments.len() >= 16;
        if ahead > RECEIVE_WINDOW || (full && ahead != 1) {
            return Ok(false);
        }
        let f = self.fragments.entry(start).or_insert_with(|| Fragment {
            total,
            count: count as u16,
            data: vec![0; total],
            parts: vec![(0, 0); count as usize],
            received: 0,
            received_count: 0,
        });
        ensure!(
            f.total == total && f.count == count as u16,
            "inconsistent UDP fragments"
        );
        let bit = 1u128 << index;
        if f.received & bit == 0 {
            f.data[offset..offset + payload.len()].copy_from_slice(payload);
            f.parts[index as usize] = (offset, payload.len());
            f.received |= bit;
            f.received_count += 1;
        }
        if f.received_count == f.count {
            let mut assembled = 0;
            for &(offset, len) in &f.parts {
                ensure!(offset == assembled, "overlapping/gapped UDP fragments");
                assembled += len;
            }
            ensure!(assembled == total, "UDP fragment total mismatch");
            // Earlier parts have already been acknowledged. Keep them if the
            // reorder queue is full: the sender only retries the final part.
            if !self.ordered_has_room(start) {
                return Ok(false);
            }
            let complete = self.fragments.remove(&start).unwrap();
            return Ok(self.accept_ordered(start, count as u16, Cow::Owned(complete.data)));
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn dual_stack_listeners_accept_ipv4_udp_and_tcp() {
        let udp = bind_dual_stack().unwrap();
        udp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let remote = UdpSocket::bind("127.0.0.1:0").unwrap();
        remote
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let endpoint = SocketAddr::from((Ipv4Addr::LOCALHOST, udp.local_addr().unwrap().port()));
        remote.send_to(b"request", endpoint).unwrap();
        let mut data = [0u8; 32];
        let (len, source) = udp.recv_from(&mut data).unwrap();
        assert_eq!(&data[..len], b"request");
        udp.send_to(b"reply", source).unwrap();
        let (len, _) = remote.recv_from(&mut data).unwrap();
        assert_eq!(&data[..len], b"reply");
        let listener = listen_dual_stack().unwrap();
        let endpoint =
            SocketAddr::from((Ipv4Addr::LOCALHOST, listener.local_addr().unwrap().port()));
        let client =
            std::net::TcpStream::connect_timeout(&endpoint, Duration::from_secs(2)).unwrap();
        let (server, _) = listener.accept().unwrap();
        assert_eq!(
            canonical(server.peer_addr().unwrap()),
            client.local_addr().unwrap()
        );
    }

    #[test]
    fn local_candidates_include_only_routable_addresses_on_the_selected_interface() {
        let route = "192.0.2.5".parse::<IpAddr>().unwrap();
        let other = "192.0.2.6".parse::<IpAddr>().unwrap();
        let v6 = "2001:db8::5".parse::<IpAddr>().unwrap();
        let entries = [
            (b"selected".to_vec(), route),
            (b"selected".to_vec(), route),
            (b"selected".to_vec(), v6),
            (b"other".to_vec(), other),
            (b"selected".to_vec(), "fe80::1".parse().unwrap()),
            (b"selected".to_vec(), "127.0.0.1".parse().unwrap()),
            (b"selected".to_vec(), "224.0.0.1".parse().unwrap()),
        ];
        assert_eq!(
            candidates_from_inventory(entries.to_vec(), route, 1234).unwrap(),
            vec![SocketAddr::new(route, 1234), SocketAddr::new(v6, 1234)]
        );
        assert!(
            candidates_from_inventory(entries.to_vec(), "198.51.100.1".parse().unwrap(), 1234)
                .is_err()
        );
        let many = (1..=64)
            .map(|n| {
                (
                    b"selected".to_vec(),
                    IpAddr::V4(Ipv4Addr::new(192, 0, 2, n)),
                )
            })
            .collect();
        assert_eq!(
            candidates_from_inventory(many, route, 1234).unwrap().len(),
            32
        );
    }

    fn mapping_response(transaction: &[u8], port: u16) -> Vec<u8> {
        [
            vec![1, 1, 0, 12],
            transaction.to_vec(),
            vec![0, 1, 0, 8, 0, 1],
            port.to_be_bytes().to_vec(),
            vec![192, 0, 2, 10],
        ]
        .concat()
    }

    #[test]
    fn mapping_queries_both_servers_before_waiting_and_correlates_reordered_replies() {
        let a = UdpSocket::bind("127.0.0.1:0").unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").unwrap();
        for socket in [&a, &b] {
            socket
                .set_read_timeout(Some(Duration::from_secs(1)))
                .unwrap();
        }
        let servers = [a.local_addr().unwrap(), b.local_addr().unwrap()];
        let worker = std::thread::spawn(move || {
            discover_mapping_at(
                &bind_dual_stack().unwrap(),
                servers,
                &None,
                Duration::from_secs(3),
            )
        });
        let mut request_a = [0; 20];
        let mut request_b = [0; 20];
        let (_, client_a) = a.recv_from(&mut request_a).unwrap();
        // The sequential implementation would wait for A's reply here.
        let (_, client_b) = b.recv_from(&mut request_b).unwrap();
        assert_eq!(client_a, client_b);
        let mut wrong_transaction = request_a[4..].to_vec();
        wrong_transaction[0] ^= 1;
        a.send_to(&mapping_response(&wrong_transaction, 1234), client_a)
            .unwrap();
        b.send_to(&mapping_response(&request_b[4..], 1234), client_b)
            .unwrap();
        a.send_to(&mapping_response(&request_a[4..], 1234), client_a)
            .unwrap();
        let mapping = worker.join().unwrap().unwrap();
        assert_eq!(mapping.endpoint.to_string(), "192.0.2.10:1234");
        assert_eq!(mapping.agreement, MappingAgreement::Agree);
    }

    #[test]
    fn mapping_reports_disagreement_and_uses_a_lone_answer_only_after_the_deadline() {
        for (answers, expected) in [
            (2, Some(MappingAgreement::Varies)),
            (1, Some(MappingAgreement::OneServer)),
            (0, None),
        ] {
            let a = UdpSocket::bind("127.0.0.1:0").unwrap();
            let b = UdpSocket::bind("127.0.0.1:0").unwrap();
            for socket in [&a, &b] {
                socket
                    .set_read_timeout(Some(Duration::from_secs(1)))
                    .unwrap();
            }
            let servers = [a.local_addr().unwrap(), b.local_addr().unwrap()];
            let started = Instant::now();
            let worker = std::thread::spawn(move || {
                discover_mapping_at(
                    &bind_dual_stack().unwrap(),
                    servers,
                    &None,
                    Duration::from_millis(300),
                )
            });
            let mut request = [0; 20];
            if answers >= 1 {
                let (_, client) = a.recv_from(&mut request).unwrap();
                let response = mapping_response(&request[4..], 1234);
                a.send_to(&response, client).unwrap();
                a.send_to(&response, client).unwrap();
            }
            if answers == 2 {
                let (_, client) = b.recv_from(&mut request).unwrap();
                b.send_to(&mapping_response(&request[4..], 1235), client)
                    .unwrap();
            }
            let result = worker.join().unwrap();
            match expected {
                Some(agreement) => {
                    let mapping = result.unwrap();
                    assert_eq!(mapping.agreement, agreement);
                    // The first host's observation, never a predicted port.
                    assert_eq!(mapping.endpoint.to_string(), "192.0.2.10:1234");
                    if agreement == MappingAgreement::OneServer {
                        assert!(started.elapsed() >= Duration::from_millis(300));
                    }
                }
                None => assert!(result.unwrap_err().to_string().contains("timeout")),
            }
        }
    }

    #[test]
    fn rendezvous_learns_another_port_on_a_candidate_address_but_no_other_host() {
        // Production sockets are dual-stack and punch IPv4-mapped addresses.
        let loopback = |socket: &UdpSocket| {
            SocketAddr::from((Ipv4Addr::LOCALHOST, socket.local_addr().unwrap().port()))
        };
        let outgoing = bind_dual_stack().unwrap();
        let incoming = bind_dual_stack().unwrap();
        // The coordinator advertised a port the peer's NAT did not use.
        let stale = bind_dual_stack().unwrap();
        let advertised = loopback(&stale);
        let outgoing_address = loopback(&outgoing);
        let actual = loopback(&incoming);
        let acceptor = std::thread::spawn(move || {
            Enet::accept(
                incoming,
                &[outgoing_address],
                77,
                Duration::from_secs(5),
                None,
            )
            .unwrap()
        });
        let progress = std::sync::atomic::AtomicUsize::new(0);
        let channel = Enet::connect_tracked(
            outgoing,
            &[advertised],
            77,
            Duration::from_secs(5),
            None,
            &|| {
                progress.fetch_add(1, Ordering::Relaxed);
            },
        )
        .unwrap();
        assert_eq!(channel.endpoint(), actual);
        assert!(progress.load(Ordering::Relaxed) > 0);
        assert_eq!(acceptor.join().unwrap().endpoint(), outgoing_address);

        let mut learned = vec![];
        let candidate: SocketAddr = "192.0.2.1:1000".parse().unwrap();
        assert!(admit_source(&[candidate], &mut learned, candidate));
        assert!(learned.is_empty());
        assert!(!admit_source(
            &[candidate],
            &mut learned,
            "192.0.2.2:1000".parse().unwrap()
        ));
        for port in 1..=20 {
            admit_source(
                &[candidate],
                &mut learned,
                SocketAddr::new(candidate.ip(), 2000 + port),
            );
        }
        assert_eq!(learned.len(), MAX_LEARNED_ENDPOINTS);
    }

    #[test]
    fn mapping_requests_are_resent_after_a_lost_reply() {
        let a = UdpSocket::bind("127.0.0.1:0").unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").unwrap();
        for socket in [&a, &b] {
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
        }
        let servers = [a.local_addr().unwrap(), b.local_addr().unwrap()];
        let worker = std::thread::spawn(move || {
            discover_mapping_at(
                &bind_dual_stack().unwrap(),
                servers,
                &None,
                Duration::from_secs(2),
            )
        });
        let mut request = [0; 20];
        // Drop both first requests, as if the replies were lost.
        let (_, first_a) = a.recv_from(&mut request).unwrap();
        let first_transaction = request[4..].to_vec();
        b.recv_from(&mut request).unwrap();
        let (_, client) = a.recv_from(&mut request).unwrap();
        assert_eq!(client, first_a);
        assert_eq!(request[4..], first_transaction[..], "same transaction");
        a.send_to(&mapping_response(&request[4..], 1234), client)
            .unwrap();
        let (_, client) = b.recv_from(&mut request).unwrap();
        b.send_to(&mapping_response(&request[4..], 1234), client)
            .unwrap();
        let mapping = worker.join().unwrap().unwrap();
        assert_eq!(mapping.agreement, MappingAgreement::Agree);
    }

    #[test]
    fn dropping_mapping_discovery_cancels_without_waiting_for_unresponsive_hosts() {
        let mapping = MappingDiscovery::start(vec![
            Ipv4Addr::new(127, 0, 0, 2),
            Ipv4Addr::new(127, 0, 0, 3),
        ])
        .unwrap();
        let started = Instant::now();
        drop(mapping);
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    fn pair() -> (Enet, UdpSocket) {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let remote = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.connect(remote.local_addr().unwrap()).unwrap();
        remote.connect(socket.local_addr().unwrap()).unwrap();
        socket.set_nonblocking(true).unwrap();
        let mut enet = Enet::new(socket, remote.local_addr().unwrap(), None, None);
        enet.connected = true;
        enet.remote_id = 0;
        (enet, remote)
    }
    #[test]
    fn cancellation_rejects_a_record_already_in_the_ready_queue() {
        let (mut enet, _remote) = pair();
        enet.ready.push_back(b"buffered reply".to_vec());
        enet.set_stop(Some(Arc::new(AtomicBool::new(true))));
        assert_eq!(enet.receive(64).unwrap_err().to_string(), "cancelled");
        assert_eq!(
            enet.ready.len(),
            1,
            "cancelled reads must not consume bytes"
        );
    }

    #[test]
    fn cancellation_prevents_sending_a_new_record() {
        let (mut enet, remote) = pair();
        remote.set_nonblocking(true).unwrap();
        enet.set_stop(Some(Arc::new(AtomicBool::new(true))));
        let result = enet.send(b"must not reach the wire");
        let mut bytes = [0; 4096];
        assert_eq!(result.unwrap_err().to_string(), "cancelled");
        assert_eq!(
            remote.recv(&mut bytes).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert_eq!(enet.outgoing, 0);
        assert!(enet.pending.is_empty());
    }

    fn packet(command: &[u8]) -> Vec<u8> {
        let mut b = vec![0, 0, 0, 0, 0x80, 0, 0, 42];
        b.extend(command);
        let crc = crate::session::rendezvous_checksum(&b);
        b[..4].copy_from_slice(&crc.to_be_bytes());
        b
    }
    fn received_command(remote: &UdpSocket) -> Vec<u8> {
        let mut wire = [0; 4096];
        let len = remote.recv(&mut wire).unwrap();
        assert_eq!(u16be(&wire, 4).unwrap(), 0x8000);
        assert_eq!(
            u32be(&wire, 0).unwrap(),
            crate::session::enet_checksum(&wire[..len])
        );
        wire[8..len].to_vec()
    }
    fn refresh_retry_deadline(enet: &mut Enet) {
        // Tests move command timestamps backwards to avoid real retry waits.
        enet.next_retry = enet
            .pending
            .values()
            .map(|pending| pending.last + RETRY_INTERVAL)
            .min();
    }
    #[test]
    fn readiness_wait_keeps_retransmission_deadlines_without_incoming_data() {
        let (mut e, remote) = pair();
        remote
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        e.send(b"needs retry while waiting").unwrap();
        let command = received_command(&remote);
        let start = Instant::now();
        assert!(!e.ready(550).unwrap());
        assert!(start.elapsed() < Duration::from_secs(2));
        assert_eq!(received_command(&remote), command);
        assert_eq!(e.pending[&(0, 1)].tries, 2);
    }
    #[test]
    fn waiting_consumes_ack_before_final_retry_and_wakes_on_payload() {
        let (mut e, remote) = pair();
        remote
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        e.send(b"final attempt").unwrap();
        received_command(&remote);
        let pending = e.pending.get_mut(&(0, 1)).unwrap();
        pending.tries = 20;
        pending.last = Instant::now() - Duration::from_millis(250);
        refresh_retry_deadline(&mut e);
        let worker = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            remote.send(&packet(&[1, 0, 0, 0, 0, 1, 0, 42])).unwrap();
            remote
                .send(&packet(&reliable(1, b"immediate incoming data")))
                .unwrap();
            remote
        });
        assert!(e.ready(1000).unwrap());
        assert!(e.pending.is_empty());
        assert_eq!(e.receive(128).unwrap(), b"immediate incoming data");
        worker.join().unwrap();
    }
    #[cfg(windows)]
    #[test]
    fn windows_idle_udp_wait_observes_network_data_and_local_wake() {
        let (mut enet, remote) = pair();
        let wake = Arc::new(crate::wake::Wake::new().unwrap());

        let start = Instant::now();
        assert!(!enet.ready_or_wake(70, &wake).unwrap());
        assert!(start.elapsed() >= Duration::from_millis(35));
        assert!(start.elapsed() < Duration::from_secs(1));

        let worker = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(25));
            remote.send(&packet(&reliable(1, b"socket wake"))).unwrap();
            remote
        });
        let start = Instant::now();
        assert!(enet.ready_or_wake(1500, &wake).unwrap());
        assert!(start.elapsed() < Duration::from_millis(500));
        assert_eq!(enet.receive(128).unwrap(), b"socket wake");
        let _remote = worker.join().unwrap();

        // Reading all pending datagrams must rearm FD_READ rather than leave
        // a signaled event that spins forever on an empty socket.
        let start = Instant::now();
        assert!(!enet.ready_or_wake(50, &wake).unwrap());
        assert!(start.elapsed() >= Duration::from_millis(25));

        let notified = wake.clone();
        let worker = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(25));
            notified.notify();
        });
        let start = Instant::now();
        assert!(!enet.ready_or_wake(1500, &wake).unwrap());
        assert!(start.elapsed() < Duration::from_millis(500));
        worker.join().unwrap();
    }

    #[test]
    fn idle_wait_is_cancelled_by_flag_or_notification() {
        for notified in [false, true] {
            let (mut e, _remote) = pair();
            let stop = Arc::new(AtomicBool::new(false));
            e.set_stop(Some(stop.clone()));
            let wake = Arc::new(crate::wake::Wake::new().unwrap());
            let waiting = wake.clone();
            let (entered, started) = std::sync::mpsc::channel();
            let worker = std::thread::spawn(move || {
                entered.send(()).unwrap();
                if notified {
                    e.ready_or_wake(15_000, &waiting)
                } else {
                    e.ready(15_000)
                }
            });
            started.recv().unwrap();
            std::thread::sleep(Duration::from_millis(20));
            let start = Instant::now();
            stop.store(true, Ordering::Relaxed);
            if notified {
                wake.notify();
            }
            let outcome = worker.join().unwrap();
            if notified {
                // The notification may arrive after pump() has checked stop.
                // In that race ready_or_wake returns Ok(false), which is a
                // valid local wake-up (the caller checks stop on its next loop).
                assert!(
                    matches!(outcome, Err(_) | Ok(false)),
                    "notification must not report incoming UDP data: {outcome:?}"
                );
            } else {
                // With no explicit wake, the polling path must observe stop.
                assert!(outcome.is_err(), "stop flag was not observed: {outcome:?}");
            }
            assert!(start.elapsed() < Duration::from_secs(1));
        }
    }
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "local CPU benchmark; no TAP, credentials or external network"]
    fn benchmark_event_wait_cpu_with_120_idle_peers() {
        fn cpu_ms() -> f64 {
            let mut t = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            assert_eq!(
                unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut t) },
                0
            );
            t.tv_sec as f64 * 1000.0 + t.tv_nsec as f64 / 1_000_000.0
        }
        for old in [true, false] {
            let mut jobs = Vec::new();
            let mut sockets = Vec::new();
            for _ in 0..120 {
                let (mut e, remote) = pair();
                sockets.push(remote);
                jobs.push(std::thread::spawn(move || {
                    let wake = crate::wake::Wake::new().unwrap();
                    let start = cpu_ms();
                    let until = Instant::now() + Duration::from_secs(2);
                    if old {
                        while Instant::now() < until {
                            e.pump().unwrap();
                            std::thread::sleep(Duration::from_millis(2));
                        }
                    } else {
                        assert!(!e.ready_or_wake(2000, &wake).unwrap());
                    }
                    cpu_ms() - start
                }));
            }
            let cpu: f64 = jobs.into_iter().map(|job| job.join().unwrap()).sum();
            println!("120 idle UDP peers, 2s, busy_poll={old}: thread CPU {cpu:.3}ms");
            drop(sockets);
        }
    }
    #[test]
    fn send_and_ack_preserve_wire_bytes_and_fragment_sequence_wraparound() {
        let (mut e, remote) = pair();
        remote
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        e.send(b"abc").unwrap();
        assert_eq!(received_command(&remote), b"\x86\0\0\x01\0\x03abc");
        e.ingest(&packet(&[0x86, 0, 0, 1, 0, 1, b'x'])).unwrap();
        assert_eq!(received_command(&remote), [1, 0, 0, 0, 0, 1, 0, 42]);
        e.ingest(&packet(&[1, 0, 0, 0, 0, 1, 0, 42])).unwrap();

        e.mtu = 576;
        e.outgoing = u16::MAX - 1;
        let data: Vec<_> = (0..600).map(|n| (n % 251) as u8).collect();
        e.send(&data).unwrap();
        let first = received_command(&remote);
        assert_eq!(
            first[..24],
            [
                0x88, 0, 255, 255, 255, 255, 2, 32, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 2, 88, 0, 0, 0,
                0,
            ]
        );
        assert_eq!(first[24..], data[..544]);
        let second = received_command(&remote);
        assert_eq!(
            second[..24],
            [0x88, 0, 0, 0, 255, 255, 0, 56, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 2, 88, 0, 0, 2, 32,]
        );
        assert_eq!(second[24..], data[544..]);
    }
    #[test]
    fn retries_preserve_command_bytes_key_order_and_retry_deadlines() {
        let (mut e, remote) = pair();
        remote
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        e.outgoing = u16::MAX - 1;
        e.send(b"old").unwrap();
        e.send(b"new").unwrap();
        let old = received_command(&remote);
        let new = received_command(&remote);
        // Only the first command is due; fresh entries must stay untouched.
        e.pending.get_mut(&(0, u16::MAX)).unwrap().last = Instant::now() - Duration::from_secs(1);
        refresh_retry_deadline(&mut e);
        e.pump().unwrap();
        assert_eq!(received_command(&remote), old);
        assert_eq!(e.pending[&(0, 0)].tries, 1);
        assert_eq!(e.pending[&(0, u16::MAX)].tries, 2);
        for p in e.pending.values_mut() {
            p.last = Instant::now() - Duration::from_secs(1);
        }
        refresh_retry_deadline(&mut e);
        e.pump().unwrap();
        assert_eq!(received_command(&remote), new);
        assert_eq!(received_command(&remote), old);
        e.pump().unwrap();
        remote.set_nonblocking(true).unwrap();
        assert_eq!(
            remote.recv(&mut [0; 4096]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
    #[test]
    fn only_send_buffer_exhaustion_counts_as_congestion() {
        use std::io::{Error, ErrorKind};
        assert!(send_refused(&Error::from(ErrorKind::WouldBlock)));
        #[cfg(unix)]
        assert!(send_refused(&Error::from_raw_os_error(libc::ENOBUFS)));
        #[cfg(unix)]
        assert!(send_refused(&Error::from_raw_os_error(libc::EAGAIN)));
        for kind in [
            ErrorKind::ConnectionRefused,
            ErrorKind::NotConnected,
            ErrorKind::PermissionDenied,
            ErrorKind::Other,
        ] {
            assert!(!send_refused(&Error::from(kind)));
        }
        assert!(send_best_effort(Err(Error::from(ErrorKind::WouldBlock))).is_ok());
        assert!(send_best_effort(Err(Error::from(ErrorKind::ConnectionRefused))).is_err());
        assert!(send_best_effort(Ok(7)).is_ok());
    }

    #[test]
    fn a_full_send_buffer_keeps_commands_pending_and_retries_them_soon() {
        let (mut e, remote) = pair();
        remote
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        REFUSE_SENDS.set(true);
        // This used to fail the whole channel with a WouldBlock error.
        e.send(b"queued while the kernel buffer is full").unwrap();
        assert_eq!(e.pending.len(), 1);
        assert_eq!(e.pending[&(0, 1)].tries, 0);
        // The refused command is due again after REFUSED_RETRY, not 400 ms.
        let due = e.next_retry.unwrap();
        assert!(due <= Instant::now() + REFUSED_RETRY);
        remote.set_nonblocking(true).unwrap();
        assert_eq!(
            remote.recv(&mut [0; 4096]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        remote.set_nonblocking(false).unwrap();
        // A retransmission that is refused again is not a failed attempt.
        std::thread::sleep(REFUSED_RETRY + Duration::from_millis(5));
        e.pump().unwrap();
        assert_eq!(e.pending[&(0, 1)].tries, 0);
        REFUSE_SENDS.set(false);
        std::thread::sleep(REFUSED_RETRY + Duration::from_millis(5));
        e.pump().unwrap();
        let command = received_command(&remote);
        assert_eq!(&command[..4], &[0x86, 0, 0, 1]);
        assert_eq!(&command[6..], b"queued while the kernel buffer is full");
        assert_eq!(e.pending[&(0, 1)].tries, 1);
        e.ingest(&packet(&[1, 0, 0, 0, 0, 1, 0, 42])).unwrap();
        assert!(e.pending.is_empty());
    }

    #[test]
    fn a_congested_send_buffer_times_out_instead_of_retrying_forever() {
        let (mut e, _remote) = pair();
        REFUSE_SENDS.set(true);
        e.send(b"congested").unwrap();
        assert_eq!(e.pending[&(0, 1)].tries, 0);
        // Age the queued command past the congestion bound while keeping the
        // retransmission due now; liveness stays fresh so only the new bound
        // can fail the channel.
        let pending = e.pending.get_mut(&(0, 1)).unwrap();
        pending.queued = Instant::now() - Duration::from_secs(36);
        pending.last = Instant::now() - RETRY_INTERVAL;
        e.last_receive = Instant::now();
        refresh_retry_deadline(&mut e);
        let error = e.pump().unwrap_err().to_string();
        assert!(error.contains("congestion"), "unexpected error: {error}");
        REFUSE_SENDS.set(false);
    }

    #[test]
    fn a_refused_acknowledgement_does_not_drop_the_delivered_message() {
        let (mut e, _remote) = pair();
        REFUSE_SENDS.set(true);
        let mut wire = vec![0, 0, 0, 0, 0x80, 0, 0, 42];
        wire.extend(reliable(1, b"payload"));
        let crc = crate::session::rendezvous_checksum(&wire);
        wire[..4].copy_from_slice(&crc.to_be_bytes());
        // The ACK cannot be written; delivery and the channel are unaffected.
        e.ingest(&wire).unwrap();
        REFUSE_SENDS.set(false);
        assert_eq!(e.ready.pop_front().unwrap(), b"payload");
    }

    fn reliable(sequence: u16, data: &[u8]) -> Vec<u8> {
        [
            vec![0x86, 0],
            sequence.to_be_bytes().to_vec(),
            (data.len() as u16).to_be_bytes().to_vec(),
            data.to_vec(),
        ]
        .concat()
    }
    fn fragment(sequence: u16, index: u32, offset: u32, data: &[u8]) -> Vec<u8> {
        let mut b = vec![0x88, 0];
        b.extend(sequence.to_be_bytes());
        b.extend(3u16.to_be_bytes());
        b.extend((data.len() as u16).to_be_bytes());
        for n in [2u32, index, 4, offset] {
            b.extend(n.to_be_bytes());
        }
        b.extend(data);
        b
    }
    #[test]
    fn reliable_reorders_deduplicates_and_reassembles_without_replaying_data() {
        let (mut e, _remote) = pair();
        e.ingest(&packet(&reliable(2, b"second"))).unwrap();
        assert!(e.ready.is_empty());
        e.ingest(&packet(&reliable(1, b"first"))).unwrap();
        e.ingest(&packet(&reliable(1, b"first"))).unwrap();
        assert_eq!(e.ready.pop_front().unwrap(), b"first");
        assert_eq!(e.ready.pop_front().unwrap(), b"second");
        assert!(e.ready.is_empty());
        e.ingest(&packet(&fragment(4, 1, 2, b"cd"))).unwrap();
        assert!(e.ready.is_empty());
        e.ingest(&packet(&fragment(3, 0, 0, b"ab"))).unwrap();
        assert_eq!(e.ready.pop_front().unwrap(), b"abcd");
        e.ingest(&packet(&fragment(4, 1, 2, b"cd"))).unwrap();
        assert!(e.ready.is_empty());
    }
    #[test]
    fn checksum_and_ack_sequence_are_required_before_releasing_pending_send() {
        let (mut e, _remote) = pair();
        e.send(b"retained until acknowledged").unwrap();
        let mut ack = packet(&[1, 0, 0, 0, 0, 1, 0, 42]);
        ack[0] ^= 1;
        e.ingest(&ack).unwrap();
        assert_eq!(e.pending.len(), 1);
        e.ingest(&packet(&[1, 0, 0, 0, 0, 2, 0, 42])).unwrap();
        assert_eq!(e.pending.len(), 1);
        e.ingest(&packet(&[1, 0, 0, 0, 0, 1, 0, 42])).unwrap();
        assert!(e.pending.is_empty());
    }

    #[test]
    fn queued_ack_prevents_false_liveness_and_retry_timeouts_after_a_stall() {
        let (mut e, remote) = pair();
        e.sustain();
        e.send(b"already acknowledged on the wire").unwrap();
        e.last_receive = Instant::now() - Duration::from_secs(36);
        for pending in e.pending.values_mut() {
            pending.tries = 20;
            pending.last = Instant::now() - Duration::from_secs(1);
        }
        refresh_retry_deadline(&mut e);
        remote
            .send(&packet(&[1, 0, 0, 0, 0, 1, 0, 42]))
            .unwrap();
        // Not every system delivers on loopback at once.
        e.socket.set_nonblocking(false).unwrap();
        e.socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        e.socket.peek(&mut [0; 64]).unwrap();
        e.socket.set_nonblocking(true).unwrap();
        e.pump().unwrap();
        assert!(e.pending.is_empty());
        assert!(e.last_receive.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn missing_ack_and_real_silence_still_expire() {
        let (mut e, _remote) = pair();
        e.sustain();
        e.last_receive = Instant::now() - Duration::from_secs(36);
        assert!(e
            .pump()
            .unwrap_err()
            .to_string()
            .contains("liveness timeout"));
        e.last_receive = Instant::now() - ACTIVE_PEER;
        e.send(b"unacknowledged").unwrap();
        for pending in e.pending.values_mut() {
            pending.tries = RETRY_LIMIT;
            pending.last = Instant::now() - Duration::from_secs(1);
        }
        refresh_retry_deadline(&mut e);
        assert!(e
            .pump()
            .unwrap_err()
            .to_string()
            .contains("acknowledgement timeout"));
    }
    #[test]
    fn an_active_peer_keeps_an_unacknowledged_command_retrying_within_the_bound() {
        let (mut e, remote) = pair();
        remote
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        e.sustain();
        e.send(b"lost twenty times").unwrap();
        let command = received_command(&remote);
        // The peer is still sending, so the channel is not torn down.
        e.last_receive = Instant::now();
        for pending in e.pending.values_mut() {
            pending.tries = RETRY_LIMIT;
            pending.last = Instant::now() - Duration::from_secs(1);
        }
        refresh_retry_deadline(&mut e);
        e.pump().unwrap();
        assert_eq!(received_command(&remote), command);
        assert_eq!(e.pending[&(0, 1)].tries, RETRY_LIMIT + 1);
        // A command that stays unacknowledged still fails eventually.
        for pending in e.pending.values_mut() {
            pending.queued = Instant::now() - Duration::from_secs(36);
            pending.last = Instant::now() - Duration::from_secs(1);
        }
        refresh_retry_deadline(&mut e);
        e.last_receive = Instant::now();
        assert!(e
            .pump()
            .unwrap_err()
            .to_string()
            .contains("acknowledgement timeout"));
    }
    #[test]
    fn malformed_fragments_and_sequence_jumps_are_bounded() {
        let (mut e, _remote) = pair();
        e.ingest(&packet(&reliable(600, b"outside window")))
            .unwrap();
        assert!(e.ordered.is_empty() && e.ready.is_empty());
        e.incoming = 2;
        e.ingest(&packet(&fragment(3, 0, 0, b"abc"))).unwrap();
        assert!(e.ingest(&packet(&fragment(4, 1, 2, b"cd"))).is_err());
        assert!(e.ingest(&packet(&[0x86, 0, 0, 5, 255, 255])).is_err());
        assert!(!valid_punch(&punch(1, 2, 3, b'P'), 2));
        assert!(!valid_punch(&[0; 7], 1));
    }

    fn fragment_of(start: u16, index: u32, data: &[u8]) -> Vec<u8> {
        fragment_message(start, 2, index, 4, index * 2, data)
    }
    fn fragment_message(
        start: u16,
        count: u32,
        index: u32,
        total: u32,
        offset: u32,
        data: &[u8],
    ) -> Vec<u8> {
        let mut b = vec![0x88, 0];
        b.extend(start.wrapping_add(index as u16).to_be_bytes());
        b.extend(start.to_be_bytes());
        b.extend((data.len() as u16).to_be_bytes());
        for n in [count, index, total, offset] {
            b.extend(n.to_be_bytes());
        }
        b.extend(data);
        b
    }
    #[test]
    fn full_send_window_refuses_room_instead_of_failing() {
        let (mut e, _remote) = pair();
        let message = vec![7; 1440];
        let mut sent = 0;
        while e.has_room(message.len()) {
            e.send(&message).unwrap();
            sent += 1;
        }
        assert_eq!(sent, 128);
        // Acknowledging everything but the oldest command does not reopen the
        // window: the receiver cannot advance past the lost command either.
        for seq in 2..=256u16 {
            let mut ack = vec![1, 0, 0, 0];
            ack.extend(seq.to_be_bytes());
            ack.extend([0, 42]);
            e.ingest(&packet(&ack)).unwrap();
        }
        assert!(!e.has_room(message.len()));
        e.ingest(&packet(&[1, 0, 0, 0, 0, 1, 0, 42])).unwrap();
        assert!(e.has_room(message.len()));
    }
    #[test]
    fn burst_after_a_lost_command_is_buffered_or_left_unacknowledged() {
        let (mut e, _remote) = pair();
        for seq in 2..=400u16 {
            e.ingest(&packet(&reliable(seq, &seq.to_be_bytes())))
                .unwrap();
        }
        assert!(e.ready.is_empty());
        e.ingest(&packet(&reliable(1, b"lost"))).unwrap();
        assert_eq!(e.ready.len(), 257);
        assert_eq!(e.ready.pop_front().unwrap(), b"lost");
    }
    #[test]
    fn retransmitted_fragments_of_buffered_messages_do_not_accumulate() {
        let (mut e, _remote) = pair();
        for round in 0..20u16 {
            let base = round * 3;
            e.ingest(&packet(&fragment_of(base + 2, 0, b"ab"))).unwrap();
            e.ingest(&packet(&fragment_of(base + 2, 1, b"cd"))).unwrap();
            e.ingest(&packet(&fragment_of(base + 2, 1, b"cd"))).unwrap();
            assert!(e.fragments.is_empty());
            e.ingest(&packet(&reliable(base + 1, b"gap"))).unwrap();
            assert_eq!(e.ready.pop_front().unwrap(), b"gap");
            assert_eq!(e.ready.pop_front().unwrap(), b"abcd");
        }
    }

    #[test]
    fn completed_fragments_survive_a_full_reorder_buffer() {
        let (mut e, _remote) = pair();
        // The sender may forget this part as soon as it is acknowledged.
        e.ingest(&packet(&fragment_of(300, 0, b"ab"))).unwrap();
        for seq in 2..=257 {
            e.ingest(&packet(&reliable(seq, b"queued"))).unwrap();
        }
        assert_eq!(e.ordered.len(), 256);
        e.ingest(&packet(&fragment_of(300, 1, b"cd"))).unwrap();

        // Close the gap and drain the queue before the sender retries only the
        // final, unacknowledged fragment. The earlier part must still exist.
        e.ingest(&packet(&reliable(1, b"gap"))).unwrap();
        e.ready.clear();
        for seq in 258..300 {
            e.ingest(&packet(&reliable(seq, b"queued"))).unwrap();
        }
        e.ready.clear();
        e.ingest(&packet(&fragment_of(300, 1, b"cd"))).unwrap();
        assert_eq!(e.ready.pop_front().as_deref(), Some(b"abcd".as_slice()));
        assert_eq!(e.incoming, 301);
        assert!(e.fragments.is_empty());
    }

    #[test]
    fn refused_commands_are_not_acknowledged_and_can_be_retried() {
        let (mut e, remote) = pair();
        remote.set_nonblocking(true).unwrap();
        let mut received = [0; 64];
        e.ingest(&packet(&reliable(RECEIVE_WINDOW + 1, b"later")))
            .unwrap();
        assert_eq!(
            remote.recv(&mut received).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        e.incoming = RECEIVE_WINDOW;
        e.ingest(&packet(&reliable(RECEIVE_WINDOW + 1, b"later")))
            .unwrap();
        // Not every system delivers on loopback at once.
        remote.set_nonblocking(false).unwrap();
        remote
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        assert_eq!(remote.recv(&mut received).unwrap(), 16);
        assert_eq!(received[8], 1);
        assert_eq!(u16be(&received, 12).unwrap(), RECEIVE_WINDOW + 1);
        assert_eq!(e.ready.pop_front().unwrap(), b"later");
    }

    #[test]
    fn send_window_tracks_a_lost_command_across_sequence_wraparound() {
        let (mut e, _remote) = pair();
        e.outgoing = u16::MAX - 1;
        e.send(b"lost").unwrap();
        e.send(b"received").unwrap();
        e.ingest(&packet(&[1, 0, 0, 0, 0, 0, 0, 42])).unwrap();
        assert_eq!(e.in_flight(), 2);
        assert!(e.has_room((SEND_WINDOW - 2) * (e.mtu - 32)));
        assert!(!e.has_room((SEND_WINDOW - 1) * (e.mtu - 32)));
        e.ingest(&packet(&[1, 0, 0, 0, 255, 255, 0, 42])).unwrap();
        assert_eq!(e.in_flight(), 0);
    }

    #[test]
    fn cached_send_window_skips_acknowledged_holes_and_ignores_control_commands() {
        let (mut e, _remote) = pair();
        e.outgoing = u16::MAX - 2;
        for data in [b"a", b"b", b"c", b"d"] {
            e.send(data).unwrap();
        }
        e.queue(vec![0x85, 255, 0, 1]).unwrap();
        assert_eq!(e.oldest_pending, Some(u16::MAX - 1));
        assert_eq!(e.in_flight(), 4);
        for sequence in [u16::MAX, 0] {
            let mut ack = [1, 0, 0, 0, 0, 0, 0, 42];
            ack[4..6].copy_from_slice(&sequence.to_be_bytes());
            e.ingest(&packet(&ack)).unwrap();
            assert_eq!(e.in_flight(), 4);
        }
        e.ingest(&packet(&[1, 0, 0, 0, 255, 254, 0, 42])).unwrap();
        assert_eq!(e.oldest_pending, Some(1));
        assert_eq!(e.in_flight(), 1);
        e.ingest(&packet(&[1, 0, 0, 0, 0, 99, 0, 42])).unwrap();
        assert_eq!(e.oldest_pending, Some(1));
        e.ingest(&packet(&[1, 0, 0, 0, 0, 1, 0, 42])).unwrap();
        assert!(e.oldest_pending.is_none());
        assert_eq!(e.in_flight(), 0);
        assert_eq!(e.pending.len(), 1);
        assert!(e.next_retry.is_some());
        e.ingest(&packet(&[1, 255, 0, 0, 0, 1, 0, 42])).unwrap();
        assert!(e.pending.is_empty());
        assert!(e.next_retry.is_none());
    }

    #[test]
    fn truncated_command_is_rejected_before_it_reaches_the_wire() {
        let (mut e, remote) = pair();
        assert!(e.queue(vec![0x85, 255, 0]).is_err());
        assert!(e.pending.is_empty());
        remote.set_nonblocking(true).unwrap();
        let error = remote.recv(&mut [0; 64]).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
    }

    #[test]
    fn acknowledged_retry_deadline_does_not_send_fresh_commands_early() {
        let (mut e, remote) = pair();
        remote
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        e.send(b"old").unwrap();
        received_command(&remote);
        e.send(b"fresh").unwrap();
        received_command(&remote);
        e.pending.get_mut(&(0, 1)).unwrap().last = Instant::now() - Duration::from_secs(1);
        refresh_retry_deadline(&mut e);
        let fresh = e.pending[&(0, 2)].last;
        e.ingest(&packet(&[1, 0, 0, 0, 0, 1, 0, 42])).unwrap();
        e.pump().unwrap();
        assert_eq!(e.pending[&(0, 2)].last, fresh);
        assert_eq!(e.pending[&(0, 2)].tries, 1);
        assert_eq!(e.next_retry, Some(fresh + RETRY_INTERVAL));
        remote.set_nonblocking(true).unwrap();
        assert_eq!(
            remote.recv(&mut [0; 4096]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        e.ingest(&packet(&[1, 0, 0, 0, 0, 2, 0, 42])).unwrap();
        assert!(e.next_retry.is_none());
    }

    #[test]
    fn in_order_delivery_moves_owned_buffers_and_drains_buffered_messages() {
        let (mut e, _remote) = pair();
        let second = b"second".to_vec();
        let second_ptr = second.as_ptr();
        assert!(e.accept_ordered(2, 1, Cow::Owned(second)));
        let first = b"first".to_vec();
        let first_ptr = first.as_ptr();
        assert!(e.accept_ordered(1, 1, Cow::Owned(first)));
        assert!(e.ordered.is_empty());
        assert_eq!(e.incoming, 2);
        assert_eq!(e.ready[0].as_slice(), b"first");
        assert_eq!(e.ready[0].as_ptr(), first_ptr);
        assert_eq!(e.ready[1].as_slice(), b"second");
        assert_eq!(e.ready[1].as_ptr(), second_ptr);
    }

    #[test]
    fn reassembly_ignores_duplicate_payloads_and_moves_the_original_buffer() {
        let (mut e, _remote) = pair();
        e.ingest(&packet(&fragment_of(1, 0, b"ab"))).unwrap();
        let buffer = e.fragments[&1].data.as_ptr();
        e.ingest(&packet(&fragment_of(1, 0, b"XY"))).unwrap();
        assert_eq!(e.fragments[&1].received_count, 1);
        e.ingest(&packet(&fragment_of(1, 1, b"cd"))).unwrap();
        assert!(e.fragments.is_empty());
        assert_eq!(e.ready[0].as_slice(), b"abcd");
        assert_eq!(e.ready[0].as_ptr(), buffer);
    }

    #[test]
    fn reassembly_bitmap_handles_128_fragments_across_sequence_wraparound() {
        let (mut e, _remote) = pair();
        e.incoming = u16::MAX - 1;
        let start = u16::MAX;
        e.ingest(&packet(&fragment_message(
            start,
            128,
            127,
            128,
            127,
            &[127],
        )))
        .unwrap();
        let buffer = e.fragments[&start].data.as_ptr();
        for index in (0..127u32).rev() {
            e.ingest(&packet(&fragment_message(
                start,
                128,
                index,
                128,
                index,
                &[index as u8],
            )))
            .unwrap();
        }
        assert!(e.fragments.is_empty());
        assert_eq!(e.incoming, start.wrapping_add(127));
        let expected: Vec<_> = (0..128u8).collect();
        assert_eq!(e.ready[0].as_slice(), expected.as_slice());
        assert_eq!(e.ready[0].as_ptr(), buffer);
    }

    #[test]
    fn completed_reassembly_keeps_its_buffer_and_refuses_acks_under_queue_pressure() {
        let (mut e, remote) = pair();
        remote
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        e.ingest(&packet(&fragment_of(300, 0, b"ab"))).unwrap();
        assert_eq!(received_command(&remote), [1, 0, 0, 0, 1, 44, 0, 42]);
        let buffer = e.fragments[&300].data.as_ptr();
        for sequence in 2..=257 {
            e.ordered.insert(sequence, (1, b"queued".to_vec()));
        }
        for _ in 0..2 {
            e.ingest(&packet(&fragment_of(300, 1, b"cd"))).unwrap();
            assert_eq!(e.fragments[&300].data.as_ptr(), buffer);
            assert_eq!(e.fragments[&300].data, b"abcd");
            assert_eq!(e.fragments[&300].received_count, 2);
        }
        remote.set_nonblocking(true).unwrap();
        assert_eq!(
            remote.recv(&mut [0; 4096]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        remote.set_nonblocking(false).unwrap();
        e.ordered.clear();
        e.incoming = 299;
        e.ingest(&packet(&fragment_of(300, 1, b"cd"))).unwrap();
        assert_eq!(received_command(&remote), [1, 0, 0, 0, 1, 45, 0, 42]);
        assert!(e.fragments.is_empty());
        assert_eq!(e.ready[0].as_slice(), b"abcd");
        assert_eq!(e.ready[0].as_ptr(), buffer);
    }

    #[test]
    fn reassembly_rejects_gaps_overlaps_and_incomplete_totals_before_delivery() {
        for (total, offset, expected) in [
            (5, 3, "overlapping/gapped"),
            (4, 1, "overlapping/gapped"),
            (5, 2, "total mismatch"),
        ] {
            let (mut e, _remote) = pair();
            e.ingest(&packet(&fragment_message(1, 2, 0, total, 0, b"ab")))
                .unwrap();
            let error = e
                .ingest(&packet(&fragment_message(1, 2, 1, total, offset, b"cd")))
                .unwrap_err();
            assert!(error.to_string().contains(expected));
            assert!(e.ready.is_empty());
            assert!(e.ordered.is_empty());
        }
    }
}
