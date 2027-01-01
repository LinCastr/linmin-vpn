//! Framed TCP and authenticated control-session lifecycle.
use crate::{
    crypto::{rsa_session, Channel, ShClient},
    output::ReportDirectory,
    protocol::*,
};
use anyhow::{bail, ensure, Context, Result};
use std::{
    io::{self, IoSlice, Read, Write},
    net::{TcpStream, ToSocketAddrs},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

/// Capacity of the per-connection read-ahead buffer. Typical tunnel records are
/// below 2 KiB, so one `read` usually returns a record and often several.
const READ_AHEAD: usize = 8 * 1024;
/// Poll slice used while waiting for frames; keeps cancellation responsive.
const POLL_SLICE: Duration = Duration::from_millis(200);

pub struct Framed {
    /// Direct socket access is for addresses and shutdown. Reads must go through
    /// `receive`, which may hold already-read bytes (see `into_socket`).
    pub socket: TcpStream,
    deadline: Option<Instant>,
    received: usize,
    records: usize,
    stop: Option<Arc<AtomicBool>>,
    /// Bytes `inbound[start..end]` were read from the socket but not consumed.
    /// Allocated on the first `receive`; control-only streams never pay for it.
    inbound: Box<[u8]>,
    start: usize,
    end: usize,
    /// Whether the socket read timeout is already `POLL_SLICE`, so a frame does
    /// not cost an extra `setsockopt` call.
    poll_timeout: bool,
}
impl Framed {
    /// Release the socket for a new owner. Refuses if bytes were already read
    /// ahead, which the new owner could otherwise never see.
    pub(crate) fn into_socket(self) -> Result<TcpStream> {
        ensure!(self.start == self.end, "stream holds unread buffered bytes");
        Ok(self.socket)
    }
    fn use_poll_timeout(&mut self) -> Result<()> {
        if !self.poll_timeout {
            self.socket.set_read_timeout(Some(POLL_SLICE))?;
            self.poll_timeout = true;
        }
        Ok(())
    }
    /// Validate the universal connector before acknowledging it. The CID and
    /// remote RID come exclusively from the authenticated attachment session.
    pub fn accept_rendezvous(&mut self, rid: u64, cid: u64) -> Result<()> {
        self.use_poll_timeout()?;
        let mut data = [0; 24];
        self.read_exact_until(
            &mut data,
            self.deadline
                .unwrap_or_else(|| Instant::now() + Duration::from_secs(3)),
        )?;
        ensure!(
            data[..4] == [0, 20, 0, 1]
                && rid != 0
                && cid != 0
                && data[4..12] == rid.to_be_bytes()
                && data[12..20] == cid.to_be_bytes()
                && data[20..24] != [0; 4],
            "incoming TCP rendezvous identity mismatch"
        );
        self.socket
            .write_all(&rendezvous_checksum(&data[4..]).to_be_bytes())?;
        Ok(())
    }
    pub fn peer_rendezvous(&mut self, rid: u64, cid: u64, server_id: u32) -> Result<()> {
        ensure!(
            rid != 0 && cid != 0 && server_id != 0,
            "invalid TCP rendezvous identity"
        );
        let body = [
            rid.to_be_bytes().to_vec(),
            cid.to_be_bytes().to_vec(),
            server_id.to_be_bytes().to_vec(),
        ]
        .concat();
        self.socket
            .write_all(&[vec![0, 20, 0, 1], body.clone()].concat())?;
        self.use_poll_timeout()?;
        let mut response = [0; 4];
        let until = self
            .deadline
            .unwrap_or_else(|| Instant::now() + Duration::from_secs(5));
        self.read_exact_until(&mut response, until)?;
        ensure!(
            u32::from_be_bytes(response) == rendezvous_checksum(&body),
            "TCP rendezvous checksum mismatch"
        );
        Ok(())
    }
    pub fn connect(host: &str, port: u16, duration: Duration) -> Result<Self> {
        Self::connect_with_stop(host, port, duration, None)
    }
    pub fn connect_with_stop(
        host: &str,
        port: u16,
        duration: Duration,
        stop: Option<Arc<AtomicBool>>,
    ) -> Result<Self> {
        Self::connect_timeout(host, port, duration, stop, Duration::from_secs(8))
    }
    /// Resolve a host and share a bounded connect deadline across its IPv4 and IPv6 addresses.
    pub fn connect_timeout(
        host: &str,
        port: u16,
        duration: Duration,
        stop: Option<Arc<AtomicBool>>,
        timeout: Duration,
    ) -> Result<Self> {
        ensure!(
            !stop.as_ref().is_some_and(|s| s.load(Ordering::Relaxed)),
            "cancelled"
        );
        let started = Instant::now();
        let until = started + timeout.min(duration);
        let addresses = resolve_endpoints(host, port, until, &stop)?;
        let mut last_error = anyhow::anyhow!("no endpoint address");
        let address_count = addresses.len();
        for (index, address) in addresses.into_iter().enumerate() {
            let remaining = until.saturating_duration_since(Instant::now());
            if remaining.is_zero() || is_cancelled(&stop) {
                break;
            }
            // Reserve time for other resolved addresses. A black-holed IPv6
            // candidate must not consume the entire budget before IPv4 gets a try.
            let candidates_left = (address_count - index) as u32;
            let attempt_timeout = remaining / candidates_left;
            match connect_socket(&address, attempt_timeout, &stop) {
                Ok(socket) => {
                    return Self::from_socket(
                        socket,
                        duration.saturating_sub(started.elapsed()),
                        stop,
                    );
                }
                Err(error) => last_error = error.context(format!("TCP endpoint {address}")),
            }
        }
        ensure!(!is_cancelled(&stop), "cancelled");
        Err(last_error)
    }
    pub fn from_socket(
        socket: TcpStream,
        duration: Duration,
        stop: Option<Arc<AtomicBool>>,
    ) -> Result<Self> {
        socket.set_nodelay(true)?;
        socket.set_write_timeout(Some(Duration::from_secs(5)))?;
        socket.set_read_timeout(Some(Duration::from_secs(10)))?;
        Ok(Self {
            socket,
            deadline: Some(Instant::now() + duration),
            received: 0,
            records: 0,
            stop,
            inbound: Box::default(),
            start: 0,
            end: 0,
            poll_timeout: false,
        })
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
    pub fn send(&mut self, b: &[u8]) -> Result<()> {
        self.check_cancelled()?;
        ensure!(
            self.deadline.is_none_or(|d| Instant::now() < d)
                && !b.is_empty()
                && b.len() <= 4 * 1024 * 1024,
            "frame/deadline limit"
        );
        write_frame(&mut self.socket, b)?;
        Ok(())
    }
    pub fn receive(&mut self, max: usize) -> Result<Vec<u8>> {
        // A complete read-ahead record can bypass both socket-read loops, which
        // otherwise perform the cancellation checks.
        self.check_cancelled()?;
        let remaining = self
            .deadline
            .map(|d| d.saturating_duration_since(Instant::now()))
            .unwrap_or(Duration::from_secs(10));
        ensure!(
            !remaining.is_zero() && (self.deadline.is_none() || self.records < 4096),
            "session deadline/record budget"
        );
        let until = Instant::now() + remaining.min(Duration::from_secs(10));
        self.use_poll_timeout()?;
        if self.inbound.is_empty() {
            self.inbound = vec![0; READ_AHEAD].into_boxed_slice();
        }
        self.fill_inbound(4, until)?;
        let mut header = [0; 4];
        header.copy_from_slice(&self.inbound[self.start..self.start + 4]);
        let len = u32::from_be_bytes(header) as usize;
        ensure!(
            len > 0
                && len <= max
                && (self.deadline.is_none() || len <= 32 * 1024 * 1024 - self.received),
            "frame/byte budget"
        );
        let b = if 4 + len <= READ_AHEAD {
            // Common case: the frame fits the buffer. Anything read beyond it
            // stays buffered for the next call instead of costing a syscall.
            self.fill_inbound(4 + len, until)?;
            let body = self.inbound[self.start + 4..self.start + 4 + len].to_vec();
            self.start += 4 + len;
            body
        } else {
            self.start += 4;
            let mut body = vec![0; len];
            self.read_exact_until(&mut body, until)?;
            body
        };
        if self.start == self.end {
            self.start = 0;
            self.end = 0;
        }
        self.received = self.received.saturating_add(len);
        self.records = self.records.saturating_add(1);
        Ok(b)
    }
    /// Buffer at least `min` unread bytes (`min <= READ_AHEAD`), reading as much
    /// as is available in one call.
    fn fill_inbound(&mut self, min: usize, until: Instant) -> Result<()> {
        while self.end - self.start < min {
            self.check_cancelled()?;
            ensure!(Instant::now() < until, "frame receive timeout");
            if self.start == self.end {
                self.start = 0;
                self.end = 0;
            } else if self.start + min > self.inbound.len() {
                self.inbound.copy_within(self.start..self.end, 0);
                self.end -= self.start;
                self.start = 0;
            }
            match self.socket.read(&mut self.inbound[self.end..]) {
                Ok(0) => bail!("remote endpoint closed the connection"),
                Ok(n) => self.end += n,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::Interrupted
                    ) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }
    fn read_exact_until(&mut self, mut buffer: &mut [u8], until: Instant) -> Result<()> {
        // Bytes already read ahead come first, preserving stream order.
        let buffered = (self.end - self.start).min(buffer.len());
        if buffered > 0 {
            buffer[..buffered].copy_from_slice(&self.inbound[self.start..self.start + buffered]);
            self.start += buffered;
            buffer = &mut buffer[buffered..];
            if self.start == self.end {
                self.start = 0;
                self.end = 0;
            }
        }
        while !buffer.is_empty() {
            self.check_cancelled()?;
            ensure!(Instant::now() < until, "frame receive timeout");
            match self.socket.read(buffer) {
                Ok(0) => bail!("remote endpoint closed the connection"),
                Ok(n) => buffer = &mut buffer[n..],
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::Interrupted
                    ) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }
    /// Lift aggregate setup budgets only after successful authentication.
    /// Individual frames and socket timeouts remain bounded.
    pub fn set_stop(&mut self, stop: Option<Arc<AtomicBool>>) {
        self.stop = stop;
    }
    pub fn sustain(&mut self) {
        self.deadline = None;
    }
    /// Have the kernel give up on a peer that stops acknowledging. One that
    /// changes networks sends no FIN or RST, and by default Linux retransmits
    /// for about 15 minutes, all that time shown as connected. With a keepalive
    /// every 15 seconds the loss shows after at most 35, as it does over UDP.
    pub(crate) fn limit_silence(&self) -> Result<()> {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            use std::os::fd::AsRawFd;
            const LIMIT: Duration = Duration::from_secs(20);
            #[cfg(target_os = "linux")]
            let (option, value) = (libc::TCP_USER_TIMEOUT, LIMIT.as_millis() as libc::c_int);
            // TCP_RXT_CONNDROPTIME of <netinet/tcp.h>, in seconds.
            #[cfg(target_os = "macos")]
            let (option, value) = (0x80, LIMIT.as_secs() as libc::c_int);
            let result = unsafe {
                libc::setsockopt(
                    self.socket.as_raw_fd(),
                    libc::IPPROTO_TCP,
                    option,
                    (&raw const value).cast(),
                    std::mem::size_of_val(&value) as libc::socklen_t,
                )
            };
            if result != 0 {
                return Err(std::io::Error::last_os_error()).context("limiting TCP silence");
            }
        }
        Ok(())
    }
    pub fn ready(&self, timeout_ms: i32) -> Result<bool> {
        self.check_cancelled()?;
        if self.start != self.end {
            // Read-ahead bytes are invisible to the kernel's readiness state.
            return Ok(true);
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            use std::os::fd::AsRawFd;
            let until = Instant::now() + Duration::from_millis(timeout_ms.max(0) as u64);
            loop {
                // A kernel wait avoids repeatedly toggling O_NONBLOCK and
                // peeking every 5 ms on every idle peer. Slice long waits so
                // cancellation remains responsive without touching the stream.
                let remaining = until.saturating_duration_since(Instant::now());
                let wait_ms = remaining.as_nanos().div_ceil(1_000_000).min(50) as i32;
                let ready = readable(self.socket.as_raw_fd(), wait_ms)?;
                self.check_cancelled()?;
                if ready {
                    return Ok(true);
                }
                if Instant::now() >= until {
                    return Ok(false);
                }
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        self.ready_peek(timeout_ms)
    }
    pub(crate) fn ready_or_wake(&self, timeout_ms: i32, wake: &crate::wake::Wake) -> Result<bool> {
        self.check_cancelled()?;
        if self.start != self.end {
            return Ok(true);
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let ready = {
            use std::os::fd::AsRawFd;
            wake.wait(
                Some(self.socket.as_raw_fd()),
                Duration::from_millis(timeout_ms.max(0) as u64),
            )?
        };
        #[cfg(windows)]
        let ready = {
            if wake.is_pending() {
                return Ok(false);
            }
            self.ready_windows_poll(timeout_ms.min(50))?
        };
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        let ready = {
            if wake.is_pending() {
                return Ok(false);
            }
            self.ready(timeout_ms.min(50))?
        };
        self.check_cancelled()?;
        Ok(ready)
    }

    #[cfg(windows)]
    fn ready_windows_poll(&self, timeout_ms: i32) -> Result<bool> {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{
            WSAGetLastError, WSAPoll, POLLERR, POLLHUP, POLLIN, POLLNVAL, SOCKET_ERROR, WSAPOLLFD,
        };

        // A kernel socket wait avoids repeatedly switching a live TCP stream
        // between blocking and nonblocking mode to peek every five milliseconds.
        // Keep the wait bounded so a local cancellation event is observed.
        let mut poll = WSAPOLLFD {
            fd: self.socket.as_raw_socket() as _,
            events: POLLIN,
            revents: 0,
        };
        let result = unsafe { WSAPoll(&mut poll, 1, timeout_ms.clamp(0, 50)) };
        if result == SOCKET_ERROR {
            return Err(std::io::Error::from_raw_os_error(unsafe { WSAGetLastError() }).into());
        }
        ensure!(
            poll.revents & POLLNVAL == 0,
            "TCP socket is no longer valid"
        );
        Ok(result > 0 && poll.revents & (POLLIN | POLLERR | POLLHUP) != 0)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    fn ready_peek(&self, timeout_ms: i32) -> Result<bool> {
        // peek preserves framing; this also reports EOF as readable.
        let until = Instant::now() + Duration::from_millis(timeout_ms.max(0) as u64);
        loop {
            self.check_cancelled()?;
            self.socket.set_nonblocking(true)?;
            let result = self.socket.peek(&mut [0u8]);
            self.socket.set_nonblocking(false)?;
            match result {
                Ok(_) => return Ok(true),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e.into()),
            }
            if Instant::now() >= until {
                return Ok(false);
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

fn is_cancelled(stop: &Option<Arc<AtomicBool>>) -> bool {
    stop.as_ref()
        .is_some_and(|stop| stop.load(Ordering::Relaxed))
}

fn resolve_endpoints(
    host: &str,
    port: u16,
    until: Instant,
    stop: &Option<Arc<AtomicBool>>,
) -> Result<Vec<std::net::SocketAddr>> {
    if let Ok(address) = host.parse::<std::net::IpAddr>() {
        return Ok(vec![std::net::SocketAddr::new(address, port)]);
    }
    // System DNS can block much longer than a handshake. Bound the caller's
    // wait and keep Disconnect/Shutdown responsive even during resolution.
    let host = host.to_owned();
    resolve_hostname(until, stop, move || {
        (host.as_str(), port).to_socket_addrs().map(|v| v.collect())
    })
}

fn resolve_hostname(
    until: Instant,
    stop: &Option<Arc<AtomicBool>>,
    lookup: impl FnOnce() -> io::Result<Vec<std::net::SocketAddr>> + Send + 'static,
) -> Result<Vec<std::net::SocketAddr>> {
    static WORKERS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    resolve_hostname_limited(until, stop, &WORKERS, lookup)
}

struct DnsPermit(&'static std::sync::atomic::AtomicUsize);
impl Drop for DnsPermit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn resolve_hostname_limited(
    until: Instant,
    stop: &Option<Arc<AtomicBool>>,
    workers: &'static std::sync::atomic::AtomicUsize,
    lookup: impl FnOnce() -> io::Result<Vec<std::net::SocketAddr>> + Send + 'static,
) -> Result<Vec<std::net::SocketAddr>> {
    ensure!(!is_cancelled(stop), "cancelled");
    ensure!(Instant::now() < until, "DNS resolution timeout");
    // Native DNS cannot be cancelled. Retain its slot until the actual worker
    // exits, even after its caller times out or disconnects. No queued backlog.
    workers
        .try_update(Ordering::SeqCst, Ordering::SeqCst, |active| {
            (active < 4).then_some(active + 1)
        })
        .map_err(|_| anyhow::anyhow!("DNS resolver worker limit reached"))?;
    let permit = DnsPermit(workers);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("openrad-dns".into())
        .spawn(move || {
            // Moving this guard also releases the slot if spawning fails.
            let _permit = permit;
            let _ = tx.send(lookup());
        })?;
    loop {
        ensure!(!is_cancelled(stop), "cancelled");
        let remaining = until.saturating_duration_since(Instant::now());
        ensure!(!remaining.is_zero(), "DNS resolution timeout");
        match rx.recv_timeout(remaining.min(Duration::from_millis(50))) {
            Ok(result) => {
                // Cancellation or the deadline may have won while recv_timeout
                // was waiting (or before this thread resumed after a result).
                ensure!(!is_cancelled(stop), "cancelled");
                ensure!(Instant::now() < until, "DNS resolution timeout");
                return result.context("resolve TCP endpoint");
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(error) => return Err(error.into()),
        }
    }
}

// A blocking connect kept cancelled handshake slots (and transport race losers)
// alive for up to eight seconds. Poll a single nonblocking attempt instead of
// repeatedly reconnecting and restarting the TCP handshake.
#[cfg(target_os = "linux")]
fn connect_socket(
    address: &std::net::SocketAddr,
    timeout: Duration,
    stop: &Option<Arc<AtomicBool>>,
) -> Result<TcpStream> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    ensure!(!timeout.is_zero(), "TCP connect timeout");
    let domain = if address.is_ipv4() {
        libc::AF_INET
    } else {
        libc::AF_INET6
    };
    // SAFETY: socket has no borrowed pointers; OwnedFd closes it on every exit.
    let raw = unsafe {
        libc::socket(
            domain,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error().into());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let connected = match address {
        std::net::SocketAddr::V4(address) => {
            let mut raw: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            raw.sin_family = libc::AF_INET as _;
            raw.sin_port = address.port().to_be();
            raw.sin_addr.s_addr = u32::from_ne_bytes(address.ip().octets());
            // SAFETY: pointer and length describe a live IPv4 sockaddr.
            unsafe {
                libc::connect(
                    fd.as_raw_fd(),
                    (&raw as *const libc::sockaddr_in).cast(),
                    std::mem::size_of_val(&raw) as _,
                )
            }
        }
        std::net::SocketAddr::V6(address) => {
            let mut raw: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            raw.sin6_family = libc::AF_INET6 as _;
            raw.sin6_port = address.port().to_be();
            raw.sin6_addr.s6_addr = address.ip().octets();
            raw.sin6_flowinfo = address.flowinfo().to_be();
            raw.sin6_scope_id = address.scope_id();
            // SAFETY: pointer and length describe a live IPv6 sockaddr.
            unsafe {
                libc::connect(
                    fd.as_raw_fd(),
                    (&raw as *const libc::sockaddr_in6).cast(),
                    std::mem::size_of_val(&raw) as _,
                )
            }
        }
    };
    if connected < 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EINPROGRESS) {
            return Err(error.into());
        }
    }
    let stream = TcpStream::from(fd);
    let until = Instant::now() + timeout;
    loop {
        ensure!(
            !stop.as_ref().is_some_and(|s| s.load(Ordering::Relaxed)),
            "cancelled"
        );
        if connected == 0 {
            break;
        }
        let remaining = until.saturating_duration_since(Instant::now());
        ensure!(!remaining.is_zero(), "TCP connect timeout");
        let mut descriptor = libc::pollfd {
            fd: stream.as_raw_fd(),
            events: libc::POLLOUT,
            revents: 0,
        };
        // SAFETY: poll mutates one valid descriptor for at most 50 ms.
        let result = unsafe {
            libc::poll(
                &mut descriptor,
                1,
                remaining.as_millis().clamp(1, 50) as i32,
            )
        };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error.into());
        }
        if result > 0 {
            if let Some(error) = stream.take_error()? {
                return Err(error.into());
            }
            ensure!(
                !stop.as_ref().is_some_and(|s| s.load(Ordering::Relaxed)),
                "cancelled"
            );
            break;
        }
    }
    stream.set_nonblocking(false)?;
    Ok(stream)
}

#[cfg(windows)]
fn connect_socket(
    address: &std::net::SocketAddr,
    timeout: Duration,
    stop: &Option<Arc<AtomicBool>>,
) -> Result<TcpStream> {
    use socket2::{Domain, Protocol, Socket, Type};
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        WSAGetLastError, WSAPoll, POLLWRNORM, SOCKET_ERROR, WSAEALREADY, WSAEINPROGRESS,
        WSAEWOULDBLOCK, WSAPOLLFD,
    };
    ensure!(!timeout.is_zero(), "TCP connect timeout");
    ensure!(!is_cancelled(stop), "cancelled");
    let socket = Socket::new(
        Domain::for_address(*address),
        Type::STREAM,
        Some(Protocol::TCP),
    )?;
    socket.set_nonblocking(true)?;
    match socket.connect(&(*address).into()) {
        Ok(()) => {}
        Err(error)
            if matches!(
                error.raw_os_error(),
                Some(WSAEWOULDBLOCK | WSAEINPROGRESS | WSAEALREADY)
            ) =>
        {
            let until = Instant::now() + timeout;
            loop {
                ensure!(!is_cancelled(stop), "cancelled");
                let remaining = until.saturating_duration_since(Instant::now());
                ensure!(!remaining.is_zero(), "TCP connect timeout");
                let mut descriptor = WSAPOLLFD {
                    fd: socket.as_raw_socket() as _,
                    events: POLLWRNORM,
                    revents: 0,
                };
                // SAFETY: one live Winsock descriptor, with cancellation checked
                // between waits. Do not restart the TCP handshake when polling.
                let result = unsafe {
                    WSAPoll(
                        &mut descriptor,
                        1,
                        remaining.as_millis().clamp(1, 50) as i32,
                    )
                };
                if result == SOCKET_ERROR {
                    // SAFETY: retrieves this thread's last Winsock error.
                    let error = io::Error::from_raw_os_error(unsafe { WSAGetLastError() });
                    if error.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(error.into());
                }
                if result > 0 {
                    if let Some(error) = socket.take_error()? {
                        return Err(error.into());
                    }
                    break;
                }
            }
        }
        Err(error) => return Err(error.into()),
    }
    ensure!(!is_cancelled(stop), "cancelled");
    socket.set_nonblocking(false)?;
    Ok(socket.into())
}

#[cfg(not(any(target_os = "linux", windows)))]
fn connect_socket(
    address: &std::net::SocketAddr,
    timeout: Duration,
    _stop: &Option<Arc<AtomicBool>>,
) -> Result<TcpStream> {
    Ok(TcpStream::connect_timeout(address, timeout)?)
}

/// Submit header and payload together without a concatenation allocation. TCP
/// may write only part of either slice; retry without duplicating any bytes.
fn write_frame(writer: &mut impl Write, payload: &[u8]) -> io::Result<()> {
    let header = (payload.len() as u32).to_be_bytes();
    let mut buffers = [IoSlice::new(&header), IoSlice::new(payload)];
    let mut remaining = &mut buffers[..];
    while !remaining.is_empty() {
        match writer.write_vectored(remaining) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => IoSlice::advance_slices(&mut remaining, n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// The checksum feeds each byte into the low byte after shifting.
pub fn rendezvous_checksum(data: &[u8]) -> u32 {
    !crc_update(u32::MAX, data)
}

/// ENET checksums treat their first four (checksum) bytes as zero.
pub(crate) fn enet_checksum(data: &[u8]) -> u32 {
    !crc_update(ZERO_PREFIX_STATE, data.get(4..).unwrap_or_default())
}

pub(crate) fn checksum_slices(first: &[u8], second: &[u8]) -> u32 {
    !crc_update(crc_update(u32::MAX, first), second)
}

/// Absorb `data` into the running register. One step shifts the register by a
/// byte and feeds the data byte into its low byte: `s' = L(s) ^ byte`, where
/// `L` multiplies by x^8 modulo the (linear) generator. Because `L` is linear,
/// eight steps collapse to `L^8(s) ^ L^7(b0) ^ ... ^ L(b6) ^ b7`. `L^8(s)` is
/// four table lookups on the serial chain; the data terms do not depend on the
/// register, so they overlap. `L^k(b)` is a plain shift for k <= 3, so only
/// bytes b0..b3 need tables (`SLICE_DATA`) and b4..b7 enter as one big-endian
/// word. This replaces a one-lookup-per-byte dependency chain.
#[inline]
fn crc_update(mut crc: u32, data: &[u8]) -> u32 {
    let (words, tail) = data.as_chunks::<8>();
    for word in words {
        crc = SLICE_STATE[3][(crc >> 24) as usize]
            ^ SLICE_STATE[2][(crc >> 16) as u8 as usize]
            ^ SLICE_STATE[1][(crc >> 8) as u8 as usize]
            ^ SLICE_STATE[0][crc as u8 as usize]
            ^ SLICE_DATA[3][word[0] as usize]
            ^ SLICE_DATA[2][word[1] as usize]
            ^ SLICE_DATA[1][word[2] as usize]
            ^ SLICE_DATA[0][word[3] as usize]
            ^ u32::from_be_bytes([word[4], word[5], word[6], word[7]]);
    }
    for &byte in tail {
        crc = CRC_TABLE[(crc >> 24) as usize] ^ ((crc << 8) | byte as u32);
    }
    crc
}

const CRC_TABLE: [u32; 256] = {
    let mut table = [0; 256];
    let mut index = 0;
    while index < table.len() {
        let mut value = (index as u32) << 24;
        let mut bit = 0;
        while bit < 8 {
            value = (value << 1)
                ^ if value & 0x8000_0000 != 0 {
                    0x04c1_1db7
                } else {
                    0
                };
            bit += 1;
        }
        table[index] = value;
        index += 1;
    }
    table
};

/// `L(s)`: shift the register one byte and reduce the byte shifted out.
const fn shift_byte(state: u32) -> u32 {
    (state << 8) ^ CRC_TABLE[(state >> 24) as usize]
}
const fn shift_bytes(mut state: u32, count: u32) -> u32 {
    let mut step = 0;
    while step < count {
        state = shift_byte(state);
        step += 1;
    }
    state
}

/// `SLICE_STATE[k][v] = L^8(v << 8k)`: the contribution of register byte `k`.
const SLICE_STATE: [[u32; 256]; 4] = {
    let mut tables = [[0; 256]; 4];
    let mut lane = 0;
    while lane < 4 {
        let mut value = 0;
        while value < 256 {
            tables[lane][value] = shift_bytes((value as u32) << (8 * lane), 8);
            value += 1;
        }
        lane += 1;
    }
    tables
};

/// `SLICE_DATA[i][v] = L^(4 + i)(v)`: the contribution of data byte `3 - i` of
/// the first half of an eight-byte word (b3 -> L^4 ... b0 -> L^7).
const SLICE_DATA: [[u32; 256]; 4] = {
    let mut tables = [[0; 256]; 4];
    let mut lane = 0;
    while lane < 4 {
        let mut value = 0;
        while value < 256 {
            tables[lane][value] = shift_bytes(value as u32, 4 + lane as u32);
            value += 1;
        }
        lane += 1;
    }
    tables
};

/// Register after absorbing the four zero bytes that stand in for the ENET
/// checksum field.
const ZERO_PREFIX_STATE: u32 = {
    let mut state = u32::MAX;
    let mut step = 0;
    while step < 4 {
        state = shift_byte(state);
        step += 1;
    }
    state
};

#[cfg(test)]
mod checksum_tests {
    use super::*;

    fn bitwise_checksum(data: &[u8]) -> u32 {
        let mut crc = u32::MAX;
        for &byte in data {
            let mut table = crc & 0xff00_0000;
            for _ in 0..8 {
                table = (table << 1)
                    ^ if table & 0x8000_0000 != 0 {
                        0x04c1_1db7
                    } else {
                        0
                    };
            }
            crc = table ^ ((crc << 8) | byte as u32);
        }
        !crc
    }

    #[test]
    fn sliced_checksum_matches_bitwise_for_every_length_and_pattern() {
        let random_bytes = crate::crypto::random(2048);
        for len in 0..=300 {
            for pattern in 0..4 {
                let data: Vec<u8> = match pattern {
                    0 => random_bytes[..len].to_vec(),
                    1 => vec![0; len],
                    2 => vec![0xff; len],
                    _ => random_bytes[random_bytes.len() - len..].to_vec(),
                };
                assert_eq!(
                    rendezvous_checksum(&data),
                    bitwise_checksum(&data),
                    "len {len} pattern {pattern}"
                );
                // Splitting the input at any point must not change the register.
                for split in [0, len / 3, len / 2, len.saturating_sub(1), len] {
                    assert_eq!(
                        checksum_slices(&data[..split], &data[split..]),
                        bitwise_checksum(&data)
                    );
                }
                if len >= 4 {
                    let mut zeroed = data.clone();
                    zeroed[..4].fill(0);
                    assert_eq!(enet_checksum(&data), bitwise_checksum(&zeroed));
                }
            }
        }
        // Large ENET-sized buffers at every start alignment of the word loop.
        for offset in 0..8 {
            let data = &random_bytes[offset..];
            assert_eq!(rendezvous_checksum(data), bitwise_checksum(data));
        }
        // A datagram shorter than the checksum field must not panic; it hashes
        // as the zeroed field alone.
        assert_eq!(enet_checksum(&[1, 2, 3]), bitwise_checksum(&[0; 4]));
    }

    #[test]
    fn lookup_checksum_matches_bitwise_for_packet_sizes_and_zero_prefix() {
        for len in [0, 1, 4, 8, 15, 16, 64, 1400, 4096] {
            let data: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
            assert_eq!(rendezvous_checksum(&data), bitwise_checksum(&data));
            for split in 0..=len {
                assert_eq!(
                    checksum_slices(&data[..split], &data[split..]),
                    bitwise_checksum(&data)
                );
            }
            if len >= 4 {
                let mut zeroed = data.clone();
                zeroed[..4].fill(0);
                assert_eq!(enet_checksum(&data), bitwise_checksum(&zeroed));
            }
        }
    }
}
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn readable(fd: i32, timeout_ms: i32) -> Result<bool> {
    let mut p = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let result = unsafe { libc::poll(&mut p, 1, timeout_ms) };
    if result < 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            return Ok(false);
        }
        return Err(err.into());
    }
    Ok(result > 0)
}
pub struct Session {
    pub stream: Framed,
    pub channel: Channel,
    pub latency: u32,
    pub ues: Vec<std::net::Ipv4Addr>,
}

/// Provisioning progress contains endpoints and errors, never reusable secrets.
#[derive(Debug)]
pub enum ProvisionProgress {
    Authenticating {
        endpoint: String,
        attempt: u32,
    },
    Retry {
        attempt: u32,
        delay_secs: u64,
        error: String,
    },
    Registering,
    Redirect {
        endpoint: String,
    },
    ReceivingIdentity,
    Complete,
}

const PROVISION_TIMEOUT: Duration = Duration::from_secs(90);
const PROVISION_ATTEMPTS: u32 = 3;

enum Registration {
    Redirect(String),
    Identity(Identity),
}

fn register_identity(
    session: &mut Session,
    name: &str,
    commit: &mut dyn FnMut() -> Result<()>,
    progress: &mut dyn FnMut(ProvisionProgress),
) -> Result<Registration> {
    session.stream.check_cancelled()?;
    progress(ProvisionProgress::Registering);
    commit()?;
    session.send(&login(name, 0, 3, None)?)
        .context("Sending identity registration; not retried because the server may have registered this device")?;
    let data = session.receive()
        .context("Waiting for identity registration response; not retried because the server may have registered this device")?;
    if op(&data)? == 12 {
        let r = records(&data)?;
        let f = records(field(&r, 0x1238)?)?;
        let f = records(field(&f, 0x1234)?)?;
        let host = text(field(&f, 0x030001c9)?)?;
        host.parse::<std::net::Ipv4Addr>()?;
        progress(ProvisionProgress::Redirect {
            endpoint: host.clone(),
        });
        return Ok(Registration::Redirect(host));
    }
    ensure!(op(&data)? == 21, "expected provisioning LoginComplete");
    progress(ProvisionProgress::ReceivingIdentity);
    Ok(Registration::Identity(Identity::registered(
        &session
            .receive()
            .context("Receiving issued identity; registration is not retried automatically")?,
    )?))
}

fn provision_authentication<T>(
    endpoint: &str,
    until: Instant,
    stop: &Option<Arc<AtomicBool>>,
    progress: &mut dyn FnMut(ProvisionProgress),
    mut authenticate: impl FnMut(Duration) -> Result<T>,
) -> Result<T> {
    for attempt in 1..=PROVISION_ATTEMPTS {
        ensure!(!is_cancelled(stop), "identity provisioning cancelled");
        let remaining = until.saturating_duration_since(Instant::now());
        ensure!(
            !remaining.is_zero(),
            "identity provisioning timed out (90 seconds)"
        );
        progress(ProvisionProgress::Authenticating {
            endpoint: endpoint.into(),
            attempt,
        });
        match authenticate(remaining.min(Duration::from_secs(20))) {
            Ok(session) => return Ok(session),
            Err(error) => {
                ensure!(!is_cancelled(stop), "identity provisioning cancelled");
                // Retry transport failures before the registering login only.
                // Authentication/protocol failures need a visible error.
                let transient = error
                    .chain()
                    .any(|cause| cause.downcast_ref::<io::Error>().is_some())
                    || matches!(
                        error.root_cause().to_string().as_str(),
                        "DNS resolution timeout"
                            | "TCP connect timeout"
                            | "frame receive timeout"
                            | "session deadline/record budget"
                            | "remote endpoint closed the connection"
                    );
                if !transient || attempt == PROVISION_ATTEMPTS {
                    return Err(error).with_context(|| format!(
                        "Identity provisioning authentication failed at {endpoint} (attempt {attempt}/{PROVISION_ATTEMPTS})"
                    ));
                }
                let delay = Duration::from_secs(u64::from(attempt));
                progress(ProvisionProgress::Retry {
                    attempt,
                    delay_secs: delay.as_secs(),
                    error: format!("{error:#}"),
                });
                let retry_at = (Instant::now() + delay).min(until);
                while Instant::now() < retry_at {
                    ensure!(!is_cancelled(stop), "identity provisioning cancelled");
                    std::thread::sleep(
                        retry_at
                            .saturating_duration_since(Instant::now())
                            .min(Duration::from_millis(50)),
                    );
                }
            }
        }
    }
    unreachable!()
}

impl Session {
    pub fn provision(
        modulus: &[u8],
        name: &str,
        host: &str,
        reports: &ReportDirectory,
    ) -> Result<Identity> {
        Self::provision_with_commit(modulus, name, host, reports, &mut || Ok(()))
    }
    /// `commit` runs right before each registering login is sent, so a caller can
    /// persist its intent only once a registration may actually happen.
    pub fn provision_with_commit(
        modulus: &[u8],
        name: &str,
        host: &str,
        reports: &ReportDirectory,
        commit: &mut dyn FnMut() -> Result<()>,
    ) -> Result<Identity> {
        Self::provision_controlled(modulus, name, host, reports, commit, None, &mut |_| {})
    }
    /// Bounded, cancellable registration. A registering login is never retried
    /// after an ambiguous response: the server may already have issued a device.
    pub fn provision_controlled(
        modulus: &[u8],
        name: &str,
        host: &str,
        reports: &ReportDirectory,
        commit: &mut dyn FnMut() -> Result<()>,
        stop: Option<Arc<AtomicBool>>,
        progress: &mut dyn FnMut(ProvisionProgress),
    ) -> Result<Identity> {
        let started = Instant::now();
        let result =
            Self::provision_inner(modulus, name, host, reports, commit, stop, &mut |update| {
                crate::early_log::event(format_args!(
                    "Identity provisioning; elapsed_ms={}; stage={update:?}",
                    started.elapsed().as_millis()
                ));
                progress(update);
            });
        if let Err(error) = &result {
            crate::early_log::event(format_args!(
                "Identity provisioning failed; elapsed_ms={}; error={error:#}",
                started.elapsed().as_millis()
            ));
        }
        result
    }
    fn provision_inner(
        modulus: &[u8],
        name: &str,
        host: &str,
        reports: &ReportDirectory,
        commit: &mut dyn FnMut() -> Result<()>,
        stop: Option<Arc<AtomicBool>>,
        progress: &mut dyn FnMut(ProvisionProgress),
    ) -> Result<Identity> {
        let mut bootstrap = Identity::bootstrap(name, host)?;
        let until = Instant::now() + PROVISION_TIMEOUT;
        let mut visited = std::collections::BTreeSet::new();
        for attempt in 0..3 {
            ensure!(
                visited.insert(bootstrap.server_address.clone()),
                "provisioning redirect loop"
            );
            let c = reports.child(&format!("attempt-{attempt}"))?;
            let mut session = provision_authentication(
                &bootstrap.server_address,
                until,
                &stop,
                progress,
                |duration| {
                    Self::authenticate_with_stop(
                        &bootstrap.server_address,
                        &bootstrap,
                        modulus,
                        3,
                        &c,
                        duration,
                        stop.clone(),
                    )
                },
            )?;
            // Authentication has its own per-attempt budget. Registration uses
            // the remaining aggregate budget without restarting that clock.
            session.stream.deadline = Some(until);
            match register_identity(&mut session, name, commit, progress)? {
                Registration::Redirect(host) => bootstrap.server_address = host,
                Registration::Identity(identity) => {
                    identity.save(reports)?;
                    progress(ProvisionProgress::Complete);
                    return Ok(identity);
                }
            }
        }
        bail!("provisioning redirect budget exhausted")
    }
    pub fn authenticate(
        host: &str,
        identity: &Identity,
        modulus: &[u8],
        purpose: u32,
        reports: &ReportDirectory,
        duration: Duration,
    ) -> Result<Self> {
        Self::authenticate_with_stop(host, identity, modulus, purpose, reports, duration, None)
    }
    pub fn authenticate_with_stop(
        host: &str,
        identity: &Identity,
        modulus: &[u8],
        purpose: u32,
        _reports: &ReportDirectory,
        duration: Duration,
        stop: Option<Arc<AtomicBool>>,
    ) -> Result<Self> {
        let (rsa, secret) = rsa_session(modulus, purpose)?;
        let mut stream =
            Framed::connect_with_stop(host, crate::config::control_port(), duration, stop)?;
        stream.send(&[3, 0, 0, 0])?;
        stream.send(&rsa)?;
        ensure!(stream.receive(4)? == [3, 0, 0, 0], "RSession echo mismatch");
        let mut session = Self {
            stream,
            channel: Channel::new(&secret[..32])?,
            latency: u32::MAX,
            ues: vec![],
        };
        let mut sh = ShClient::new(identity.rid, &identity.password()?)?;
        let mut next = sh.start()?;
        for stage in 0..3 {
            let start = Instant::now();
            session.send(&next)?;
            let plain = session.receive()?;
            let ns = start.elapsed().as_nanos();
            let whole = ns / 1_000_000;
            let rem = ns % 1_000_000;
            let ms = whole + u128::from(rem > 500_000 || rem == 500_000 && whole % 2 == 1);
            session.latency = session.latency.min(ms.min(u32::MAX as u128) as u32);
            match stage {
                0 => next = sh.parameters(&plain)?,
                1 => next = sh.challenge(&plain)?,
                _ => {
                    let key = sh.confirm(&plain)?;
                    session.channel.rekey(&key[..32])?;
                }
            }
        }
        Ok(session)
    }
    pub fn send(&mut self, plain: &[u8]) -> Result<()> {
        let ct = self.channel.encrypt(plain)?;
        self.stream.send(&ct)?;
        Ok(())
    }
    pub fn receive(&mut self) -> Result<Vec<u8>> {
        let ct = self.stream.receive(4 * 1024 * 1024)?;
        let pt = self.channel.decrypt_owned(ct)?;
        Ok(pt)
    }
    pub fn attach(
        identity: &Identity,
        modulus: &[u8],
        reports: &ReportDirectory,
        duration: Duration,
    ) -> Result<(Self, Membership, std::net::Ipv4Addr)> {
        Self::attach_with_stop(identity, modulus, reports, duration, None)
    }
    pub fn attach_with_stop(
        identity: &Identity,
        modulus: &[u8],
        reports: &ReportDirectory,
        duration: Duration,
        stop: Option<Arc<AtomicBool>>,
    ) -> Result<(Self, Membership, std::net::Ipv4Addr)> {
        let mut s = Self::authenticate_with_stop(
            &identity.server_address,
            identity,
            modulus,
            4,
            reports,
            duration,
            stop,
        )?;
        s.send(&login(&identity.node_name, s.latency, 4, None)?)?;
        let mut membership = Membership {
            own_rid: identity.rid,
            ..Membership::default()
        };
        for i in 0..8 {
            let data = s.receive()?;
            let operation = op(&data)?;
            if i == 0 {
                ensure!(
                    operation == 21,
                    "expected LoginComplete; operation {operation}"
                );
                s.ues = ues_hosts(&data)?;
            } else {
                ensure!(
                    [9, 38].contains(&operation),
                    "unexpected registration operation {operation}"
                );
            }
            membership.snapshot(&data)?;
            if let Some(vip) = own_vip(&data)? {
                return Ok((s, membership, vip));
            }
        }
        bail!("registration budget exhausted")
    }
    pub fn list_public(&mut self, query: &str) -> Result<(Vec<PublicNetwork>, u64)> {
        self.send(&public_list(query, 1, 0)?)?;
        for _ in 0..128 {
            let data = self.receive()?;
            if op(&data)? == 45 {
                return listing(&data, 1);
            }
        }
        bail!("public listing budget exhausted")
    }
    pub fn network_operation(
        &mut self,
        request: crate::network::NetworkRequest,
        id: u64,
        sequence: u32,
        membership: &mut Membership,
    ) -> Result<crate::network::OperationResult> {
        let (mut operation, packet) =
            crate::network::NetworkOperation::start(request, id, sequence)?;
        self.send(&packet)?;
        let deadline = Instant::now() + Duration::from_secs(20);
        for _ in 0..256 {
            ensure!(
                Instant::now() < deadline,
                "network operation timed out; reconnect to check server membership"
            );
            if !self.stream.ready(100)? {
                continue;
            }
            let data = self.receive()?;
            match op(&data)? {
                38 => membership.snapshot(&data)?,
                41 | 42 => membership.changes(&data)?,
                16 => bail!("server disconnected the session"),
                _ => {}
            }
            let progress = operation.handle(&data, membership)?;
            if let Some(packet) = progress.send {
                self.send(&packet)?;
            }
            if let Some(result) = progress.complete {
                return Ok(result);
            }
        }
        bail!("network operation budget exhausted; reconnect to check server membership")
    }
    pub fn join_public(
        &mut self,
        name: &str,
        id: u64,
        seq: u32,
        membership: &mut Membership,
    ) -> Result<Network> {
        let result = self.network_operation(
            crate::network::NetworkRequest::public_join(name.into()),
            id,
            seq,
            membership,
        )?;
        ensure!(!result.error, "{}", result.message);
        membership
            .networks
            .values()
            .find(|n| n.name == name)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("joined network missing from membership"))
    }
}

#[cfg(test)]
mod provision_tests {
    use super::*;

    #[test]
    fn dns_result_completed_during_cancellation_is_rejected() {
        use std::sync::atomic::AtomicUsize;
        static WORKERS: AtomicUsize = AtomicUsize::new(0);
        let stop = Arc::new(AtomicBool::new(false));
        let cancel = stop.clone();
        let result = resolve_hostname_limited(
            Instant::now() + Duration::from_secs(2),
            &Some(stop),
            &WORKERS,
            move || {
                // Let the caller enter its bounded receive before this result
                // races cancellation. Both outcomes must reject the reply.
                std::thread::sleep(Duration::from_millis(20));
                cancel.store(true, Ordering::SeqCst);
                Ok(vec!["127.0.0.1:17301".parse().unwrap()])
            },
        );
        assert_eq!(result.unwrap_err().to_string(), "cancelled");
    }

    #[test]
    fn timed_out_dns_lookups_keep_a_global_worker_bound() {
        use std::sync::{atomic::AtomicUsize, Condvar, Mutex};
        static WORKERS: AtomicUsize = AtomicUsize::new(0);
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let active = Arc::new(AtomicUsize::new(0));
        let finished = Arc::new(AtomicUsize::new(0));
        let (entered, arrivals) = std::sync::mpsc::channel();
        for _ in 0..8 {
            let gate = gate.clone();
            let active = active.clone();
            let finished = finished.clone();
            let entered = entered.clone();
            let result = resolve_hostname_limited(
                Instant::now() + Duration::from_millis(25),
                &None,
                &WORKERS,
                move || {
                    active.fetch_add(1, Ordering::SeqCst);
                    entered.send(()).unwrap();
                    let (lock, wake) = &*gate;
                    let mut open = lock.lock().unwrap();
                    while !*open {
                        open = wake.wait(open).unwrap();
                    }
                    finished.fetch_add(1, Ordering::SeqCst);
                    Ok(Vec::new())
                },
            );
            let error = result.unwrap_err();
            if error.to_string() == "DNS resolution timeout" {
                arrivals.recv_timeout(Duration::from_secs(2)).unwrap();
            } else {
                assert_eq!(error.to_string(), "DNS resolver worker limit reached");
            }
        }
        let outstanding = active.load(Ordering::SeqCst);
        // Release synthetic workers even when the bound assertion fails.
        *gate.0.lock().unwrap() = true;
        gate.1.notify_all();
        let until = Instant::now() + Duration::from_secs(2);
        while finished.load(Ordering::SeqCst) != outstanding || WORKERS.load(Ordering::SeqCst) != 0
        {
            assert!(Instant::now() < until);
            std::thread::yield_now();
        }
        assert!(outstanding <= 4, "unbounded DNS workers: {outstanding}");
        assert_eq!(outstanding, 4);
        assert!(resolve_hostname_limited(
            Instant::now() + Duration::from_secs(1),
            &None,
            &WORKERS,
            || Ok(Vec::new()),
        )
        .unwrap()
        .is_empty());
    }

    #[test]
    fn cancelled_dns_lookups_retain_slots_until_workers_exit() {
        use std::sync::{atomic::AtomicUsize, Condvar, Mutex};
        static WORKERS: AtomicUsize = AtomicUsize::new(0);
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        for _ in 0..4 {
            let gate = gate.clone();
            let stop = Arc::new(AtomicBool::new(false));
            let cancel = stop.clone();
            let error = resolve_hostname_limited(
                Instant::now() + Duration::from_secs(2),
                &Some(stop),
                &WORKERS,
                move || {
                    cancel.store(true, Ordering::SeqCst);
                    let mut open = gate.0.lock().unwrap();
                    while !*open {
                        open = gate.1.wait(open).unwrap();
                    }
                    Ok(Vec::new())
                },
            )
            .unwrap_err();
            assert_eq!(error.to_string(), "cancelled");
        }
        let started = Instant::now();
        let rejected =
            resolve_hostname_limited(started + Duration::from_secs(2), &None, &WORKERS, || {
                panic!("saturated lookup must not run")
            });
        // Release and drain workers before checking the rejection assertions.
        *gate.0.lock().unwrap() = true;
        gate.1.notify_all();
        let until = Instant::now() + Duration::from_secs(2);
        while WORKERS.load(Ordering::SeqCst) != 0 {
            assert!(Instant::now() < until);
            std::thread::yield_now();
        }
        assert_eq!(
            rejected.unwrap_err().to_string(),
            "DNS resolver worker limit reached"
        );
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn transient_authentication_retries_then_succeeds() {
        let mut calls = 0;
        let mut retries = Vec::new();
        let value = provision_authentication(
            "192.0.2.1",
            Instant::now() + Duration::from_secs(5),
            &None,
            &mut |progress| {
                if let ProvisionProgress::Retry { attempt, .. } = progress {
                    retries.push(attempt);
                }
            },
            |_| {
                calls += 1;
                if calls == 1 {
                    return Err(io::Error::from(io::ErrorKind::ConnectionRefused).into());
                }
                Ok(42)
            },
        )
        .unwrap();
        assert_eq!(value, 42);
        assert_eq!(calls, 2);
        assert_eq!(retries, [1]);
    }

    #[test]
    fn repeated_transport_failure_exhausts_three_attempts() {
        let mut calls = 0;
        let error = provision_authentication::<()>(
            "192.0.2.1",
            Instant::now() + Duration::from_secs(5),
            &None,
            &mut |_| {},
            |_| {
                calls += 1;
                Err(io::Error::from(io::ErrorKind::ConnectionReset).into())
            },
        )
        .unwrap_err();
        assert_eq!(calls, 3);
        assert!(format!("{error:#}").contains("attempt 3/3"));
    }

    #[test]
    fn rejected_authentication_is_not_retried() {
        let mut calls = 0;
        let error = provision_authentication::<()>(
            "192.0.2.1",
            Instant::now() + Duration::from_secs(5),
            &None,
            &mut |_| {},
            |_| {
                calls += 1;
                bail!("RSession echo mismatch")
            },
        )
        .unwrap_err();
        assert_eq!(calls, 1);
        assert!(format!("{error:#}").contains("RSession echo mismatch"));
    }

    #[test]
    fn retry_wait_is_cancellable_and_expired_budget_never_connects() {
        let stop = Arc::new(AtomicBool::new(false));
        let mut calls = 0;
        let started = Instant::now();
        let error = provision_authentication::<()>(
            "192.0.2.1",
            started + Duration::from_secs(5),
            &Some(stop.clone()),
            &mut |progress| {
                if matches!(progress, ProvisionProgress::Retry { .. }) {
                    stop.store(true, Ordering::Relaxed);
                }
            },
            |_| {
                calls += 1;
                Err(io::Error::from(io::ErrorKind::ConnectionRefused).into())
            },
        )
        .unwrap_err();
        assert!(error.to_string().contains("cancelled"));
        assert_eq!(calls, 1);
        assert!(started.elapsed() < Duration::from_secs(1));
        let error =
            provision_authentication::<()>("192.0.2.1", Instant::now(), &None, &mut |_| {}, |_| {
                panic!("expired budget must not connect")
            })
            .unwrap_err();
        assert!(error.to_string().contains("timed out"));
    }

    #[test]
    fn lost_registration_response_is_reported_without_resending_login() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (remote, _) = listener.accept().unwrap();
        let server = std::thread::spawn(move || {
            let mut stream = Framed::from_socket(remote, Duration::from_secs(2), None).unwrap();
            let plain = Channel::new(&[7; 32])
                .unwrap()
                .decrypt(&stream.receive(4096).unwrap())
                .unwrap();
            assert_eq!(plain, login("synthetic-device", 0, 3, None).unwrap());
            // The server receives registration, then closes without a response.
        });
        let mut session = Session {
            stream: Framed::from_socket(socket, Duration::from_secs(2), None).unwrap(),
            channel: Channel::new(&[7; 32]).unwrap(),
            latency: 0,
            ues: vec![],
        };
        let mut commits = 0;
        let mut stages = Vec::new();
        let result = register_identity(
            &mut session,
            "synthetic-device",
            &mut || {
                commits += 1;
                Ok(())
            },
            &mut |progress| stages.push(progress),
        );
        let error = result.err().unwrap();
        assert!(format!("{error:#}").contains("not retried because the server may have registered"));
        assert_eq!(commits, 1);
        assert_eq!(stages.len(), 1);
        assert!(matches!(stages[0], ProvisionProgress::Registering));
        server.join().unwrap();
    }
}

#[cfg(test)]
mod frame_write_tests {
    use super::*;

    struct PartialWriter {
        bytes: Vec<u8>,
        limit: usize,
        calls: usize,
        interrupt: bool,
    }
    impl Write for PartialWriter {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            panic!("frame should use vectored writes")
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
        fn write_vectored(&mut self, buffers: &[IoSlice<'_>]) -> io::Result<usize> {
            self.calls += 1;
            if self.interrupt {
                self.interrupt = false;
                return Err(io::ErrorKind::Interrupted.into());
            }
            let before = self.bytes.len();
            self.bytes
                .extend(buffers.iter().flat_map(|b| b.iter()).take(self.limit));
            Ok(self.bytes.len() - before)
        }
    }

    #[test]
    fn partial_and_interrupted_writes_never_repeat_or_drop_bytes() {
        let expected = [0, 0, 0, 5, 1, 2, 3, 4, 5];
        for limit in 1..=expected.len() {
            let mut writer = PartialWriter {
                bytes: vec![],
                limit,
                calls: 0,
                interrupt: true,
            };
            write_frame(&mut writer, &[1, 2, 3, 4, 5]).unwrap();
            assert_eq!(writer.bytes, expected);
            assert_eq!(writer.calls, 1 + expected.len().div_ceil(limit));
        }
    }

    #[test]
    fn zero_write_fails_instead_of_spinning() {
        let mut writer = PartialWriter {
            bytes: vec![],
            limit: 0,
            calls: 0,
            interrupt: false,
        };
        assert_eq!(
            write_frame(&mut writer, &[1]).unwrap_err().kind(),
            io::ErrorKind::WriteZero
        );
        assert_eq!(writer.calls, 1);
    }
}

#[cfg(test)]
mod framed_read_tests {
    use super::*;
    use std::net::TcpListener;

    fn pair() -> (Framed, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let writer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let reader = listener.accept().unwrap().0;
        (
            Framed::from_socket(reader, Duration::from_secs(10), None).unwrap(),
            writer,
        )
    }
    fn frame(payload: &[u8]) -> Vec<u8> {
        let mut bytes = (payload.len() as u32).to_be_bytes().to_vec();
        bytes.extend_from_slice(payload);
        bytes
    }
    fn wait_readable(stream: &Framed) {
        let started = Instant::now();
        while !stream.ready(20).unwrap() {
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "no data arrived"
            );
        }
    }

    #[test]
    fn cancellation_rejects_a_record_already_in_the_read_ahead_buffer() {
        let (mut reader, _writer) = pair();
        let stop = Arc::new(AtomicBool::new(true));
        reader.set_stop(Some(stop));
        // Seed the buffer directly so this tests cancellation independently of
        // TCP batching and the timing of the preceding receive.
        reader.inbound = frame(b"buffered reply").into_boxed_slice();
        reader.end = reader.inbound.len();
        assert_eq!(reader.receive(64).unwrap_err().to_string(), "cancelled");
        assert_eq!(reader.start, 0, "cancelled reads must not consume bytes");
    }

    #[test]
    fn frames_batched_into_one_read_stay_visible_to_readiness_checks() {
        let (mut reader, mut writer) = pair();
        let payloads: Vec<Vec<u8>> = (1..=6).map(|n| vec![n as u8; 100 * n]).collect();
        let mut wire = Vec::new();
        for payload in &payloads {
            wire.extend(frame(payload));
        }
        writer.write_all(&wire).unwrap();
        wait_readable(&reader);
        // Give the kernel time to deliver the whole burst before the first read.
        std::thread::sleep(Duration::from_millis(50));
        for payload in &payloads {
            // The kernel queue may now be empty; buffered frames must still be ready.
            assert!(reader.ready(0).unwrap());
            assert_eq!(&reader.receive(65536).unwrap(), payload);
        }
        assert!(!reader.ready(10).unwrap());
    }

    #[test]
    fn oversized_and_split_frames_reassemble_in_order() {
        let (mut reader, mut writer) = pair();
        let big: Vec<u8> = (0..30_000u32).map(|i| (i * 7) as u8).collect();
        let small = b"small tail".to_vec();
        let first = frame(b"first");
        let mut wire = first.clone();
        wire.extend(frame(&big));
        wire.extend(frame(&small));
        // Dribble the stream so frame boundaries fall inside reads.
        let sender = std::thread::spawn(move || {
            for chunk in wire.chunks(997) {
                writer.write_all(chunk).unwrap();
                std::thread::sleep(Duration::from_millis(1));
            }
            writer
        });
        assert_eq!(reader.receive(65536).unwrap(), b"first");
        assert_eq!(reader.receive(65536).unwrap(), big);
        assert_eq!(reader.receive(65536).unwrap(), small);
        drop(sender.join().unwrap());
    }

    #[test]
    fn single_byte_delivery_and_eof_after_complete_frames() {
        let (mut reader, mut writer) = pair();
        let bytes = frame(b"slowly");
        let sender = std::thread::spawn(move || {
            for byte in bytes {
                writer.write_all(&[byte]).unwrap();
                std::thread::sleep(Duration::from_millis(2));
            }
            writer.write_all(&frame(b"last")).unwrap();
            // Dropping closes the stream right after a complete frame.
        });
        assert_eq!(reader.receive(64).unwrap(), b"slowly");
        assert_eq!(reader.receive(64).unwrap(), b"last");
        sender.join().unwrap();
        let error = reader.receive(64).unwrap_err();
        assert!(error.to_string().contains("closed the connection"));
    }

    #[test]
    fn frame_limits_are_enforced_before_the_body_is_consumed() {
        let (mut reader, mut writer) = pair();
        writer.write_all(&frame(&[1; 10])).unwrap();
        assert!(reader
            .receive(9)
            .unwrap_err()
            .to_string()
            .contains("frame/byte budget"));
        let (mut reader, mut writer) = pair();
        writer.write_all(&0u32.to_be_bytes()).unwrap();
        assert!(reader.receive(64).is_err());
    }

    #[test]
    fn a_socket_with_read_ahead_bytes_cannot_be_handed_to_another_owner() {
        let (mut reader, mut writer) = pair();
        let mut wire = frame(b"one");
        wire.extend(frame(b"two"));
        writer.write_all(&wire).unwrap();
        wait_readable(&reader);
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(reader.receive(64).unwrap(), b"one");
        assert!(reader.into_socket().is_err());
        let (mut reader, mut writer) = pair();
        writer.write_all(&frame(b"only")).unwrap();
        assert_eq!(reader.receive(64).unwrap(), b"only");
        assert!(reader.into_socket().is_ok());
    }

    #[test]
    fn framing_survives_random_sizes_around_the_buffer_edge_and_arbitrary_chunking() {
        let (mut reader, mut writer) = pair();
        // Sizes straddle the read-ahead capacity (frame + 4-byte header).
        let sizes = [
            1usize, 2, 3, 4, 5, 100, 1500, 4096, 8186, 8187, 8188, 8189, 8190, 8191, 8192, 8193,
            16_000, 16_384, 70_000,
        ];
        let frames: Vec<Vec<u8>> = (0..400)
            .map(|index| {
                let len = sizes[rand::random::<usize>() % sizes.len()];
                (0..len).map(|byte| (byte + index) as u8).collect()
            })
            .collect();
        let wire: Vec<u8> = frames.iter().flat_map(|f| frame(f)).collect();
        let sender = std::thread::spawn(move || {
            let mut at = 0;
            while at < wire.len() {
                let chunk = match rand::random::<u8>() % 4 {
                    0 => 1 + rand::random::<usize>() % 7,
                    1 => 1 + rand::random::<usize>() % 1500,
                    2 => 1 + rand::random::<usize>() % 20_000,
                    _ => wire.len(),
                }
                .min(wire.len() - at);
                writer.write_all(&wire[at..at + chunk]).unwrap();
                at += chunk;
                if rand::random::<u8>().is_multiple_of(16) {
                    std::thread::sleep(Duration::from_micros(300));
                }
            }
        });
        for (index, expected) in frames.iter().enumerate() {
            let received = reader.receive(65_536 * 2).unwrap();
            assert_eq!(received.len(), expected.len(), "frame {index}");
            assert!(received == *expected, "frame {index} content");
        }
        sender.join().unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn windows_tcp_socket_wait_wakes_on_bytes_and_honors_local_cancellation() {
        let (mut reader, mut writer) = pair();
        let wake = crate::wake::Wake::new().unwrap();
        let started = Instant::now();
        assert!(!reader.ready_or_wake(100, &wake).unwrap());
        assert!(started.elapsed() >= Duration::from_millis(25));

        let sender = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            writer.write_all(&frame(b"tcp wake")).unwrap();
            writer
        });
        let started = Instant::now();
        assert!(reader.ready_or_wake(100, &wake).unwrap());
        assert!(started.elapsed() < Duration::from_millis(250));
        assert_eq!(reader.receive(64).unwrap(), b"tcp wake");
        let _writer = sender.join().unwrap();

        wake.notify();
        assert!(!reader.ready_or_wake(100, &wake).unwrap());
    }

    #[test]
    fn buffered_frames_stay_ready_for_wake_aware_workers() {
        let (mut reader, mut writer) = pair();
        let mut wire = frame(b"one");
        wire.extend(frame(b"two"));
        writer.write_all(&wire).unwrap();
        wait_readable(&reader);
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(reader.receive(64).unwrap(), b"one");
        // A pending local notification must not hide an already-read frame.
        let wake = crate::wake::Wake::new().unwrap();
        wake.notify();
        assert!(reader.ready_or_wake(0, &wake).unwrap());
        assert_eq!(reader.receive(64).unwrap(), b"two");
        // With nothing buffered, the pending notification wins and the worker
        // handles its local work first.
        assert!(!reader.ready_or_wake(0, &wake).unwrap());
    }

    #[test]
    fn rendezvous_reads_consume_buffered_bytes_before_the_socket() {
        let (mut reader, mut writer) = pair();
        let mut wire = frame(b"head");
        wire.extend_from_slice(&[9, 8, 7, 6]);
        writer.write_all(&wire).unwrap();
        wait_readable(&reader);
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(reader.receive(64).unwrap(), b"head");
        let mut tail = [0; 4];
        reader
            .read_exact_until(&mut tail, Instant::now() + Duration::from_secs(1))
            .unwrap();
        assert_eq!(tail, [9, 8, 7, 6]);
    }

    /// A peer that changes networks leaves without a FIN or RST, so nothing but
    /// missing acknowledgements shows that it is gone. Needs root in a network
    /// namespace of its own, since it drops everything that arrives:
    /// `unshare -Urn cargo test -p openrad --lib -- --ignored a_tcp_peer_that_vanishes`
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "drops all traffic of its network namespace"]
    fn a_tcp_peer_that_vanishes_is_noticed() {
        let run = |program: &str, args: &[&str]| {
            let status = std::process::Command::new(program).args(args).status();
            assert!(status.unwrap().success(), "{program} {args:?}");
        };
        // Never touch a namespace that has a real interface.
        assert_eq!(
            std::fs::read_dir("/sys/class/net").map_or(1, |_| {
                std::fs::read_to_string("/proc/net/dev").unwrap().lines().skip(2).count()
            }),
            1,
            "run this in a network namespace of its own"
        );
        run("ip", &["link", "set", "lo", "up"]);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let near = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let _far = listener.accept().unwrap();
        let mut near = Framed::from_socket(near, Duration::from_secs(5), None).unwrap();
        near.sustain();
        near.limit_silence().unwrap();
        near.send(b"keepalive").unwrap();
        run("nft", &["add table inet t; add chain inet t c { type filter hook input priority 0; policy drop; }"]);
        let start = Instant::now();
        near.send(b"keepalive").unwrap();
        while start.elapsed() < Duration::from_secs(40) {
            if near.ready(1000).unwrap() {
                near.receive(64).unwrap_err();
                let after = start.elapsed();
                assert!(after >= Duration::from_secs(15), "gave up after {after:?}");
                return;
            }
        }
        panic!("the silent peer still counts as connected");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn silence_is_limited_on_a_peer_channel() {
        use std::os::fd::AsRawFd;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let fd = socket.as_raw_fd();
        let framed = Framed::from_socket(socket, Duration::from_secs(5), None).unwrap();
        let mut stream = crate::peer::PeerStream::Tcp(framed);
        stream.sustain();
        let (mut value, mut size) = (0 as libc::c_uint, 4 as libc::socklen_t);
        let result = unsafe {
            libc::getsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_USER_TIMEOUT,
                (&raw mut value).cast(),
                &mut size,
            )
        };
        assert_eq!((result, value), (0, 20_000));
    }
}
