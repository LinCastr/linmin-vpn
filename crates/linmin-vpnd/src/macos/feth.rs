//! The interface: two `feth` devices joined like the ends of a cable. The system
//! has an address on one. On the other, frames are read and written through BPF.
//!
//! The BPF device stays in this process. It could be pointed at any interface of
//! the machine, so the app gets a socket that carries our frames instead.

use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixDatagram;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

use anyhow::{Context, Result, bail};

use super::frames::frames;
use super::{DEV, PEER};
use crate::run::run;

/// Where some games (Minecraft) announce themselves on the LAN.
const DISCOVERY_GROUP: &str = "224.0.2.60";
const NETWORK: &str = "26.0.0.0/8";
const FRAME_SIZES: std::ops::RangeInclusive<usize> = 14..=1514;
/// How soon the threads notice that they should end.
const PATIENCE: Duration = Duration::from_millis(500);
/// Not in the libc crate: `_IOW('B', 119, u_int)`.
const BIOCSSEESENT: libc::c_ulong = 0x8004_4277;

pub struct Interface {
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

impl Interface {
    /// Creates it, and returns the socket with its frames.
    pub fn open(mac: [u8; 6]) -> Result<(Self, OwnedFd)> {
        if mac[0] & 1 != 0 {
            bail!("not a unicast MAC address");
        }
        remove();
        let made = Self::make(mac);
        if made.is_err() {
            remove();
        }
        made
    }

    fn make(mac: [u8; 6]) -> Result<(Self, OwnedFd)> {
        let mac = mac.map(|b| format!("{b:02x}")).join(":");
        for dev in [DEV, PEER] {
            run("ifconfig", &[dev, "create"])?;
        }
        run("ifconfig", &[DEV, "ether", &mac])?;
        run("ifconfig", &[DEV, "peer", PEER])?;
        for dev in [DEV, PEER] {
            run("ifconfig", &[dev, "mtu", "1500", "up"])?;
        }
        let (bpf, buffer) = open_bpf(PEER)?;
        let (ours, theirs) = UnixDatagram::pair().context("socket pair")?;
        for socket in [&ours, &theirs] {
            enlarge(socket);
        }
        ours.set_read_timeout(Some(PATIENCE))?;
        let stop = Arc::new(AtomicBool::new(false));
        let inward = {
            let (bpf, socket, stop) = (bpf.try_clone()?, ours.try_clone()?, Arc::clone(&stop));
            std::thread::spawn(move || from_system(bpf, buffer, &socket, &stop))
        };
        let outward = {
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || to_system(&ours, bpf, &stop))
        };
        Ok((Self { stop, threads: vec![inward, outward] }, theirs.into()))
    }
}

impl Drop for Interface {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
        remove();
    }
}

/// Addresses and routes go with the interface.
pub fn remove() {
    for dev in [DEV, PEER] {
        // Mostly not there.
        let _ = run("ifconfig", &[dev, "destroy"]);
    }
}

/// What the system sends into the VPN.
fn from_system(mut bpf: File, size: usize, socket: &UnixDatagram, stop: &AtomicBool) {
    let mut buffer = vec![0; size];
    while !stop.load(Ordering::Relaxed) {
        let read = match bpf.read(&mut buffer) {
            Ok(n) => n,
            Err(e) if matches!(e.kind(), ErrorKind::Interrupted | ErrorKind::WouldBlock | ErrorKind::TimedOut) => 0,
            Err(e) => return eprintln!("linmin-vpnd: read frames: {e}"),
        };
        for frame in frames(&buffer[..read]).filter(|f| FRAME_SIZES.contains(&f.len())) {
            // Nobody reads yet, or not fast enough: dropped, as by a network card.
            // SAFETY: the pointer and length are those of a live slice.
            unsafe { libc::send(socket.as_raw_fd(), frame.as_ptr().cast(), frame.len(), libc::MSG_DONTWAIT) };
        }
    }
}

/// What friends send.
fn to_system(socket: &UnixDatagram, mut bpf: File, stop: &AtomicBool) {
    let mut frame = [0; 2048];
    while !stop.load(Ordering::Relaxed) {
        match socket.recv(&mut frame) {
            Ok(n) if FRAME_SIZES.contains(&n) => {
                if let Err(e) = bpf.write(&frame[..n])
                    && e.raw_os_error() == Some(libc::ENXIO)
                {
                    return eprintln!("linmin-vpnd: the interface is gone");
                }
            }
            // The app is gone; its session ends with its connection.
            Ok(0) => std::thread::sleep(PATIENCE),
            Ok(_) => {}
            Err(e) if matches!(e.kind(), ErrorKind::Interrupted | ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
            Err(_) => std::thread::sleep(PATIENCE),
        }
    }
}

/// The default holds two frames. Best effort: the system may allow less.
fn enlarge(socket: &UnixDatagram) {
    let size: libc::c_int = 1 << 20;
    for option in [libc::SO_SNDBUF, libc::SO_RCVBUF] {
        // SAFETY: the pointer and length describe one live c_int.
        unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                option,
                (&raw const size).cast(),
                size_of_val(&size) as libc::socklen_t,
            )
        };
    }
}

/// A BPF device on `dev`, and how much every read has to ask for.
fn open_bpf(dev: &str) -> Result<(File, usize)> {
    let bpf = free_bpf()?;
    // Frames as they come, with the sender's address, and not our own writes.
    let mut size: libc::c_uint = 1 << 17;
    ioctl(&bpf, libc::BIOCSBLEN, &mut size).context("BIOCSBLEN")?;
    ioctl(&bpf, libc::BIOCIMMEDIATE, &mut 1).context("BIOCIMMEDIATE")?;
    // SAFETY: an ifreq is plain data.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (to, from) in request.ifr_name.iter_mut().zip(dev.bytes()) {
        *to = from as libc::c_char;
    }
    ioctl(&bpf, libc::BIOCSETIF, &mut request).context("BIOCSETIF")?;
    ioctl(&bpf, libc::BIOCSHDRCMPLT, &mut 1).context("BIOCSHDRCMPLT")?;
    ioctl(&bpf, BIOCSSEESENT, &mut 0).context("BIOCSSEESENT")?;
    ioctl(&bpf, libc::BIOCPROMISC as _, &mut 0).context("BIOCPROMISC")?;
    let mut timeout = libc::timeval { tv_sec: 0, tv_usec: PATIENCE.as_micros() as _ };
    ioctl(&bpf, libc::BIOCSRTIMEOUT, &mut timeout).context("BIOCSRTIMEOUT")?;
    ioctl(&bpf, libc::BIOCGBLEN, &mut size).context("BIOCGBLEN")?;
    Ok((bpf, size as usize))
}

fn free_bpf() -> Result<File> {
    // macOS makes the next one when the last is taken.
    for number in 0..256 {
        let path = format!("/dev/bpf{number}");
        match OpenOptions::new().read(true).write(true).open(&path) {
            Ok(file) => return Ok(file),
            Err(e) if e.raw_os_error() == Some(libc::EBUSY) => {}
            Err(e) => return Err(e).context(path),
        }
    }
    bail!("every BPF device is in use")
}

/// `argument` must be what `request` expects.
fn ioctl<T>(file: &File, request: libc::c_ulong, argument: &mut T) -> std::io::Result<()> {
    // SAFETY: the callers pair each request with its type; the pointer is live.
    match unsafe { libc::ioctl(file.as_raw_fd(), request, argument as *mut T) } {
        -1 => Err(std::io::Error::last_os_error()),
        _ => Ok(()),
    }
}

pub fn add_v4(ip: Ipv4Addr) -> Result<()> {
    if ip.octets()[0] != 26 || ip.is_broadcast() {
        bail!("{ip} is not a Radmin address");
    }
    run("ifconfig", &[DEV, "inet", &ip.to_string(), "netmask", "255.0.0.0", "broadcast", "26.255.255.255"])?;
    let _ = run("route", &["-n", "delete", "-host", DISCOVERY_GROUP]);
    run("route", &["-n", "add", "-host", DISCOVERY_GROUP, "-interface", DEV])
}

pub fn add_v6(ip: Ipv6Addr) -> Result<()> {
    if !(ip.is_unique_local() || ip.is_unicast_link_local()) {
        bail!("{ip} is not a private address");
    }
    run("ifconfig", &[DEV, "inet6", &ip.to_string(), "prefixlen", "128", "alias"])
}

pub fn set_mtu(mtu: u32) -> Result<()> {
    if !(576..=1500).contains(&mtu) {
        bail!("the MTU must be between 576 and 1500");
    }
    run("ifconfig", &[DEV, "mtu", &mtu.to_string()])
}

/// Takes the route to the peers back from another VPN.
pub fn route() -> Result<()> {
    let _ = run("route", &["-n", "delete", "-net", NETWORK]);
    run("route", &["-n", "add", "-net", NETWORK, "-interface", DEV])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The one test that touches the system. CI runs it on a Mac of its own.
    #[test]
    #[ignore = "needs root, and changes the network"]
    fn frames_cross_in_both_directions() {
        use std::net::UdpSocket;
        use std::time::Instant;

        let (interface, fd) = Interface::open([2, 26, 26, 0, 0, 1]).unwrap();
        add_v4([26, 0, 0, 1].into()).unwrap();
        add_v6("fdfd::1a00:1".parse().unwrap()).unwrap();
        set_mtu(1400).unwrap();
        let friend = [2, 26, 26, 0, 0, 2];
        let app = UnixDatagram::from(fd);
        app.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let udp = UdpSocket::bind("26.0.0.1:0").unwrap();
        udp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        udp.send_to(b"hello", "26.0.0.2:7000").unwrap();

        let (mut asked, mut heard) = (false, false);
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut buffer = [0; 2048];
        while !heard {
            assert!(Instant::now() < deadline, "asked for the friend's address: {asked}");
            let Ok(n) = app.recv(&mut buffer) else { continue };
            let frame = &buffer[..n];
            // Who has 26.0.0.2? The friend answers.
            if frame[12..14] == [8, 6] && frame[20..22] == [0, 1] && frame[38..42] == [26, 0, 0, 2] {
                asked = true;
                let mut answer = frame[..42].to_vec();
                answer[..6].copy_from_slice(&frame[6..12]);
                answer[6..12].copy_from_slice(&friend);
                answer[21] = 2;
                answer[22..28].copy_from_slice(&friend);
                answer[28..32].copy_from_slice(&[26, 0, 0, 2]);
                answer[32..42].copy_from_slice(&frame[22..32]);
                answer.resize(60, 0);
                app.send(&answer).unwrap();
            }
            // The greeting itself, sent back with the addresses swapped. UDP over
            // IPv4 may leave its checksum out.
            if frame[12..14] == [8, 0] && frame[23] == 17 && frame.windows(5).any(|w| w == b"hello") {
                assert_eq!(frame[..6], friend);
                let mut answer = frame.to_vec();
                answer[..6].copy_from_slice(&frame[6..12]);
                answer[6..12].copy_from_slice(&frame[..6]);
                answer[26..30].copy_from_slice(&frame[30..34]);
                answer[30..34].copy_from_slice(&frame[26..30]);
                answer[34..36].copy_from_slice(&frame[36..38]);
                answer[36..38].copy_from_slice(&frame[34..36]);
                answer[40..42].fill(0);
                app.send(&answer).unwrap();
                heard = true;
            }
        }
        let (n, from) = udp.recv_from(&mut buffer).unwrap();
        assert_eq!((&buffer[..n], from.to_string().as_str()), (&b"hello"[..], "26.0.0.2:7000"));

        let mut filter = crate::macos::filter::Filter::default();
        filter.block(&[7001], &[[26, 0, 0, 3].into()]).unwrap();
        filter.block(&[], &[]).unwrap();
        route().unwrap();
        drop(interface);
        assert!(run("ifconfig", &[DEV]).is_err(), "the interface is still there");
    }
}
