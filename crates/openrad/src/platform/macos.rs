//! Experimental macOS data plane. macOS has no TAP device: a privileged service
//! owns a pair of `feth` interfaces and relays their Ethernet frames over a Unix
//! datagram socket, one frame per datagram. This side only ever sees that socket.
use crate::session::readable;
use anyhow::{bail, ensure, Result};
use std::{
    fs::File,
    io::{ErrorKind, Read, Write},
    net::Ipv4Addr,
    os::fd::AsRawFd,
};
pub const NAME: &str = "feth2600";

pub struct Tap {
    file: File,
    read_buffer: Vec<u8>,
}
impl Tap {
    pub fn create(_: Ipv4Addr, _: &[Ipv4Addr]) -> Result<Self> {
        bail!("on macOS the interface comes from the frontend's own service")
    }
    pub fn create_with_helper(_: Ipv4Addr, _: &[Ipv4Addr], _: &std::path::Path) -> Result<Self> {
        bail!("on macOS the interface comes from the frontend's own service")
    }
    pub fn create_lan_with_helper(_: Ipv4Addr, _: &std::path::Path) -> Result<Self> {
        bail!("on macOS the interface comes from the frontend's own service")
    }
    /// Adopt the frame socket a frontend received from its privileged service.
    pub fn from_descriptor_named(file: File, _: &str) -> Result<Self> {
        verify_descriptor(&file)?;
        Ok(Self {
            file,
            read_buffer: vec![0; 65536],
        })
    }
    pub fn ready(&self, timeout: i32) -> Result<bool> {
        readable(self.file.as_raw_fd(), timeout)
    }
    pub(crate) fn poll_fd(&self) -> Option<i32> {
        Some(self.file.as_raw_fd())
    }
    pub fn receive(&mut self) -> Result<Vec<u8>> {
        let n = self.file.read(&mut self.read_buffer)?;
        ensure!(n > 0, "the interface service closed the interface");
        Ok(self.read_buffer[..n].to_vec())
    }
    pub fn send(&mut self, b: &[u8]) -> Result<()> {
        ensure!(
            (14..=crate::tunnel::MAX_FRAME).contains(&b.len()),
            "TAP Ethernet frame exceeds configured MTU"
        );
        match self.file.write(b) {
            Ok(n) => ensure!(n == b.len(), "short TAP packet write"),
            // A full queue drops the frame, as a network card would.
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => {}
            Err(e) => return Err(e.into()),
        }
        Ok(())
    }
}

/// Only a Unix datagram socket, made nonblocking: the engine reads without polling.
fn verify_descriptor(file: &File) -> Result<()> {
    let fd = file.as_raw_fd();
    let mut kind: libc::c_int = 0;
    let mut size = std::mem::size_of_val(&kind) as libc::socklen_t;
    // SAFETY: the pointers describe one live c_int and its length.
    let known = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&raw mut kind).cast(),
            &mut size,
        )
    };
    ensure!(
        known == 0 && kind == libc::SOCK_DGRAM,
        "received descriptor is not the interface's frame socket"
    );
    // SAFETY: F_GETFL/F_SETFL take no pointers and the descriptor is owned by `file`.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    ensure!(
        flags >= 0 && unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } >= 0,
        "frame socket cannot be made nonblocking: {}",
        std::io::Error::last_os_error()
    );
    Ok(())
}

pub fn helper(_: Ipv4Addr, _: u32, _: &[Ipv4Addr]) -> Result<()> {
    bail!("The TAP helper is Linux only")
}
pub fn helper_with_lan(_: Ipv4Addr, _: u32, _: &[Ipv4Addr], _: bool) -> Result<()> {
    bail!("The TAP helper is Linux only")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::{fd::OwnedFd, unix::net::UnixDatagram};

    #[test]
    fn frames_pass_whole_and_a_full_queue_drops_them() {
        let (ours, theirs) = UnixDatagram::pair().unwrap();
        let mut tap = Tap::from_descriptor_named(OwnedFd::from(ours).into(), NAME).unwrap();
        assert!(!tap.ready(0).unwrap());
        theirs.send(&[7; 60]).unwrap();
        theirs.send(&[8; 1514]).unwrap();
        assert!(tap.ready(1000).unwrap());
        assert_eq!(tap.receive().unwrap(), [7; 60]);
        assert_eq!(tap.receive().unwrap(), [8; 1514]);
        for _ in 0..10_000 {
            tap.send(&[9; 1514]).unwrap();
        }
        let mut frame = [0; 2048];
        assert_eq!(theirs.recv(&mut frame).unwrap(), 1514);
    }

    #[test]
    fn other_descriptors_are_refused() {
        let file = File::open("/dev/null").unwrap();
        assert!(Tap::from_descriptor_named(file, NAME).is_err());
        let (stream, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
        assert!(Tap::from_descriptor_named(OwnedFd::from(stream).into(), NAME).is_err());
    }
}
