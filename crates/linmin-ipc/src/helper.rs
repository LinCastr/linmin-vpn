//! What the supervisor asks of `linmin-vpnd` on macOS, which has no D-Bus. One
//! connection is one session: when it closes, everything is put back. Linux
//! keeps its D-Bus interface; there this is only tested.

use std::io::{Error, ErrorKind, Result};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;

use serde::{Deserialize, Serialize};

use crate::Fault;

/// Made by launchd, which starts the service when somebody connects.
pub const HELPER_SOCKET: &str = "/var/run/io.github.lincastr.linmin-vpnd.sock";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "method", content = "params", rename_all = "snake_case")]
pub enum HelperRequest {
    /// Whether the service is there.
    Status,
    /// Creates the interface. The answer comes after a descriptor: the socket
    /// that carries its Ethernet frames, one per datagram.
    Open { mac: [u8; 6] },
    AddV4(Ipv4Addr),
    AddV6(Ipv6Addr),
    SetFirewall { open: bool },
    BlockPorts { ports: Vec<u16> },
    BlockPeers { peers: Vec<Ipv4Addr> },
    SetMtu { mtu: u32 },
    PrioritizeRoute { on: bool },
    Close,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "result", content = "data", rename_all = "snake_case")]
pub enum HelperReply {
    Done(String),
    Error(Fault),
}

/// One byte that carries the descriptor, or says that there is none.
pub fn send_descriptor(stream: &UnixStream, fd: Option<BorrowedFd<'_>>) -> Result<()> {
    let mut byte = [if fd.is_some() { b'F' } else { b'-' }];
    let mut part = libc::iovec { iov_base: byte.as_mut_ptr().cast(), iov_len: 1 };
    let mut control = [0usize; 8];
    let size = size_of::<RawFd>() as u32;
    // SAFETY: every pointer is to a live local, and `control` has room for one
    // descriptor record.
    let sent = unsafe {
        let mut message: libc::msghdr = std::mem::zeroed();
        message.msg_iov = &mut part;
        message.msg_iovlen = 1;
        if let Some(fd) = fd {
            message.msg_control = control.as_mut_ptr().cast();
            message.msg_controllen = libc::CMSG_SPACE(size) as _;
            let record = libc::CMSG_FIRSTHDR(&message);
            (*record).cmsg_level = libc::SOL_SOCKET;
            (*record).cmsg_type = libc::SCM_RIGHTS;
            (*record).cmsg_len = libc::CMSG_LEN(size) as _;
            libc::CMSG_DATA(record).cast::<RawFd>().write_unaligned(fd.as_raw_fd());
        }
        libc::sendmsg(stream.as_raw_fd(), &message, 0)
    };
    if sent == 1 { Ok(()) } else { Err(Error::last_os_error()) }
}

/// The other end of [`send_descriptor`].
pub fn receive_descriptor(stream: &UnixStream) -> Result<Option<OwnedFd>> {
    let mut byte = [0u8];
    let mut part = libc::iovec { iov_base: byte.as_mut_ptr().cast(), iov_len: 1 };
    let mut control = [0usize; 8];
    let mut received: Vec<OwnedFd> = Vec::new();
    // SAFETY: every pointer is to a live local. Each descriptor that arrives is
    // owned at once, so that all of them are closed whatever happens next.
    let (count, flags) = unsafe {
        let mut message: libc::msghdr = std::mem::zeroed();
        message.msg_iov = &mut part;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = size_of_val(&control) as _;
        let count = libc::recvmsg(stream.as_raw_fd(), &mut message, 0);
        if count < 0 {
            return Err(Error::last_os_error());
        }
        let mut record = libc::CMSG_FIRSTHDR(&message);
        while !record.is_null() {
            if (*record).cmsg_level == libc::SOL_SOCKET && (*record).cmsg_type == libc::SCM_RIGHTS {
                let bytes = ((*record).cmsg_len as usize).saturating_sub(libc::CMSG_LEN(0) as usize);
                for i in 0..bytes / size_of::<RawFd>() {
                    let fd = libc::CMSG_DATA(record).cast::<RawFd>().add(i).read_unaligned();
                    libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
                    received.push(OwnedFd::from_raw_fd(fd));
                }
            }
            record = libc::CMSG_NXTHDR(&message, record);
        }
        (count, message.msg_flags)
    };
    let whole = count == 1 && flags & libc::MSG_CTRUNC == 0;
    match (byte[0], received.len()) {
        (b'F', 1) if whole => Ok(received.pop()),
        (b'-', 0) if whole => Ok(None),
        _ => Err(Error::new(ErrorKind::InvalidData, "no descriptor from the network service")),
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixDatagram;

    use super::*;
    use crate::{FaultCode, read_message, write_message};

    #[test]
    fn a_descriptor_arrives_before_the_answer() {
        let (mut service, client) = UnixStream::pair().unwrap();
        let (frames, theirs) = UnixDatagram::pair().unwrap();
        send_descriptor(&service, Some(theirs.as_fd())).unwrap();
        drop(theirs);
        write_message(&mut service, &HelperReply::Done("x".into())).unwrap();
        let fd = receive_descriptor(&client).unwrap().unwrap();
        assert_eq!(read_message::<HelperReply>(&client).unwrap(), HelperReply::Done("x".into()));
        UnixDatagram::from(fd).send(&[7; 60]).unwrap();
        assert_eq!(frames.recv(&mut [0; 99]).unwrap(), 60);

        send_descriptor(&service, None).unwrap();
        let refused = HelperReply::Error(Fault::new(FaultCode::InterfaceBusy, "x"));
        write_message(&mut service, &refused).unwrap();
        assert!(receive_descriptor(&client).unwrap().is_none());
        assert_eq!(read_message::<HelperReply>(&client).unwrap(), refused);
        drop(service);
        assert!(receive_descriptor(&client).is_err());
    }

    #[test]
    fn requests_round_trip() {
        for request in [
            HelperRequest::Status,
            HelperRequest::Open { mac: [2, 26, 26, 1, 2, 3] },
            HelperRequest::AddV4([26, 1, 2, 3].into()),
            HelperRequest::AddV6(Ipv6Addr::LOCALHOST),
            HelperRequest::BlockPorts { ports: vec![] },
        ] {
            let mut line = Vec::new();
            write_message(&mut line, &request).unwrap();
            assert_eq!(read_message::<HelperRequest>(&line[..]).unwrap(), request);
        }
    }
}
