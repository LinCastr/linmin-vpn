//! Framing: one JSON object per line, inside a version envelope.

use std::io::{BufRead, BufReader, Error, ErrorKind, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::{Fault, FaultCode, PROTOCOL_VERSION};

/// Longest line either side accepts, so a broken peer cannot exhaust memory.
pub const MAX_LINE: u64 = 4 << 20;

#[derive(Serialize)]
struct Out<'a, T> {
    v: u32,
    #[serde(flatten)]
    body: &'a T,
}

#[derive(Deserialize)]
struct Version {
    v: u32,
}

pub fn write_message<T: Serialize>(w: &mut impl Write, body: &T) -> std::io::Result<()> {
    let mut line = serde_json::to_vec(&Out { v: PROTOCOL_VERSION, body })?;
    line.push(b'\n');
    w.write_all(&line)?;
    w.flush()
}

/// Reads one message. The version is checked before the body is interpreted, so
/// a newer peer gets a clear answer rather than a parse error.
pub fn read_message<T: DeserializeOwned>(r: impl Read) -> Result<T, Fault> {
    let mut line = String::new();
    let io = |e: Error| match e.kind() {
        ErrorKind::WouldBlock | ErrorKind::TimedOut => {
            Fault::new(FaultCode::Timeout, "no answer in time")
        }
        _ => Fault::new(FaultCode::SupervisorUnavailable, format!("connection lost: {e}")),
    };
    BufReader::new(r.take(MAX_LINE)).read_line(&mut line).map_err(io)?;
    if !line.ends_with('\n') {
        return Err(Fault::new(FaultCode::BadRequest, "incomplete message"));
    }
    let bad = |e: serde_json::Error| Fault::new(FaultCode::BadRequest, format!("malformed message: {e}"));
    let Version { v } = serde_json::from_str(&line).map_err(bad)?;
    if v != PROTOCOL_VERSION {
        return Err(Fault::new(
            FaultCode::ProtocolMismatch,
            format!("the peer speaks protocol {v}, this side speaks {PROTOCOL_VERSION}"),
        ));
    }
    serde_json::from_str(&line).map_err(bad)
}

/// Who runs the other end of a socket.
#[cfg(target_os = "linux")]
pub fn peer_uid(stream: &UnixStream) -> Option<u32> {
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast(),
            &mut len,
        )
    };
    (rc == 0).then_some(cred.uid)
}

/// Who runs the other end of a socket.
#[cfg(not(target_os = "linux"))]
pub fn peer_uid(stream: &UnixStream) -> Option<u32> {
    let (mut uid, mut gid) = (0, 0);
    // SAFETY: both pointers are to live locals.
    let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) };
    (rc == 0).then_some(uid)
}

/// Whether the other end of a socket runs as this user. The socket lives in a 0700
/// directory; this also holds if that ever fails.
pub fn same_user(stream: &UnixStream) -> bool {
    peer_uid(stream) == Some(unsafe { libc::getuid() })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ChatWith, NetworkId, Phase, Request, Response, Snapshot};

    fn round_trip<T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug>(m: T) {
        let mut buf = Vec::new();
        write_message(&mut buf, &m).unwrap();
        assert_eq!(buf.iter().filter(|&&b| b == b'\n').count(), 1);
        assert_eq!(read_message::<T>(&buf[..]).unwrap(), m);
    }

    #[test]
    fn messages_round_trip() {
        round_trip(Request::Snapshot);
        round_trip(Request::RetryPeers);
        round_trip(Request::Reconnect);
        let ip = [192, 0, 2, 1].into();
        round_trip(Request::Block { ip, direction: crate::BlockDirection::Outgoing });
        round_trip(Request::Unblock { ip });
        round_trip(Request::BlockList);
        round_trip(Response::BlockList([(ip, crate::BlockDirection::Both)].into()));
        round_trip(Request::ApproveJoin { id: NetworkId([7; 16]), node: u64::MAX });
        round_trip(Request::JoinNetwork { name: "a\nb".into(), password: "\u{1f512}".into(), public: true });
        round_trip(Request::Chat { with: ChatWith::Network(NetworkId([7; 16])) });
        round_trip(Request::SendChat { with: ChatWith::Node(u64::MAX), text: "a\nb".into() });
        round_trip(Response::Done);
        round_trip(Response::Error(Fault::new(FaultCode::Service(1002), "refused")));
        round_trip(Response::Snapshot(Box::new(Snapshot {
            phase: Phase::Failed(Fault::new(FaultCode::ServiceExited, "x")),
            ..Default::default()
        })));
        round_trip(Response::Snapshot(Box::new(Snapshot {
            lan_broadcast: Some(crate::Extra::Failed(Fault::new(FaultCode::NetworkFailed, "copy failed"))),
            ..Default::default()
        })));
    }

    #[test]
    fn older_snapshots_have_unknown_lan_search_status() {
        let old = serde_json::json!({
            "phase": {"state": "off"}, "alias": "", "seen": [], "firewall": {"state": "off"}, "log": ""
        });
        let snapshot: Snapshot = serde_json::from_value(old).unwrap();
        assert_eq!(snapshot.lan_broadcast, None);
        assert_eq!(snapshot, Snapshot::default());
        let node: crate::Node = serde_json::from_value(serde_json::json!({
            "id": 1, "alias": "", "online": true, "applicant": false
        })).unwrap();
        assert!(node.online && node.state.is_none() && node.endpoint.is_none());
        assert_eq!(serde_json::from_str::<crate::Options>("{}").unwrap(), crate::Options::default());
    }

    #[test]
    fn another_version_is_refused_before_parsing() {
        let e = read_message::<Request>(&b"{\"v\":99,\"method\":\"from_the_future\"}\n"[..]).unwrap_err();
        assert_eq!(e.code, FaultCode::ProtocolMismatch);
    }

    #[test]
    fn truncated_and_malformed_input_is_an_error() {
        for bad in [&b""[..], b"{\"v\":1", b"nonsense\n", b"{\"v\":1,\"method\":\"nope\"}\n"] {
            assert_eq!(read_message::<Request>(bad).unwrap_err().code, FaultCode::BadRequest);
        }
    }
}
