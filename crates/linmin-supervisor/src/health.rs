//! The health check: what may keep a game from finding its players.

use std::collections::HashMap;
use std::net::IpAddr;

use linmin_ipc::{Channel, Extra, Finding, Health, Listener, Node, Notice, PeerHealth, Snapshot};

use crate::host::prefix::Prefix;
use crate::net::{self, Net};
use crate::ports;
use crate::probe::{self, Pinger};
use crate::runtime;

/// Enough for any game, and not so many that it takes minutes.
const MAX_PEERS: usize = 16;

/// With the VPN off: what turning it on depends on.
pub fn check_off(snapshot: &Snapshot) -> Health {
    let service = Net::connect().and_then(|n| n.probe()).err();
    Health {
        findings: vec![
            Finding::VpnOff,
            Finding::Runtime(snapshot.runtime.clone()),
            Finding::NetworkService(service),
            isolation(snapshot),
            Finding::Nat(probe::nat(probe::STUN_SERVERS, None)),
        ],
        peers: Vec::new(),
    }
}

fn isolation(snapshot: &Snapshot) -> Finding {
    Finding::Isolation { active: !snapshot.notices.contains(&Notice::NoSandbox) }
}

/// What `linmin-vpnd` answers when nothing filters. Then the ports below 1024 are
/// open to peers too.
const NO_FIREWALL: &str = "no firewall";

pub fn check_on(snapshot: &Snapshot, answers: bool, router: Option<IpAddr>, blocked: &[u16]) -> Health {
    let peers = online_peers(snapshot);
    let mtu = net::mtu();
    let channels = channels(&Prefix(runtime::prefix()).log_text());
    std::thread::scope(|scope| {
        let nat = scope.spawn(|| probe::nat(probe::STUN_SERVERS, router));
        let running: Vec<_> =
            peers.iter().map(|&peer| scope.spawn(|| check_peer(peer, mtu, &channels))).collect();
        // Any address stands for the network when nobody is there.
        let targets = peers.iter().filter_map(|p| p.ip).chain([[26, 255, 255, 254].into()]);
        let elsewhere = snapshot.ip.and_then(|ours| {
            targets.filter_map(probe::source_towards).find(|&source| source != ours)
        });
        let programs = ports::programs(&runtime::prefix());
        // With the firewall closed there is no telling, short of asking root.
        let lowest = match &snapshot.firewall {
            Extra::Active(name) if name == NO_FIREWALL => Some(1),
            Extra::Active(_) => Some(1024),
            _ => None,
        };
        let within_reach: Vec<Listener> = programs
            .within_reach
            .into_iter()
            .filter(|l| lowest.is_some_and(|lowest| l.port >= lowest))
            .filter(|l| !matches!(snapshot.blocked, Extra::Active(_)) || !blocked.contains(&l.port))
            .collect();
        let mut findings = vec![];
        if !blocked.is_empty() {
            findings.push(Finding::Blocked(snapshot.blocked.clone()));
        }
        if !within_reach.is_empty() {
            findings.push(Finding::WithinReach(within_reach));
        }
        if !programs.out_of_reach.is_empty() {
            findings.push(Finding::OutOfReach(programs.out_of_reach));
        }
        Health {
            findings: [
                Finding::Interface { up: net::busy(), mtu },
                Finding::Address(snapshot.ip),
                Finding::RadminService { answers },
                isolation(snapshot),
                Finding::Route { elsewhere },
                Finding::Firewall(snapshot.firewall.clone()),
                Finding::PortMapping(snapshot.port_mapping.clone()),
                Finding::Nat(nat.join().expect("the NAT probe does not panic")),
            ]
            .into_iter()
            .chain(findings)
            .collect(),
            peers: running.into_iter().filter_map(|p| p.join().expect("the peer probe does not panic")).collect(),
        }
    })
}

/// Everyone who is online, once, whatever networks they share with us.
fn online_peers(snapshot: &Snapshot) -> Vec<&Node> {
    let mut peers: Vec<&Node> = snapshot
        .networks
        .iter()
        .flatten()
        .flat_map(|n| &n.nodes)
        .filter(|n| n.online && !n.applicant && n.ip.is_some() && n.ip != snapshot.ip)
        .collect();
    peers.sort_by_key(|n| n.id);
    peers.dedup_by_key(|n| n.id);
    peers.truncate(MAX_PEERS);
    peers
}

fn check_peer(peer: &Node, mtu: u32, channels: &HashMap<u64, Channel>) -> Option<PeerHealth> {
    let ip = peer.ip?;
    let mut pinger = Pinger::new(ip).ok();
    let ping = pinger.as_mut().and_then(Pinger::measure);
    let path_mtu = pinger.filter(|_| ping.is_some()).and_then(|mut p| p.path_mtu(mtu));
    Some(PeerHealth {
        alias: peer.alias.clone(),
        ip,
        channel: channels.get(&peer.id).copied(),
        ping,
        rtt_ms: peer.rtt_ms,
        path_mtu,
    })
}

/// How each peer, by node id, is connected, from the service's own log:
///
/// ```text
/// Connected to 123/'NAME' via TcpRelay/incoming
/// Channel to 123/'NAME' is replaced by UDP/outgoing
/// ```
fn channels(log: &str) -> HashMap<u64, Channel> {
    let mut found = HashMap::new();
    for line in log.lines() {
        // Names are the peers' to choose and may contain any of these words, so
        // the kind is read from the end and the id from before the name.
        let Some((before, after)) = line.split_once("/'") else { continue };
        let Some(id) = before.split_whitespace().next_back().and_then(|id| id.parse().ok()) else { continue };
        let Some((_, end)) = after.rsplit_once('\'') else { continue };
        let kind = end.strip_prefix(" via ").or_else(|| end.strip_prefix(" is replaced by "));
        match kind.and_then(|k| k.split('/').next()) {
            Some("TcpRelay") => found.insert(id, Channel::Relay),
            Some("TCP" | "UDP") => found.insert(id, Channel::Direct),
            _ if end.starts_with(" disconnected") => found.remove(&id),
            _ => None,
        };
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use linmin_ipc::Network;

    #[test]
    fn follows_each_peers_channel() {
        let log = "2026.01.01 10:00:00.000\tINFO\tConnected to 11/'ANA' via TcpRelay/incoming
2026.01.01 10:00:01.000\tINFO\tConnected to 12/'BOB' via TcpRelay/outgoing
2026.01.01 10:00:02.000\tINFO\tChannel to 11/'ANA' is replaced by UDP/incoming
2026.01.01 10:00:03.000\tINFO\tConnected to 13/'it's via TCP/x' via TcpRelay/incoming
2026.01.01 10:00:04.000\tINFO\tConnected to 14/'EVE' via TCP/outgoing
2026.01.01 10:00:05.000\tINFO\t14/'EVE' disconnected. Error: 0x2746
2026.01.01 10:00:06.000\tINFO\tConnected to server (16)";
        let expected = [(11, Channel::Direct), (12, Channel::Relay), (13, Channel::Relay)];
        assert_eq!(channels(log), expected.into_iter().collect());
    }

    #[test]
    fn peers_are_checked_once_and_never_ourselves() {
        let node = |id, last, online| Node { id, ip: Some([26, 0, 0, last].into()), online, ..Default::default() };
        let network = |nodes| Network { nodes, ..Default::default() };
        let snapshot = Snapshot {
            ip: Some([26, 0, 0, 1].into()),
            networks: Some(vec![
                network(vec![node(1, 1, true), node(2, 2, true), node(3, 3, false)]),
                network(vec![node(2, 2, true), node(4, 4, true)]),
            ]),
            ..Default::default()
        };
        let ids: Vec<u64> = online_peers(&snapshot).iter().map(|n| n.id).collect();
        assert_eq!(ids, [2, 4]);
    }
}
