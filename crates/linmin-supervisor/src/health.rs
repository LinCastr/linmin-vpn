//! The health check: what may keep a game from finding its players.

use std::net::IpAddr;

use linmin_ipc::{Extra, Finding, Health, Listener, Node, PeerHealth, Snapshot};

use crate::net::{self, Net};
use crate::ports;
use crate::probe::{self, Pinger};

/// Enough for any game, and not so many that it takes minutes.
const MAX_PEERS: usize = 16;

/// With the VPN off: what turning it on depends on.
pub fn check_off() -> Health {
    let service = Net::connect().and_then(|n| n.probe()).err();
    Health {
        findings: vec![
            Finding::VpnOff,
            Finding::NetworkService(service),
            Finding::Nat(probe::nat(probe::STUN_SERVERS, None)),
        ],
        peers: Vec::new(),
    }
}

/// What `linmin-vpnd` answers when nothing filters. Then the ports below 1024 are
/// open to peers too.
const NO_FIREWALL: &str = "no firewall";

pub fn check_on(snapshot: &Snapshot, answers: bool, router: Option<IpAddr>, blocked: &[u16]) -> Health {
    let peers = online_peers(snapshot);
    let mtu = net::mtu();
    std::thread::scope(|scope| {
        let nat = scope.spawn(|| probe::nat(probe::STUN_SERVERS, router));
        let running: Vec<_> =
            peers.iter().map(|&peer| scope.spawn(move || check_peer(peer, mtu))).collect();
        // Any address stands for the network when nobody is there.
        let targets = peers.iter().filter_map(|p| p.ip).chain([[26, 255, 255, 254].into()]);
        let elsewhere = snapshot.ip.and_then(|ours| {
            targets.filter_map(probe::source_towards).find(|&source| source != ours)
        });
        let programs = ports::programs(std::process::id());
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

fn check_peer(peer: &Node, mtu: u32) -> Option<PeerHealth> {
    let ip = peer.ip?;
    let mut pinger = Pinger::new(ip).ok();
    let ping = pinger.as_mut().and_then(Pinger::measure);
    let path_mtu = pinger.filter(|_| ping.is_some()).and_then(|mut p| p.path_mtu(mtu));
    Some(PeerHealth {
        alias: peer.alias.clone(),
        ip,
        channel: peer.channel,
        ping,
        rtt_ms: peer.rtt_ms,
        path_mtu,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use linmin_ipc::Network;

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
