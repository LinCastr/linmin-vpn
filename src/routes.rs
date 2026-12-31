//! Experimental IPv4 policy-routing preview. There is deliberately no executor.
//! All objects belong in a new, exclusively reserved table. A throw route
//! resumes the existing policy lookup, preserving the machine's uplink choice.
use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use anyhow::{Context, Result, ensure};
use linmin_ipc::{PeerState, Phase, Snapshot, valid_vpn_ip};
use serde::Serialize;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize)]
struct Prefix {
    network: Ipv4Addr,
    bits: u8,
}

impl Prefix {
    fn contains(self, ip: Ipv4Addr) -> bool {
        let mask = u32::MAX.checked_shl(32 - u32::from(self.bits)).unwrap_or(0);
        u32::from(ip) & mask == u32::from(self.network)
    }

    fn subnet(input: &str) -> Result<Self> {
        let (address, length) = input.split_once('/').context("expected an IPv4 CIDR")?;
        let bits = length.parse::<u8>()?;
        ensure!(
            (1..=32).contains(&bits) && length == bits.to_string(),
            "invalid prefix length"
        );
        let network: Ipv4Addr = address.parse()?;
        let range = Self { network, bits };
        ensure!(range.contains(network), "CIDR has host bits set");
        let minimum = match network.octets() {
            [10, ..] => 8,
            [172, 16..=31, ..] => 12,
            [192, 168, ..] => 16,
            _ => anyhow::bail!("only RFC 1918 subnets are supported"),
        };
        ensure!(bits >= minimum, "range extends outside private address space");
        Ok(range)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Object {
    Throw(Prefix),
    Via { destination: Prefix, peer: Ipv4Addr },
    LookupPrivateTable,
}

#[derive(Debug, Serialize)]
pub struct Plan {
    add_in_order: Vec<Object>,
    remove_in_order: Vec<Object>,
}

impl Plan {
    /// Only undo the prefix of exclusive additions that actually succeeded.
    fn rollback(added: &[Object]) -> Vec<Object> {
        added.iter().rev().cloned().collect()
    }

    #[cfg(feature = "desktop")]
    pub fn summary(&self) -> (String, String) {
        let mut via = Vec::new();
        let mut bypass = Vec::new();
        for object in &self.add_in_order {
            match object {
                Object::Throw(prefix) => bypass.push(format!("{}/{}", prefix.network, prefix.bits)),
                Object::Via { destination, .. } => {
                    via.push(format!("{}/{}", destination.network, destination.bits))
                }
                Object::LookupPrivateTable => {}
            }
        }
        (via.join(", "), bypass.join(", "))
    }
}

pub fn preview(snap: &Snapshot, peer: &str, destinations: &[&str]) -> Result<Plan> {
    ensure!(cfg!(target_os = "linux"), "Linux only");
    let peer = peer
        .parse::<Ipv4Addr>()
        .context("expected the gateway peer's VPN IPv4 address")?;
    ensure!(valid_vpn_ip(peer) && Some(peer) != snap.ip, "invalid gateway peer");
    ensure!(
        snap.phase == Phase::On && !snap.reconnecting && snap.interface_ready && snap.ip.is_some(),
        "connect first"
    );
    let connected = snap
        .networks
        .iter()
        .flatten()
        .filter(|n| !n.disabled)
        .flat_map(|n| &n.nodes)
        .any(|n| n.ip == Some(peer) && !n.applicant && n.state == Some(PeerState::Connected));
    ensure!(connected, "gateway must be a connected peer");

    let mut underlay = snap
        .underlay
        .clone()
        .context("incomplete control or peer endpoint inventory")?;
    ensure!(!underlay.is_empty(), "missing control endpoint");
    underlay.insert(
        *snap
            .server
            .as_ref()
            .context("unknown bootstrap endpoint")?
            .endpoint
            .ip(),
    );
    let mut add = vec![Object::Throw(Prefix {
        network: [26, 0, 0, 0].into(),
        bits: 8,
    })];
    for &ip in &underlay {
        ensure!(
            !matches!(ip.octets()[0], 0 | 26 | 224..=255),
            "invalid or recursive underlay endpoint"
        );
        add.push(Object::Throw(Prefix { network: ip, bits: 32 }));
    }

    ensure!(
        (1..=64).contains(&destinations.len()),
        "expected exit or 1–64 private subnets"
    );
    let mut ranges = BTreeSet::<Prefix>::new();
    if destinations == ["exit"] {
        // Leave loopback, link-local, multicast and reserved traffic alone.
        for (network, bits) in [
            ([0, 0, 0, 0], 8),
            ([127, 0, 0, 0], 8),
            ([169, 254, 0, 0], 16),
            ([224, 0, 0, 0], 3),
        ] {
            add.push(Object::Throw(Prefix {
                network: network.into(),
                bits,
            }));
        }
        ranges.insert(Prefix {
            network: Ipv4Addr::UNSPECIFIED,
            bits: 0,
        });
    } else {
        for value in destinations {
            let range = Prefix::subnet(value)?;
            ensure!(
                !ranges
                    .iter()
                    .any(|r| r.contains(range.network) || range.contains(r.network)),
                "overlapping subnets"
            );
            ensure!(
                range.bits != 32 || !underlay.contains(&range.network),
                "destination is an underlay endpoint"
            );
            ranges.insert(range);
        }
    }
    add.extend(ranges.into_iter().map(|destination| Object::Via { destination, peer }));
    // Activate only after all exceptions exist. Remove the rule first.
    add.push(Object::LookupPrivateTable);
    Ok(Plan {
        remove_in_order: Plan::rollback(&add),
        add_in_order: add,
    })
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use linmin_ipc::{Network, Node, Server};

    const PEER: &str = "26.0.0.2";

    fn live() -> Snapshot {
        Snapshot {
            phase: Phase::On,
            interface_ready: true,
            ip: Some([26, 0, 0, 1].into()),
            server: Some(Server {
                custom: true,
                endpoint: "192.0.2.1:17301".parse().unwrap(),
            }),
            underlay: Some([[192, 0, 2, 2].into(), [10, 0, 0, 10].into()].into()),
            networks: Some(vec![Network {
                nodes: vec![Node {
                    ip: Some(PEER.parse().unwrap()),
                    state: Some(PeerState::Connected),
                    ..Default::default()
                }],
                ..Default::default()
            }]),
            ..Default::default()
        }
    }

    #[test]
    fn canonical_private_cidrs_only_and_explicit_exit() {
        for bad in [
            "",
            "10.1.2.3/24",
            "10.0.0.0/7",
            "10.0.0.0/08",
            "10.0.0.0/33",
            "0.0.0.0/0",
            "26.0.0.0/8",
            "172.32.0.0/16",
            "192.168.0.0/15",
            "::/0",
            "10.0.0.10/32",
        ] {
            assert!(preview(&live(), PEER, &[bad]).is_err(), "{bad}");
        }
        for pair in [
            ["10.0.0.0/8", "10.0.0.0/9"],
            ["10.0.0.0/9", "10.0.0.0/8"],
            ["exit", "10.0.0.0/8"],
            ["10.0.0.0/8", "10.0.0.0/8"],
        ] {
            assert!(preview(&live(), PEER, &pair).is_err());
        }
        assert!(preview(&live(), PEER, &[]).is_err());
        assert!(preview(&live(), PEER, &["172.16.0.0/12", "192.168.0.0/16", "10.0.0.0/8"]).is_ok());
    }

    #[test]
    fn exceptions_win_and_rollback_never_touches_foreign_routes() {
        for dest in ["exit", "10.0.0.0/8"] {
            let plan = preview(&live(), PEER, &[dest]).unwrap();
            for ip in ["192.0.2.1", "192.0.2.2", "10.0.0.10", PEER, "10.0.0.11"] {
                let best = plan
                    .add_in_order
                    .iter()
                    .filter_map(|item| {
                        let prefix = match item {
                            Object::Throw(prefix)
                            | Object::Via {
                                destination: prefix, ..
                            } => prefix,
                            Object::LookupPrivateTable => return None,
                        };
                        prefix.contains(ip.parse().unwrap()).then_some((prefix.bits, item))
                    })
                    .max_by_key(|(bits, _)| *bits)
                    .unwrap()
                    .1;
                assert_eq!(matches!(best, Object::Throw(_)), ip != "10.0.0.11");
            }
            assert_eq!(plan.remove_in_order[0], Object::LookupPrivateTable);
            for count in 0..=plan.add_in_order.len() {
                let mut added = plan.add_in_order[..count].to_vec();
                for remove in Plan::rollback(&added) {
                    assert_eq!(added.pop(), Some(remove));
                }
                assert!(added.is_empty());
            }
        }
    }

    #[test]
    fn no_plan_with_unknown_endpoints_or_unusable_peer() {
        let mut snap = live();
        for invalid in ["26.0.0.1", "26.0.0.3", "127.0.0.1"] {
            assert!(preview(&snap, invalid, &["exit"]).is_err());
        }
        snap.underlay = Some([[26, 0, 0, 9].into()].into());
        assert!(preview(&snap, PEER, &["exit"]).is_err());
        snap.underlay = None;
        assert!(preview(&snap, PEER, &["exit"]).is_err());
    }
}
