//! What happens while nobody looks at the window, for a desktop notification:
//! who came online, who asks to join, and that the VPN stopped.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use linmin_ipc::{Fault, NetworkId, Phase, Snapshot};

use crate::{backend, tr};

/// After the VPN comes up everybody "comes online": that is no news.
const QUIET: Duration = Duration::from_secs(20);
/// Somebody whose connection drops now and then is not announced each time.
const AGAIN: Duration = Duration::from_secs(600);

#[derive(Debug, PartialEq)]
pub enum Item {
    Online(Vec<String>),
    /// The name of the person and of the network.
    AsksToJoin(String, String),
    Stopped(Fault),
}

impl Item {
    pub fn text(&self) -> String {
        match self {
            Item::Online(names) => match &names[..] {
                [name] => tr!(
                    "{name} is online",
                    "{name} está online",
                    "{name} está en línea",
                    "{name} в сети",
                    "{name} est en ligne",
                    "{name} ist online"
                ),
                [first, second] => tr!(
                    "{first} and {second} are online",
                    "{first} e {second} estão online",
                    "{first} y {second} están en línea",
                    "{first} и {second} в сети",
                    "{first} et {second} sont en ligne",
                    "{first} und {second} sind online"
                ),
                [first, rest @ ..] => {
                    let n = rest.len();
                    tr!(
                        "{first} and {n} others are online",
                        "{first} e mais {n} estão online",
                        "{first} y {n} más están en línea",
                        "{first} и ещё {n} в сети",
                        "{first} et {n} autres sont en ligne",
                        "{first} und {n} weitere sind online"
                    )
                }
                [] => String::new(),
            },
            Item::AsksToJoin(name, network) => {
                tr!(
                    "{name} asks to join {network}",
                    "{name} pede para entrar em {network}",
                    "{name} pide unirse a {network}",
                    "{name} просит принять в {network}",
                    "{name} demande à rejoindre {network}",
                    "{name} möchte {network} beitreten"
                )
            }
            Item::Stopped(fault) => {
                let why = backend::describe(fault);
                tr!(
                    "The VPN stopped. {why}",
                    "A VPN parou. {why}",
                    "La VPN se detuvo. {why}",
                    "VPN остановилась. {why}",
                    "Le VPN s'est arrêté. {why}",
                    "Das VPN wurde beendet. {why}"
                )
            }
        }
    }
}

#[derive(Default)]
pub struct News {
    /// When the VPN came up, while it is up.
    up: Option<Instant>,
    /// Who is online, and until when for the ones who were.
    seen: HashMap<u64, Instant>,
    asking: HashSet<(NetworkId, u64)>,
    was_running: bool,
}

impl News {
    /// What changed since the last look. Nobody cares when `blocked` people come.
    pub fn look(&mut self, snap: &Snapshot, blocked: &[Ipv4Addr], at: Instant) -> Vec<Item> {
        let mut items = Vec::new();
        let running = matches!(snap.phase, Phase::Starting(_) | Phase::On);
        if let Phase::Failed(fault) = &snap.phase
            && self.was_running
        {
            items.push(Item::Stopped(fault.clone()));
        }
        self.was_running = running;
        if snap.phase != Phase::On || snap.reconnecting {
            self.up = None;
            return items;
        }
        let quiet = at.duration_since(*self.up.get_or_insert(at)) < QUIET;
        // By id: who is in two networks is one person.
        let mut online = BTreeMap::new();
        for network in snap.networks.iter().flatten() {
            for node in &network.nodes {
                if node.applicant {
                    if self.asking.insert((network.id, node.id)) && network.admin {
                        items.push(Item::AsksToJoin(name(node), network.name.clone()));
                    }
                } else {
                    self.asking.remove(&(network.id, node.id));
                    let hidden = node.ip == snap.ip || node.ip.is_some_and(|ip| blocked.contains(&ip));
                    if node.online && !network.disabled && !hidden {
                        online.insert(node.id, name(node));
                    }
                }
            }
        }
        let new = |id: &u64| !quiet && self.seen.get(id).is_none_or(|last| at.duration_since(*last) > AGAIN);
        let names: Vec<_> = online.iter().filter(|(id, _)| new(id)).map(|(_, name)| name.clone()).collect();
        if !names.is_empty() {
            items.push(Item::Online(names));
        }
        self.seen.extend(online.into_keys().map(|id| (id, at)));
        items
    }
}

fn name(node: &linmin_ipc::Node) -> String {
    if node.alias.is_empty() { node.ip.map(|ip| ip.to_string()).unwrap_or_default() } else { node.alias.clone() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use linmin_ipc::{FaultCode, Network, Node};

    fn with(people: &[(u64, bool)]) -> Snapshot {
        let node = |&(id, online): &(u64, bool)| Node { id, alias: format!("P{id}"), online, ..Default::default() };
        let nodes: Vec<_> = people.iter().map(node).collect();
        // Everybody is in both.
        let network = |id| Network { id: NetworkId([id; 16]), name: "LAN".into(), admin: true, nodes: nodes.clone(), ..Default::default() };
        let ip = Some([26, 0, 0, 1].into());
        Snapshot { phase: Phase::On, ip, networks: Some(vec![network(1), network(2)]), ..Default::default() }
    }

    #[test]
    fn people_are_announced_once_and_not_at_the_start() {
        let (mut news, t) = (News::default(), Instant::now());
        let at = |s| t + Duration::from_secs(s);
        assert_eq!(news.look(&with(&[(2, true), (3, false)]), &[], at(0)), []);
        assert_eq!(news.look(&with(&[(2, true), (3, false), (4, false)]), &[], at(30)), []);
        let both = Item::Online(vec!["P3".into(), "P4".into()]);
        assert_eq!(news.look(&with(&[(2, true), (3, true), (4, true)]), &[], at(31)), [both]);
        // Gone for a moment, and for long.
        assert_eq!(news.look(&with(&[(2, true), (3, false), (4, true)]), &[], at(40)), []);
        assert_eq!(news.look(&with(&[(2, true), (3, true), (4, true)]), &[], at(50)), []);
        assert_eq!(news.look(&with(&[(2, true), (3, false), (4, true)]), &[], at(51)), []);
        assert_eq!(news.look(&with(&[(2, true), (3, true), (4, true)]), &[], at(900)).len(), 1);
    }

    #[test]
    fn joining_and_stopping_are_told_once() {
        let (mut news, t) = (News::default(), Instant::now());
        let mut snap = with(&[]);
        let asks = Node { id: 9, alias: "Ana".into(), applicant: true, online: true, ..Default::default() };
        snap.networks.as_mut().unwrap()[0].nodes.push(asks);
        assert_eq!(news.look(&snap, &[], t), [Item::AsksToJoin("Ana".into(), "LAN".into())]);
        assert_eq!(news.look(&snap, &[], t), []);
        let died = Fault::new(FaultCode::ServiceExited, "x");
        snap.phase = Phase::Failed(died.clone());
        assert_eq!(news.look(&snap, &[], t), [Item::Stopped(died)]);
        assert_eq!(news.look(&snap, &[], t), []);
        // Off when the app starts, or turned off: nothing to say.
        assert_eq!(News::default().look(&snap, &[], t), []);
    }
}
