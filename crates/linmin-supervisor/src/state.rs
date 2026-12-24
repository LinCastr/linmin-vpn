//! Service -> GUI state: networks and their member nodes, built from events.
//!
//! The service sends a full-state event (type 34) after connect, then what
//! changes. This module turns those event bodies into a flat, UI-ready model.
//!
//! Parsing is structural rather than position-based: any container carrying a
//! network GUID + name is read as a network, and any container carrying a node
//! id and a name as a node.

use std::collections::HashMap;
use std::net::Ipv4Addr;

use linmin_ipc as ipc;

use crate::proto::{Attr, Value};

// Event types (attribute 0301). Separate number space from command codes.
pub mod event {
    pub const CONNECT_PROGRESS: u32 = 5;
    pub const NETWORKS_ACQUIRED: u32 = 6;
    pub const NETWORKS_CHANGED: u32 = 7;
    pub const NODE_CONNECTED: u32 = 8;
    pub const NODE_DISCONNECTED: u32 = 9;
    pub const NODE_CHANNEL_CHANGED: u32 = 23;
    pub const NODE_CONNECTION_REPLACED: u32 = 27;
    pub const LATENCY_TICK: u32 = 28;
    pub const FULL_STATE: u32 = 34;
}

/// The records inside [`tag::CHANGES`].
mod change {
    pub const ROLE: u16 = 0x1318;
    pub const NODE_REMOVED: u16 = 0x131d;
    pub const NODE_ADDED: u16 = 0x131e;
    pub const ALIAS: u16 = 0x132d;
    pub const NETWORK_DELETED: u16 = 0x132e;
    pub const ADDRESS: u16 = 0x1342;
    pub const ONLINE: u16 = 0x1366;
}

// Attribute tags read from events. Tag meanings and nesting were confirmed
// against a live event-34 capture; see `docs/PROTOCOL.md`.
mod tag {
    pub const EVENT: u16 = 0x0301;
    pub const NODE_ID: u16 = 0x01e1;
    pub const ALIAS: u16 = 0x0304; // node/computer name
    pub const ADDR: u16 = 0x0305; // first occurrence is IPv4 (u32); IPv6 repeats the tag
    pub const NET_NAME: u16 = 0x0306;
    pub const NET_PROP_A: u16 = 0x0308; // allow connect without password
    pub const NET_GUID: u16 = 0x0309;
    pub const ROLE: u16 = 0x030a; // 0 applicant, 1 member, 2 administrator
    pub const POWER: u16 = 0x0311; // self power bool
    pub const CONNECT_STATE: u16 = 0x0312;
    pub const NET_PROP_C: u16 = 0x0323; // block joining for new members
    pub const VERSION: u16 = 0x01ed; // "2.1.1"
    pub const NODE_FLAGS: u16 = 0x03a0; // bit 0: online, as Radmin's servers see it
    pub const LATENCY: u16 = 0x034d;
    pub const NET_FLAGS: u16 = 0x03a3; // see `net_flag`
    pub const CHAT: u16 = 0x0381;
    pub const CHANGES: u16 = 0x131f;
    pub const CHANNEL: u16 = 0x1266; // present when a peer has an active connection
    pub const MEMBER_REF: u16 = 0x1324; // network membership entry (node id + kind only)
}

/// Bits of `03a3`. A service that does not send it sends `0308` and `0323`.
mod net_flag {
    pub const ALLOW_WITHOUT_PASSWORD: u32 = 1;
    pub const BLOCK_NEW_MEMBERS: u32 = 2;
    pub const DISABLED: u32 = 0x10;
    pub const NO_CHAT: u32 = 0x20;
}

/// A single peer in a network. Identity comes from the network's membership
/// list; the rest is merged in from the node-detail records.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Node {
    pub id: u64,
    pub alias: String,
    pub ipv4: Option<Ipv4Addr>,
    /// Radmin's servers say it is there.
    pub reachable: bool,
    /// This machine has a tunnel to it.
    pub connected: bool,
    /// What the service measured (event 28). The channel record has a number too
    /// (`01f1`), but that is 75 for everyone, near or far.
    pub rtt_ms: Option<u32>,
    pub version: Option<String>,
    /// Role in the network this node is listed under (see [`role`]).
    pub role: Option<u32>,
}

/// Network roles carried by tag `0x030a`, matching the original GUI's labels.
pub mod role {
    pub const APPLICANT: u32 = 0; // asked to join, waiting for an admin's approval
    pub const MEMBER: u32 = 1;
    pub const ADMIN: u32 = 2;
}

impl Node {
    /// Either sign will do: the servers may take a while to notice a change.
    pub fn online(&self) -> bool {
        self.reachable || self.connected
    }

    fn to_ipc(&self) -> ipc::Node {
        ipc::Node {
            id: self.id,
            alias: self.alias.clone(),
            ip: self.ipv4,
            online: self.online(),
            rtt_ms: self.rtt_ms,
            channel: None,
            applicant: self.is_applicant(),
            admin: self.role == Some(role::ADMIN),
            unread: 0,
        }
    }

    /// True when the node asked to join and still waits for approval.
    pub fn is_applicant(&self) -> bool {
        self.role == Some(role::APPLICANT)
    }
}

impl Network {
    /// Whether this machine may delete the network. Unknown role: allow, the
    /// service has the final word.
    pub fn can_delete(&self) -> bool {
        self.self_role.map_or(true, |r| r == role::ADMIN)
    }

    pub fn to_ipc(&self) -> ipc::Network {
        ipc::Network {
            id: ipc::NetworkId(self.guid),
            name: self.name.clone(),
            allow_without_password: self.allow_without_password,
            block_new_members: self.block_new_members,
            props_known: self.has_prop_a || self.has_prop_c,
            can_delete: self.can_delete(),
            last_admin: self.is_last_admin(),
            admin: self.self_role == Some(role::ADMIN),
            disabled: self.disabled,
            chat: self.chat.is_some(),
            unread: 0,
            nodes: self.nodes.iter().map(Node::to_ipc).collect(),
        }
    }

    /// The service refuses to let the last administrator leave; it has to
    /// delete the network instead.
    pub fn is_last_admin(&self) -> bool {
        self.self_role == Some(role::ADMIN)
            && !self.nodes.iter().any(|n| n.id != self.self_id && n.role == Some(role::ADMIN))
    }
}

/// A network (room) and the peers currently in it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Network {
    pub guid: [u8; 16],
    pub name: String,
    pub allow_without_password: bool,
    pub block_new_members: bool,
    pub nodes: Vec<Node>,
    pub has_prop_a: bool,
    pub has_prop_c: bool,
    /// This machine's own role in the network.
    pub self_role: Option<u32>,
    pub self_id: u64,
    /// This machine stays a member, but has no connection to the others.
    pub disabled: bool,
    /// Its chat, unless it has none.
    pub chat: Option<u64>,
}

/// The whole picture the UI draws.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct State {
    pub networks: Vec<Network>,
    /// This machine's own alias, from the self node.
    pub self_alias: String,
    pub self_id: u64,
    /// Self power flag from the full-state event, if seen.
    pub power: Option<bool>,
    /// Latest connect-progress state code (event 5 or the self node), if any.
    pub connect_state: Option<u32>,
    /// Something changed in a way only a new full state shows for sure.
    pub stale: bool,
}

impl State {
    /// Applies one decoded event body, mutating the model. Unknown event types
    /// are ignored. Returns true if anything changed.
    pub fn apply(&mut self, attrs: &[Attr]) -> bool {
        let Some(ev) = find_u32(attrs, tag::EVENT) else {
            return false;
        };
        match ev {
            event::FULL_STATE => {
                let mut next = parse_full_state(attrs);
                next.keep_latencies(self);
                let changed = next != *self;
                *self = next;
                changed
            }
            event::NETWORKS_ACQUIRED | event::NETWORKS_CHANGED => {
                self.stale |= ev == event::NETWORKS_ACQUIRED;
                self.apply_changes(attrs)
            }
            event::NODE_CONNECTED | event::NODE_CHANNEL_CHANGED | event::NODE_CONNECTION_REPLACED => {
                // The first of them may bring the network's news along.
                let changed = self.apply_changes(attrs);
                let Some(id) = find_u64(attrs, tag::NODE_ID) else { return changed };
                self.on_node(id, |n| n.connected = true) | changed
            }
            event::NODE_DISCONNECTED => {
                let Some(id) = find_u64(attrs, tag::NODE_ID) else { return false };
                self.on_node(id, |n| {
                    n.connected = false;
                    n.rtt_ms = None;
                })
            }
            event::LATENCY_TICK => {
                let (Some(id), Some(ms)) =
                    (find_u64(attrs, tag::NODE_ID), find_u32(attrs, tag::LATENCY))
                else {
                    return false;
                };
                self.on_node(id, |n| {
                    n.connected |= ms > 0;
                    n.rtt_ms = Some(ms).filter(|ms| *ms > 0);
                })
            }
            event::CONNECT_PROGRESS => {
                let s = find_u32(attrs, tag::CONNECT_STATE);
                let changed = s != self.connect_state;
                self.connect_state = s;
                changed
            }
            _ => false,
        }
    }

    /// Changes a node in every network it is in. Returns whether that did anything.
    fn on_node(&mut self, id: u64, change: impl Fn(&mut Node)) -> bool {
        let (mut known, mut changed) = (id == self.self_id, false);
        for node in self.networks.iter_mut().flat_map(|n| &mut n.nodes).filter(|n| n.id == id) {
            let before = node.clone();
            change(node);
            known = true;
            changed |= *node != before;
        }
        self.stale |= !known;
        changed
    }

    fn known_nodes(&self) -> HashMap<u64, Node> {
        self.networks.iter().flat_map(|n| &n.nodes).map(|n| (n.id, n.clone())).collect()
    }

    /// The full state comes without latencies; they follow seconds later.
    pub fn keep_latencies(&mut self, old: &State) {
        let known = old.known_nodes();
        for node in self.networks.iter_mut().flat_map(|n| &mut n.nodes) {
            if node.connected && node.rtt_ms.is_none() {
                node.rtt_ms = known.get(&node.id).and_then(|n| n.rtt_ms);
            }
        }
    }

    /// Applies networks and change records, wherever they are in the event.
    fn apply_changes(&mut self, attrs: &[Attr]) -> bool {
        let mut details = HashMap::new();
        collect_node_details(attrs, &mut details);
        for (id, node) in self.known_nodes() {
            let rtt = node.rtt_ms;
            let detail = details.entry(id).or_insert(node);
            detail.rtt_ms = rtt.filter(|_| detail.connected);
        }
        let mut incoming = Vec::new();
        collect_networks(attrs, &details, self.self_id, &mut incoming);
        let mut changed = false;
        for n in incoming {
            changed |= self.upsert_network(n);
        }
        for a in attrs.iter().filter(|a| a.tag == tag::CHANGES) {
            let Value::Container(records) = &a.value else { continue };
            for record in records {
                if let Value::Container(fields) = &record.value {
                    changed |= self.apply_change(record.tag, fields);
                }
            }
        }
        changed
    }

    fn apply_change(&mut self, kind: u16, fields: &[Attr]) -> bool {
        // What only touches a node is all there is to it.
        let node = find_u64(fields, tag::NODE_ID).unwrap_or_default();
        match kind {
            change::ONLINE => {
                let online = is_online(fields);
                return self.on_node(node, |n| n.reachable = online);
            }
            change::ALIAS => {
                let Some(alias) = find_str(fields, tag::ALIAS) else { return false };
                if node == self.self_id {
                    self.self_alias = alias.clone();
                }
                return self.on_node(node, |n| n.alias = alias.clone());
            }
            change::ADDRESS => {
                let ip = ipv4(fields);
                return self.on_node(node, |n| n.ipv4 = ip.or(n.ipv4));
            }
            _ => {}
        }
        // Who is in which network: show it now, and let the full state confirm it.
        self.stale = true;
        let Some(Value::Guid(guid)) = value_of(fields, tag::NET_GUID) else { return false };
        let itself = kind == change::NODE_REMOVED && node == self.self_id;
        if kind == change::NETWORK_DELETED || itself {
            let before = self.networks.len();
            self.networks.retain(|n| n.guid != *guid);
            return self.networks.len() != before;
        }
        let known = self.known_nodes().remove(&node);
        let self_id = self.self_id;
        let Some(net) = self.networks.iter_mut().find(|n| n.guid == *guid) else { return false };
        let at = net.nodes.iter().position(|n| n.id == node);
        match (kind, at) {
            (change::NODE_REMOVED, Some(i)) => {
                net.nodes.remove(i);
            }
            (change::NODE_ADDED, None) if node != 0 => {
                let mut new = known.unwrap_or_else(|| parse_node_detail(fields));
                new.role = find_u32(fields, tag::ROLE);
                net.nodes.push(new);
            }
            (change::ROLE, _) => {
                let Some(role) = find_u32(fields, tag::ROLE) else { return false };
                if node == self_id {
                    net.self_role = Some(role);
                }
                if let Some(i) = at {
                    net.nodes[i].role = Some(role);
                }
            }
            // A network record (`1329`) went in with the networks.
            _ => return false,
        }
        true
    }

    /// Inserts a network or replaces the one with the same GUID. What the new
    /// record leaves out stays as it was.
    fn upsert_network(&mut self, mut net: Network) -> bool {
        self.stale = true;
        let Some(slot) = self.networks.iter_mut().find(|n| n.guid == net.guid) else {
            self.networks.push(net);
            return true;
        };
        if net.nodes.is_empty() {
            net.nodes = slot.nodes.clone();
        }
        if !net.has_prop_a && slot.has_prop_a {
            net.allow_without_password = slot.allow_without_password;
            net.has_prop_a = true;
        }
        if !net.has_prop_c && slot.has_prop_c {
            net.block_new_members = slot.block_new_members;
            net.has_prop_c = true;
        }
        net.self_role = net.self_role.or(slot.self_role);
        net.chat = net.chat.or(slot.chat);
        let changed = *slot != net;
        *slot = net;
        changed
    }

    /// Shows a role right after the service accepted it.
    pub fn set_role(&mut self, net: [u8; 16], node: u64, role: u32) {
        let net = self.networks.iter_mut().find(|n| n.guid == net);
        if let Some(n) = net.and_then(|n| n.nodes.iter_mut().find(|x| x.id == node)) {
            n.role = Some(role);
        }
    }

    pub fn remove_node(&mut self, net: [u8; 16], node: u64) {
        if let Some(net) = self.networks.iter_mut().find(|n| n.guid == net) {
            net.nodes.retain(|n| n.id != node);
        }
    }

    pub fn set_disabled(&mut self, net: [u8; 16], disabled: bool) {
        if let Some(net) = self.networks.iter_mut().find(|n| n.guid == net) {
            net.disabled = disabled;
        }
    }

    /// Shows new properties right after they were sent.
    pub fn update_network_props(
        &mut self,
        guid: [u8; 16],
        allow_without_password: bool,
        block_new_members: bool,
    ) -> bool {
        if let Some(net) = self.networks.iter_mut().find(|n| n.guid == guid) {
            if net.allow_without_password == allow_without_password
                && net.block_new_members == block_new_members
                && net.has_prop_a
                && net.has_prop_c
            {
                return false;
            }
            net.allow_without_password = allow_without_password;
            net.block_new_members = block_new_members;
            net.has_prop_a = true;
            net.has_prop_c = true;
            return true;
        }
        false
    }
}

/// Builds the full state from an event-34 body.
///
/// The tree holds two separate views of nodes: detail records (a container with
/// both a node id and an alias, e.g. the self node `0x1320` and each peer
/// `0x1322`) and membership refs inside each network (`0x1324`, carrying only a
/// node id). Networks are matched by GUID + name. The function gathers a node
/// detail map, then fills each network's membership with those details.
fn parse_full_state(attrs: &[Attr]) -> State {
    let mut details = HashMap::new();
    collect_node_details(attrs, &mut details);

    // This machine is the one container carrying a power flag.
    let mut state = State::default();
    find_self(attrs, &mut state);
    collect_networks(attrs, &details, state.self_id, &mut state.networks);
    state
}

fn is_online(attrs: &[Attr]) -> bool {
    find_u32(attrs, tag::NODE_FLAGS).is_some_and(|flags| flags & 1 != 0)
}

/// The first `0305` is the IPv4 address; a later one repeats it as IPv6.
fn ipv4(attrs: &[Attr]) -> Option<Ipv4Addr> {
    match value_of(attrs, tag::ADDR) {
        Some(Value::U32(v)) => Some(Ipv4Addr::from(*v)),
        _ => None,
    }
}

/// Collects node-detail records: any container with both a node id and an alias.
fn collect_node_details(attrs: &[Attr], out: &mut HashMap<u64, Node>) {
    for a in attrs {
        let Value::Container(children) = &a.value else {
            continue;
        };
        if has_tag(children, tag::NODE_ID) && has_tag(children, tag::ALIAS) {
            let node = parse_node_detail(children);
            out.entry(node.id).or_insert(node);
        }
        // Keep descending: detail records nest further containers (channels).
        collect_node_details(children, out);
    }
}

fn parse_node_detail(children: &[Attr]) -> Node {
    let mut node = Node::default();
    if let Some(Value::U64(id)) = value_of(children, tag::NODE_ID) {
        node.id = *id;
    }
    node.alias = find_str(children, tag::ALIAS).unwrap_or_default();
    node.version = find_str(children, tag::VERSION);
    node.ipv4 = ipv4(children);
    node.reachable = is_online(children);
    node.connected = has_tag(children, tag::CHANNEL);
    node
}

/// Walks the tree and builds every network (container with GUID + name),
/// resolving each membership id against the node-detail map.
fn collect_networks(
    attrs: &[Attr],
    details: &HashMap<u64, Node>,
    self_id: u64,
    out: &mut Vec<Network>,
) {
    for a in attrs {
        let Value::Container(children) = &a.value else {
            continue;
        };
        if has_tag(children, tag::NET_GUID) && has_tag(children, tag::NET_NAME) {
            out.push(Network { self_id, ..parse_network(children, details) });
        } else {
            collect_networks(children, details, self_id, out);
        }
    }
}

fn parse_network(children: &[Attr], details: &HashMap<u64, Node>) -> Network {
    let mut net = Network::default();
    if let Some(Value::Guid(g)) = value_of(children, tag::NET_GUID) {
        net.guid = *g;
    }
    net.name = find_str(children, tag::NET_NAME).unwrap_or_default();
    // Radmin's window reads the loose flags only when this one is missing or 0.
    let flags = find_u32(children, tag::NET_FLAGS).filter(|flags| *flags != 0);
    let prop = |bit, loose| match flags {
        Some(flags) => Some(flags & bit != 0),
        None => find_bool(children, loose).or(has_tag(children, tag::NET_FLAGS).then_some(false)),
    };
    let allow = prop(net_flag::ALLOW_WITHOUT_PASSWORD, tag::NET_PROP_A);
    let block = prop(net_flag::BLOCK_NEW_MEMBERS, tag::NET_PROP_C);
    (net.has_prop_a, net.allow_without_password) = (allow.is_some(), allow.unwrap_or(false));
    (net.has_prop_c, net.block_new_members) = (block.is_some(), block.unwrap_or(false));
    let flags = flags.unwrap_or(0);
    net.disabled = flags & net_flag::DISABLED != 0;
    net.chat = find_u64(children, tag::CHAT).filter(|id| *id != 0 && flags & net_flag::NO_CHAT == 0);
    net.self_role = find_u32(children, tag::ROLE);
    for a in children {
        if a.tag != tag::MEMBER_REF {
            continue;
        }
        let Value::Container(ref_attrs) = &a.value else {
            continue;
        };
        if let Some(Value::U64(id)) = value_of(ref_attrs, tag::NODE_ID) {
            let mut node = details.get(id).cloned().unwrap_or(Node {
                id: *id,
                ..Node::default()
            });
            node.role = find_u32(ref_attrs, tag::ROLE);
            net.nodes.push(node);
        }
    }
    net
}

/// Finds the self node, the one container carrying a power flag, and reads its
/// id, alias, power and connect state.
fn find_self(attrs: &[Attr], out: &mut State) {
    for a in attrs {
        let Value::Container(children) = &a.value else {
            continue;
        };
        if has_tag(children, tag::POWER) {
            out.self_id = find_u64(children, tag::NODE_ID).unwrap_or_default();
            out.self_alias = find_str(children, tag::ALIAS).unwrap_or_default();
            if let Some(Value::Bool(b)) = value_of(children, tag::POWER) {
                out.power = Some(*b);
            }
            out.connect_state = find_u32(children, tag::CONNECT_STATE);
            return;
        }
        find_self(children, out);
    }
}

// -- small readers over a flat attribute list --------------------------------

fn value_of<'a>(attrs: &'a [Attr], tag: u16) -> Option<&'a Value> {
    attrs.iter().find(|a| a.tag == tag).map(|a| &a.value)
}

fn has_tag(attrs: &[Attr], tag: u16) -> bool {
    attrs.iter().any(|a| a.tag == tag)
}

fn find_u32(attrs: &[Attr], tag: u16) -> Option<u32> {
    match value_of(attrs, tag) {
        Some(Value::U32(v)) => Some(*v),
        _ => None,
    }
}

fn find_u64(attrs: &[Attr], tag: u16) -> Option<u64> {
    match value_of(attrs, tag) {
        Some(Value::U64(v)) => Some(*v),
        _ => None,
    }
}

fn find_str(attrs: &[Attr], tag: u16) -> Option<String> {
    match value_of(attrs, tag) {
        Some(Value::Str(s)) => Some(s.clone()),
        _ => None,
    }
}

fn find_bool(attrs: &[Attr], tag: u16) -> Option<bool> {
    match value_of(attrs, tag) {
        Some(Value::Bool(b)) => Some(*b),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Mirrors the real event-34 layout: a self node (0x1320) holding a networks
    // root (0x1321) with a peer detail record (0x1322) and a network (0x1323)
    // whose membership refs (0x1324) carry only node ids.
    fn full_state_event() -> Vec<Attr> {
        let peer_detail = Attr::container(
            0x1322,
            vec![
                Attr::new(tag::NODE_ID, Value::U64(10)),
                Attr::str(tag::ALIAS, "DESKTOP-EXAMPLE"),
                Attr::str(tag::VERSION, "2.1.1"),
                Attr::new(tag::ADDR, Value::U32(u32::from(Ipv4Addr::new(26, 1, 2, 3)))),
                Attr::u32(tag::NODE_FLAGS, 1),
                Attr::container(tag::CHANNEL, vec![Attr::u32(0x01f1, 75)]),
            ],
        );
        let network = Attr::container(
            0x1323,
            vec![
                Attr::guid(tag::NET_GUID, [0x33; 16]),
                Attr::u32(0x030a, 2),
                Attr::u32(tag::NET_FLAGS, net_flag::ALLOW_WITHOUT_PASSWORD),
                Attr::new(tag::CHAT, Value::U64(900)),
                Attr::str(tag::NET_NAME, "Friends"),
                member_ref(1),
                member_ref(10),
            ],
        );
        let networks_root = Attr::container(0x1321, vec![peer_detail, network]);
        let self_node = Attr::container(
            0x1320,
            vec![
                Attr::new(tag::NODE_ID, Value::U64(1)),
                Attr::str(tag::ALIAS, "ME - Linux"),
                Attr::bool(tag::POWER, true),
                Attr::u32(tag::CONNECT_STATE, 3),
                networks_root,
            ],
        );
        vec![Attr::u32(tag::EVENT, event::FULL_STATE), self_node]
    }

    fn member_ref(id: u64) -> Attr {
        Attr::container(
            tag::MEMBER_REF,
            vec![Attr::new(tag::NODE_ID, Value::U64(id)), Attr::u32(0x030a, 1)],
        )
    }

    #[test]
    fn parses_full_state() {
        let mut st = State::default();
        assert!(st.apply(&full_state_event()));
        assert_eq!(st.self_alias, "ME - Linux");
        assert_eq!(st.power, Some(true));
        assert_eq!(st.connect_state, Some(3));
        assert_eq!(st.networks.len(), 1);
        let net = &st.networks[0];
        assert_eq!(net.name, "Friends");
        assert!(!net.disabled);
        assert_eq!(net.chat, Some(900));
        assert_eq!(net.allow_without_password, true);
        assert_eq!(net.block_new_members, false);
        assert_eq!(net.nodes.len(), 2);
        // Self member: id only, no detail record under 0x1322.
        assert_eq!(net.nodes[0].id, 1);
        assert_eq!(net.nodes[0].alias, "ME - Linux");
        // Peer member: detail merged in from 0x1322.
        let peer = &net.nodes[1];
        assert_eq!(peer.id, 10);
        assert_eq!(peer.alias, "DESKTOP-EXAMPLE");
        assert_eq!(peer.ipv4, Some(Ipv4Addr::new(26, 1, 2, 3)));
        assert_eq!(peer.version.as_deref(), Some("2.1.1"));
        // The channel's 75 is the same for everyone, whatever the distance.
        assert_eq!(peer.rtt_ms, None);
        assert!(peer.online());
        assert_eq!(peer.role, Some(1));
        assert!(!peer.is_applicant());
        assert_eq!(net.self_role, Some(2));
        assert!(net.can_delete());
        assert!(net.is_last_admin());
    }

    #[test]
    fn member_role_zero_is_applicant() {
        let mut ev = full_state_event();
        // Turn the peer's membership ref (id 10) into an applicant.
        fn patch(attrs: &mut [Attr]) {
            for a in attrs {
                if let Value::Container(ch) = &mut a.value {
                    if a.tag == tag::MEMBER_REF
                        && matches!(value_of(ch, tag::NODE_ID), Some(Value::U64(10)))
                    {
                        ch.retain(|c| c.tag != tag::ROLE);
                        ch.push(Attr::u32(tag::ROLE, role::APPLICANT));
                    }
                    patch(ch);
                }
            }
        }
        patch(&mut ev);
        let mut st = State::default();
        st.apply(&ev);
        assert!(st.networks[0].nodes[1].is_applicant());
    }

    #[test]
    fn latency_tick_updates_rtt() {
        let mut st = State::default();
        st.apply(&full_state_event());
        let tick = vec![
            Attr::u32(tag::EVENT, event::LATENCY_TICK),
            Attr::new(tag::NODE_ID, Value::U64(10)),
            Attr::u32(tag::LATENCY, 120),
        ];
        assert!(st.apply(&tick));
        assert_eq!(st.networks[0].nodes[1].rtt_ms, Some(120));
        // Same value again is a no-op.
        assert!(!st.apply(&tick));
    }

    #[test]
    fn full_state_reapply_without_change_is_noop() {
        let mut st = State::default();
        assert!(st.apply(&full_state_event()));
        assert!(!st.apply(&full_state_event()));
    }

    fn two_networks() -> State {
        let mut st = State::default();
        st.apply(&full_state_event());
        let mut other = st.networks[0].clone();
        other.guid = [0x44; 16];
        st.networks.push(other);
        st.stale = false;
        st
    }

    fn about(ev: u32, node: u64) -> Vec<Attr> {
        vec![Attr::u32(tag::EVENT, ev), Attr::new(tag::NODE_ID, Value::U64(node))]
    }

    fn changes(records: Vec<Attr>) -> Vec<Attr> {
        vec![Attr::u32(tag::EVENT, event::NETWORKS_CHANGED), Attr::container(tag::CHANGES, records)]
    }

    #[test]
    fn a_friend_leaves_and_comes_back_in_every_network() {
        let mut st = two_networks();
        let online = |st: &State| st.networks.iter().map(|n| n.nodes[1].online()).collect::<Vec<_>>();
        // The tunnel breaks first; the servers notice later.
        assert!(st.apply(&about(event::NODE_DISCONNECTED, 10)));
        assert_eq!(st.networks[1].nodes[1].rtt_ms, None);
        assert_eq!(online(&st), [true, true]);
        let flags = |v| changes(vec![Attr::container(change::ONLINE, vec![Attr::new(tag::NODE_ID, Value::U64(10)), Attr::u32(tag::NODE_FLAGS, v)])]);
        // Other bits say other things.
        assert!(st.apply(&flags(0x0e)));
        assert_eq!(online(&st), [false, false]);
        let mut back = about(event::NODE_CHANNEL_CHANGED, 10);
        back.push(Attr::container(tag::CHANNEL, vec![Attr::u32(0x01f1, 40)]));
        assert!(st.apply(&back));
        assert_eq!(online(&st), [true, true]);
        assert!(st.networks[1].nodes[1].connected);
        assert!(!st.stale);
        // Somebody unknown: only a full state can tell who.
        st.apply(&about(event::NODE_CONNECTED, 77));
        assert!(st.stale);
    }

    #[test]
    fn members_come_and_go() {
        let guid = Attr::guid(tag::NET_GUID, [0x33; 16]);
        let id = |n| Attr::new(tag::NODE_ID, Value::U64(n));
        let mut st = two_networks();
        let added = vec![guid.clone(), id(11), Attr::str(tag::ALIAS, "NEW"), Attr::u32(tag::ROLE, role::APPLICANT)];
        assert!(st.apply(&changes(vec![Attr::container(change::NODE_ADDED, added)])));
        assert!(st.networks[0].nodes[2].is_applicant() && st.networks[0].nodes[2].alias == "NEW");
        let admin = vec![guid.clone(), id(11), id(1), Attr::u32(tag::ROLE, role::ADMIN)];
        assert!(st.apply(&changes(vec![Attr::container(change::ROLE, admin)])));
        assert!(!st.networks[0].is_last_admin());
        assert!(st.apply(&changes(vec![Attr::container(change::NODE_REMOVED, vec![guid.clone(), id(10), id(1)])])));
        assert_eq!(st.networks[0].nodes.iter().map(|n| n.id).collect::<Vec<_>>(), [1, 11]);
        assert_eq!(st.networks[1].nodes.len(), 2);
        assert!(st.stale);
        // Out goes this machine, and the network with it.
        assert!(st.apply(&changes(vec![Attr::container(change::NODE_REMOVED, vec![guid, id(1), id(11)])])));
        assert_eq!(st.networks.len(), 1);
    }

    #[test]
    fn only_a_measured_latency_counts_and_it_stays() {
        let mut st = State::default();
        st.apply(&full_state_event());
        let mut tick = about(event::LATENCY_TICK, 10);
        tick.push(Attr::u32(tag::LATENCY, 23));
        assert!(st.apply(&tick));
        // None of these measured anything, and all of them claim 75.
        assert!(!st.apply(&full_state_event()));
        let channel = Attr::container(tag::CHANNEL, vec![Attr::u32(0x01f1, 75)]);
        for ev in [event::NODE_CHANNEL_CHANGED, event::NODE_CONNECTION_REPLACED] {
            assert!(!st.apply(&[about(ev, 10), vec![channel.clone()]].concat()));
        }
        // The same records, this time as news about the network.
        let mut news = full_state_event();
        news[0] = Attr::u32(tag::EVENT, event::NETWORKS_CHANGED);
        st.apply(&news);
        assert_eq!(st.networks[0].nodes[1].rtt_ms, Some(23));
    }

    #[test]
    fn network_flags_win_over_the_loose_ones() {
        let read = |extra: Vec<Attr>| parse_network(&extra, &HashMap::new());
        let chat = Attr::new(tag::CHAT, Value::U64(5));
        let net = read(vec![Attr::u32(tag::NET_FLAGS, 0x32), Attr::bool(tag::NET_PROP_A, true), chat.clone()]);
        assert!(net.disabled && net.block_new_members && !net.allow_without_password && net.chat.is_none());
        let net = read(vec![Attr::u32(tag::NET_FLAGS, 0), Attr::bool(tag::NET_PROP_A, true), chat]);
        assert!(!net.disabled && net.allow_without_password && net.has_prop_c && net.chat == Some(5));
        assert!(!read(vec![]).has_prop_a);
    }

    #[test]
    fn networks_changed_delta_preserves_existing_nodes_and_props() {
        let mut st = State::default();
        assert!(st.apply(&full_state_event()));
        assert_eq!(st.networks[0].nodes.len(), 2);
        assert_eq!(st.networks[0].allow_without_password, true);

        // A network record without its members.
        let net_delta = Attr::container(
            0x1329,
            vec![
                Attr::guid(tag::NET_GUID, [0x33; 16]),
                Attr::str(tag::NET_NAME, "Renamed network"),
            ],
        );
        let delta_event = vec![
            Attr::u32(tag::EVENT, event::NETWORKS_CHANGED),
            Attr::container(0x131f, vec![net_delta]),
        ];

        assert!(st.apply(&delta_event));
        assert_eq!(st.networks[0].name, "Renamed network");
        assert_eq!(st.networks[0].nodes.len(), 2);
        assert_eq!(st.networks[0].allow_without_password, true);
    }
}
