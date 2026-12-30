//! Lets Radmin peers through the local firewall, for one session.
//!
//! What gets opened: pings, and TCP and UDP ports from 1024 up, only on
//! `radminvpn0` and only from 26.0.0.0/8. Games listen there; SSH, file sharing
//! and printing do not. Radmin's own port, which peers use to connect directly
//! instead of through a relay, can be opened on the interface that leads to the
//! internet. Nothing is saved, so a reboot or a firewall reload also
//! undoes it, and every rule carries a comment that says whose it is.
//!
//! A packet has to be accepted by every input chain on the machine, so each one
//! gets the rules. Chains that belong to iptables are changed with iptables,
//! because its tools refuse tables with rules they did not write.
//!
//! The ports the user wants closed to peers work the other way around: one chain
//! that drops a packet is enough, whatever the others say. So do the peers the user
//! wants nothing from. They get a table of our
//! own, so they also stay closed where there is no other firewall.

use std::net::{Ipv4Addr, Ipv6Addr};

use anyhow::{Context, Result, bail};
use serde_json::Value;

use crate::link::{DEV, NETWORK};
use crate::run::{exists, output, run};

const COMMENT: &str = "linmin-vpn";
const PORT_COMMENT: &str = "linmin-vpn-port";
const PORTS: &str = "1024-65535";
/// How long firewalld keeps a port open unless asked again. The supervisor asks
/// more often than this.
const PORT_LEASE: i32 = 3600;

/// One of Radmin's own ports.
#[derive(Debug, Clone, PartialEq)]
pub struct Port {
    protocol: &'static str,
    number: String,
}

impl Port {
    pub fn new(protocol: &str, number: u16) -> Result<Self> {
        let protocol = match protocol {
            "tcp" => "tcp",
            "udp" => "udp",
            _ => bail!("not a protocol: {protocol:?}"),
        };
        if number < 1024 {
            bail!("port {number} belongs to the system");
        }
        Ok(Self { protocol, number: number.to_string() })
    }
}

#[derive(Debug, Clone, PartialEq)]
struct Chain {
    family: String,
    table: String,
    name: String,
}

/// What `open` changed, for `close` and for the user.
pub struct Opened {
    pub backends: Vec<&'static str>,
    firewalld_zone: Option<String>,
    /// Zones and rules for Radmin's own ports in firewalld, which has no comments
    /// to find them by. After a crash they expire.
    leased: Vec<(String, String)>,
}

impl Opened {
    pub fn describe(&self) -> String {
        if self.backends.is_empty() { "no firewall".into() } else { self.backends.join(" + ") }
    }
}

pub fn open(bus: &zbus::blocking::Connection) -> Result<Opened> {
    close(bus)?;
    let result = try_open(bus);
    if result.is_err() {
        log_cleanup(close(bus));
    }
    result
}

fn try_open(bus: &zbus::blocking::Connection) -> Result<Opened> {
    let mut backends = Vec::new();
    let firewalld_zone = if firewalld::running(bus)? {
        // Its own chains must be changed through it.
        let zone = firewalld::open(bus)?;
        backends.push("firewalld");
        Some(zone)
    } else {
        None
    };
    if exists("iptables") && iptables::filters() {
        iptables::open()?;
        backends.push("iptables");
    }
    if exists("nft") {
        let chains = nft::input_chains()?;
        for chain in &chains {
            nft::open(chain)?;
        }
        if !chains.is_empty() {
            backends.push("nftables");
        }
    } else if backends.is_empty() && std::path::Path::new("/proc/net/nf_tables_names").exists() {
        bail!("this system filters with nftables, but the `nft` command is not installed");
    }
    Ok(Opened { backends, firewalld_zone, leased: Vec::new() })
}

/// Opens Radmin's own ports, in place of the ones from an earlier call. `opened`
/// says which firewalls that takes.
pub fn open_ports(bus: &zbus::blocking::Connection, opened: &mut Opened, ports: &[Port]) -> Result<()> {
    close_ports(bus, opened)?;
    if opened.backends.is_empty() || ports.is_empty() {
        return Ok(());
    }
    let dev = uplink(&std::fs::read_to_string("/proc/net/route")?).context("this machine has no default route")?;
    for port in ports {
        for backend in &opened.backends {
            match *backend {
                "firewalld" => opened.leased.push(firewalld::open_port(bus, &dev, port)?),
                "iptables" => iptables::open_port(&dev, port)?,
                _ => nft::input_chains()?.iter().try_for_each(|c| nft::open_port(c, &dev, port))?,
            }
        }
    }
    Ok(())
}

fn close_ports(bus: &zbus::blocking::Connection, opened: &mut Opened) -> Result<()> {
    let mut result = remove(PORT_COMMENT);
    opened.leased.retain(|(zone, rule)| match firewalld::remove(bus, zone, rule) {
        Ok(()) => false,
        Err(e) => {
            if result.is_ok() {
                result = Err(e);
            }
            true
        }
    });
    result
}

/// Keeps every peer away from these ports and these peers away from everything,
/// instead of the ones from an earlier call.
pub fn block(ports: &[u16], peers: &[Ipv4Addr]) -> Result<()> {
    if exists("nft") {
        return nft::block(ports, peers);
    }
    if exists("iptables") {
        return iptables::block(ports, peers);
    }
    if ports.is_empty() && peers.is_empty() {
        return Ok(());
    }
    bail!("neither `nft` nor `iptables` is installed")
}

/// The IPv6 address Radmin gives a peer: the IPv4 one, in a network of its own.
fn v6(peer: &Ipv4Addr) -> Ipv6Addr {
    let [a, b, c, d] = peer.octets().map(u16::from);
    Ipv6Addr::new(0xfdfd, 0, 0, 0, 0, 0, a << 8 | b, c << 8 | d)
}

fn list<T: ToString>(items: impl IntoIterator<Item = T>) -> String {
    items.into_iter().map(|i| i.to_string()).collect::<Vec<_>>().join(", ")
}

/// Undoes all that [`open`] and [`open_ports`] did for a session.
pub fn end(bus: &zbus::blocking::Connection, opened: &mut Opened) -> Result<()> {
    let ports = close_ports(bus, opened);
    let daemon = opened.firewalld_zone.as_deref().map_or(Ok(()), |zone| firewalld::close_zone(bus, zone));
    ports.and(daemon).and(close_local())
}

pub fn log_cleanup(result: Result<()>) {
    if let Err(e) = result {
        eprintln!("linmin-vpnd: {e:#}");
    }
}

/// The interface of the default route with the lowest metric.
fn uplink(routes: &str) -> Option<String> {
    routes
        .lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let default = *f.get(1)? == "00000000" && *f.get(7)? == "00000000" && f[0] != DEV;
            default.then_some((f[6].parse::<u32>().ok()?, f[0].to_string()))
        })
        .min()
        .map(|(_, dev)| dev)
}

/// Removes our rules wherever they are, including those of a crashed session.
pub fn close(bus: &zbus::blocking::Connection) -> Result<()> {
    let daemon = firewalld::running(bus).and_then(|running| {
        if running { firewalld::close(bus) } else { Ok(()) }
    });
    daemon.and(close_local())
}

/// The part of [`close`] that works without a bus.
pub fn close_local() -> Result<()> {
    remove(COMMENT).and(remove(PORT_COMMENT))
}

/// Lets in what [`block`] kept out, also those of a crashed session.
pub fn unblock() {
    if let Err(e) = block(&[], &[]) {
        eprintln!("linmin-vpnd: {e:#}");
    }
}

fn remove(comment: &str) -> Result<()> {
    let mut result = Ok(());
    if exists("iptables") {
        result = iptables::remove(comment);
    }
    if exists("nft") {
        let nft = nft::input_chains().and_then(|chains| chains.iter().fold(Ok(()), |prior, chain| {
            prior.and(nft::remove(chain, comment))
        }));
        result = result.and(nft);
    }
    result
}

mod nft {
    use super::*;

    /// Holds the blocked ports and peers, and nothing else.
    const TABLE: &str = "linmin_vpn";

    /// In one transaction, so there is no moment with the ports open.
    pub fn block(ports: &[u16], peers: &[Ipv4Addr]) -> Result<()> {
        // Deleting what is not there is an error; adding what is there is not.
        let mut script = format!("add table inet {TABLE}; delete table inet {TABLE};");
        let mut what = Vec::new();
        if !ports.is_empty() {
            what.push(format!("meta l4proto {{ tcp, udp }} th dport {{ {} }}", list(ports)));
        }
        if !peers.is_empty() {
            what.push(format!("ip saddr {{ {} }}", list(peers)));
            what.push(format!("ip6 saddr {{ {} }}", list(peers.iter().map(v6))));
        }
        if !what.is_empty() {
            script += &format!(
                " add table inet {TABLE}; \
                 add chain inet {TABLE} input {{ type filter hook input priority -10; policy accept; }};"
            );
        }
        for what in what {
            script += &format!(" add rule inet {TABLE} input iifname {DEV} {what} drop;");
        }
        run("nft", &[&script])
    }

    /// Input filter chains that are not managed by iptables or firewalld.
    pub fn input_chains() -> Result<Vec<Chain>> {
        let json = output("nft", &["-j", "list", "chains"])?;
        let parsed: Value = serde_json::from_str(&json).context("nft output")?;
        Ok(select(&parsed))
    }

    pub fn select(listing: &Value) -> Vec<Chain> {
        let objects = listing["nftables"].as_array().map(Vec::as_slice).unwrap_or_default();
        objects
            .iter()
            .map(|o| &o["chain"])
            .filter(|c| c["hook"] == "input" && c["type"] == "filter")
            .filter_map(|c| {
                Some(Chain {
                    family: c["family"].as_str()?.into(),
                    table: c["table"].as_str()?.into(),
                    name: c["name"].as_str()?.into(),
                })
            })
            .filter(|c| matches!(c.family.as_str(), "ip" | "inet"))
            .filter(|c| c.table != "firewalld" && c.table != TABLE && !iptables_owns(c))
            // They become words of a command: plain identifiers only.
            .filter(|c| [&c.table, &c.name].iter().all(|n| plain(n)))
            .collect()
    }

    fn plain(name: &str) -> bool {
        name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    }

    fn iptables_owns(c: &Chain) -> bool {
        c.family == "ip" && c.table == "filter" && c.name == "INPUT" && exists("iptables")
    }

    pub fn open(c: &Chain) -> Result<()> {
        for what in [
            &["meta", "l4proto", "{", "tcp,", "udp", "}", "th", "dport", PORTS][..],
            &["icmp", "type", "echo-request"][..],
        ] {
            let words = [&["iifname", DEV, "ip", "saddr", NETWORK], what].concat();
            insert(c, &words, COMMENT)?;
        }
        Ok(())
    }

    pub fn open_port(c: &Chain, dev: &str, port: &Port) -> Result<()> {
        insert(c, &["iifname", dev, port.protocol, "dport", &port.number], PORT_COMMENT)
    }

    fn insert(c: &Chain, words: &[&str], comment: &str) -> Result<()> {
        let comment = format!("\"{comment}\"");
        let place = ["insert", "rule", &c.family, &c.table, &c.name];
        run("nft", &[&place, words, &["accept", "comment", &comment]].concat())
    }

    pub fn remove(c: &Chain, comment: &str) -> Result<()> {
        let listing = output("nft", &["-j", "list", "chain", &c.family, &c.table, &c.name])?;
        let parsed = serde_json::from_str::<Value>(&listing)?;
        ours(&parsed, comment).into_iter().fold(Ok(()), |prior, handle| {
            let handle = handle.to_string();
            let args = ["delete", "rule", &c.family, &c.table, &c.name, "handle", &handle];
            prior.and(run("nft", &args))
        })
    }

    pub fn ours(listing: &Value, comment: &str) -> Vec<u64> {
        let objects = listing["nftables"].as_array().map(Vec::as_slice).unwrap_or_default();
        objects
            .iter()
            .map(|o| &o["rule"])
            .filter(|r| r["comment"] == comment)
            .filter_map(|r| r["handle"].as_u64())
            .collect()
    }
}

mod iptables {
    use super::*;

    fn rules() -> [Vec<&'static str>; 3] {
        [
            vec!["-p", "tcp", "--dport", "1024:65535"],
            vec!["-p", "udp", "--dport", "1024:65535"],
            vec!["-p", "icmp", "--icmp-type", "echo-request"],
        ]
    }

    fn insert(rule: &[&str], comment: &str) -> Result<()> {
        let end = ["-m", "comment", "--comment", comment, "-j", "ACCEPT"];
        run("iptables", &[&["-w", "5", "-I", "INPUT"], rule, &end].concat())
    }

    /// Whether the chain does anything: an empty one that accepts is no filter.
    pub fn filters() -> bool {
        output("iptables", &["-w", "5", "-S", "INPUT"])
            .is_ok_and(|rules| rules.lines().any(|l| l != "-P INPUT ACCEPT"))
    }

    pub fn open() -> Result<()> {
        rules().iter().try_for_each(|r| insert(&[&["-i", DEV, "-s", NETWORK], &r[..]].concat(), COMMENT))
    }

    pub fn open_port(dev: &str, port: &Port) -> Result<()> {
        insert(&["-i", dev, "-p", port.protocol, "--dport", &port.number], PORT_COMMENT)
    }

    /// In the `mangle` table, which comes before every rule in `INPUT`.
    pub fn block(ports: &[u16], peers: &[Ipv4Addr]) -> Result<()> {
        // Without IPv6 in the kernel, `ip6tables` only fails.
        let v6_too = std::path::Path::new("/proc/sys/net/ipv6").exists();
        let tools = ["iptables", "ip6tables"].into_iter().take(if v6_too { 2 } else { 1 });
        for tool in tools.filter(|t| exists(t)) {
            let known = output(tool, &["-w", "5", "-t", "mangle", "-S", "INPUT"]).unwrap_or_default();
            let old = ours(&known, COMMENT);
            let drop = |what: &[&str]| {
                let start = ["-w", "5", "-t", "mangle", "-I", "INPUT", "-i", DEV];
                run(tool, &[&start[..], what, &["-m", "comment", "--comment", COMMENT, "-j", "DROP"]].concat())
            };
            for port in ports.iter().map(u16::to_string) {
                drop(&["-p", "tcp", "--dport", &port])?;
                drop(&["-p", "udp", "--dport", &port])?;
            }
            for peer in peers {
                drop(&["-s", &if tool == "iptables" { peer.to_string() } else { v6(peer).to_string() }])?;
            }
            for rule in old {
                run(tool, &[&["-w", "5", "-t", "mangle", "-D"], &rule[1..]].concat())?;
            }
        }
        Ok(())
    }

    pub fn remove(comment: &str) -> Result<()> {
        // Rules come out in the form that puts them in.
        let known = output("iptables", &["-w", "5", "-S", "INPUT"])?;
        ours(&known, comment).into_iter().fold(Ok(()), |prior, rule| {
            prior.and(run("iptables", &[&["-w", "5", "-D"], &rule[1..]].concat()))
        })
    }

    pub fn ours<'a>(rules: &'a str, comment: &str) -> Vec<Vec<&'a str>> {
        rules
            .lines()
            .map(|line| line.split_whitespace().collect::<Vec<_>>())
            .filter(|words| words.first() == Some(&"-A") && words.windows(2).any(|w| w == ["--comment", comment]))
            .collect()
    }
}

mod firewalld {
    use super::*;

    const NAME: &str = "org.fedoraproject.FirewallD1";
    const PATH: &str = "/org/fedoraproject/FirewallD1";
    const ZONE: &str = "org.fedoraproject.FirewallD1.zone";

    fn rules() -> [String; 3] {
        let rule = |what: &str| format!(r#"rule family="ipv4" source address="{NETWORK}" {what} accept"#);
        [
            rule(&format!(r#"port port="{PORTS}" protocol="tcp""#)),
            rule(&format!(r#"port port="{PORTS}" protocol="udp""#)),
            rule(r#"icmp-type name="echo-request""#),
        ]
    }

    pub fn running(bus: &zbus::blocking::Connection) -> Result<bool> {
        Ok(zbus::blocking::fdo::DBusProxy::new(bus)?.name_has_owner(NAME.try_into()?)?)
    }

    /// The zone that applies to an interface: its own, or the default one.
    fn zone(bus: &zbus::blocking::Connection, dev: &str) -> Result<String> {
        let own: String =
            bus.call_method(Some(NAME), PATH, Some(ZONE), "getZoneOfInterface", &(dev,))?.body().deserialize()?;
        if !own.is_empty() {
            return Ok(own);
        }
        Ok(bus.call_method(Some(NAME), PATH, Some(NAME), "getDefaultZone", &())?.body().deserialize()?)
    }

    /// Runtime rules only: the last argument is the timeout, 0 for none, and
    /// nothing touches the permanent configuration.
    pub fn open(bus: &zbus::blocking::Connection) -> Result<String> {
        let zone = zone(bus, DEV).context("firewalld")?;
        for rule in rules() {
            bus.call_method(Some(NAME), PATH, Some(ZONE), "addRichRule", &(&zone, rule, 0i32))
                .context("firewalld")?;
        }
        Ok(zone)
    }

    /// Closes by itself after [`PORT_LEASE`], in case nobody is left to do it.
    /// Returns the zone and the rule.
    pub fn open_port(bus: &zbus::blocking::Connection, dev: &str, port: &Port) -> Result<(String, String)> {
        let zone = zone(bus, dev).context("firewalld")?;
        let Port { protocol, number } = port;
        let rule = format!(r#"rule family="ipv4" port port="{number}" protocol="{protocol}" accept"#);
        // Left by a crashed session, it would keep its own, shorter time.
        remove(bus, &zone, &rule)?;
        bus.call_method(Some(NAME), PATH, Some(ZONE), "addRichRule", &(&zone, &rule, PORT_LEASE))
            .context("firewalld")?;
        Ok((zone, rule))
    }

    pub fn remove(bus: &zbus::blocking::Connection, zone: &str, rule: &str) -> Result<()> {
        let exists: bool = bus.call_method(Some(NAME), PATH, Some(ZONE), "queryRichRule", &(zone, rule))
            .context("firewalld")?.body().deserialize()?;
        if exists {
            bus.call_method(Some(NAME), PATH, Some(ZONE), "removeRichRule", &(zone, rule)).context("firewalld")?;
        }
        Ok(())
    }

    pub fn close(bus: &zbus::blocking::Connection) -> Result<()> {
        let zone = zone(bus, DEV)?;
        close_zone(bus, &zone)
    }

    pub fn close_zone(bus: &zbus::blocking::Connection, zone: &str) -> Result<()> {
        rules().iter().fold(Ok(()), |prior, rule| prior.and(remove(bus, zone, rule)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_the_input_chains_that_are_ours_to_change() {
        let listing = serde_json::json!({ "nftables": [
            { "metainfo": { "version": "1.1" } },
            { "chain": { "family": "inet", "table": "filter", "name": "input", "type": "filter", "hook": "input" } },
            { "chain": { "family": "inet", "table": "filter", "name": "forward", "type": "filter", "hook": "forward" } },
            { "chain": { "family": "inet", "table": "firewalld", "name": "filter_INPUT", "type": "filter", "hook": "input" } },
            { "chain": { "family": "ip6", "table": "filter", "name": "INPUT", "type": "filter", "hook": "input" } },
            { "chain": { "family": "inet", "table": "linmin_vpn", "name": "input", "type": "filter", "hook": "input" } },
            { "chain": { "family": "inet", "table": "odd name", "name": "input", "type": "filter", "hook": "input" } },
            { "chain": { "family": "inet", "table": "t", "name": "helper" } },
        ]});
        let expected = Chain { family: "inet".into(), table: "filter".into(), name: "input".into() };
        assert_eq!(nft::select(&listing), [expected]);
    }

    #[test]
    fn removes_only_rules_with_our_comment() {
        let listing = serde_json::json!({ "nftables": [
            { "rule": { "handle": 4, "comment": "linmin-vpn" } },
            { "rule": { "handle": 5, "comment": "linmin-vpn-not" } },
            { "rule": { "handle": 6 } },
        ]});
        assert_eq!(nft::ours(&listing, COMMENT), [4]);
    }

    #[test]
    fn iptables_rules_are_told_apart_by_their_whole_comment() {
        let rules = "-P INPUT DROP
-A INPUT -i eth0 -p tcp -m tcp --dport 5000 -m comment --comment linmin-vpn-port -j ACCEPT
-A INPUT -s 26.0.0.0/8 -i radminvpn0 -p udp -m comment --comment linmin-vpn -j ACCEPT
-A INPUT -j ufw-before-input";
        assert_eq!(iptables::ours(rules, COMMENT).len(), 1);
        assert_eq!(iptables::ours(rules, PORT_COMMENT)[0][1..4], ["INPUT", "-i", "eth0"]);
    }

    #[test]
    fn the_uplink_is_the_preferred_default_route() {
        let routes = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0
eth0\t00000000\t0100000A\t0003\t0\t0\t100\t00000000\t0\t0\t0
eth0\t0000000A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0
";
        assert_eq!(uplink(routes).as_deref(), Some("eth0"));
        assert_eq!(uplink("header"), None);
    }

    #[test]
    fn only_ports_a_program_may_take() {
        assert!(Port::new("tcp", 50000).is_ok());
        assert!(Port::new("tcp", 22).is_err());
        assert!(Port::new("tcp accept;", 50000).is_err());
    }
}
