//! The `radminvpn0` interface.

use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};

use anyhow::{Context, Result, bail};

use crate::run::{exists, output, run};

/// Fixed by the runtime's components, and never taken from a caller.
pub const DEV: &str = "radminvpn0";
/// Radmin gives every machine an address in here.
pub const NETWORK: &str = "26.0.0.0/8";
/// Where some games (Minecraft) announce themselves on the LAN.
const DISCOVERY_GROUP: &str = "224.0.2.60/32";
/// Where the rest do. Only on request: these also carry other traffic.
const BROADCAST: [&str; 2] = ["255.255.255.255/32", "224.0.0.0/4"];

pub const MTU_RANGE: std::ops::RangeInclusive<u32> = 576..=1500;

fn sysfs(attribute: &str) -> Option<String> {
    fs::read_to_string(format!("/sys/class/net/{DEV}/{attribute}")).ok().map(|s| s.trim().into())
}

pub fn exists_now() -> bool {
    sysfs("ifindex").is_some()
}

/// Whether some process holds the interface.
pub fn busy() -> bool {
    sysfs("carrier").as_deref() == Some("1")
}

pub fn mtu() -> Option<u32> {
    sysfs("mtu")?.parse().ok()
}

/// A unicast MAC, in the form `ip` prints.
fn valid_mac(mac: &str) -> bool {
    let octets: Vec<&str> = mac.split(':').collect();
    octets.len() == 6
        && octets.iter().all(|o| o.len() == 2 && o.bytes().all(|b| b.is_ascii_hexdigit()))
        && u8::from_str_radix(octets[0], 16).is_ok_and(|first| first & 1 == 0)
}

/// Creates the interface for `uid`, which may then attach to it unprivileged.
pub fn open(uid: u32, mac: &str) -> Result<()> {
    if !valid_mac(mac) {
        bail!("not a unicast MAC address");
    }
    if !exists("ip") {
        bail!("the `ip` command (iproute2) is not installed");
    }
    close();
    let result = configure(uid, mac);
    if result.is_err() {
        close();
    }
    result
}

fn configure(uid: u32, mac: &str) -> Result<()> {
    run("ip", &["tuntap", "add", "dev", DEV, "mode", "tap", "user", &uid.to_string()])?;
    run("ip", &["link", "set", DEV, "address", mac])?;
    run("ip", &["link", "set", DEV, "multicast", "on", "allmulticast", "on", "up"])?;
    // Peers answer from addresses the strict reverse path check would drop.
    sysctl("rp_filter", "0")?;
    sysctl("accept_local", "1")?;
    run("ip", &["route", "replace", DISCOVERY_GROUP, "dev", DEV])
}

fn sysctl(name: &str, value: &str) -> Result<()> {
    let path = format!("/proc/sys/net/ipv4/conf/{DEV}/{name}");
    fs::write(&path, value).with_context(|| path.clone())
}

pub fn add_v4(ip: Ipv4Addr) -> Result<()> {
    if ip.octets()[0] != 26 || ip.is_broadcast() {
        bail!("{ip} is not a Radmin address");
    }
    run("ip", &["addr", "replace", &format!("{ip}/8"), "dev", DEV])?;
    // The kernel dropped it if there was no address for a moment.
    run("ip", &["route", "replace", DISCOVERY_GROUP, "dev", DEV])?;
    route()
}

/// Puts the route to the peers back in first place.
pub fn route() -> Result<()> {
    run("ip", &["route", "replace", NETWORK, "dev", DEV, "metric", "0"])
}

/// The rule comes before those of other VPNs, which use 5000 and up, and the
/// table is ours alone, so that neither can be taken over.
const RULE: [&str; 6] = ["priority", "2600", "to", NETWORK, "lookup", "2600"];

/// Sends traffic to peers through the VPN whatever other routes and rules say,
/// or stops insisting.
pub fn prioritize(on: bool) -> Result<()> {
    unprioritize();
    if on {
        run("ip", &["route", "replace", NETWORK, "dev", DEV, "table", "2600"])?;
        run("ip", &[&["rule", "add"][..], &RULE].concat())?;
    }
    Ok(())
}

/// The route goes with the interface, the rule does not.
fn unprioritize() {
    let there = || output("ip", &["rule", "show", "priority", "2600"]).is_ok_and(|r| r.contains(NETWORK));
    while there() && run("ip", &[&["rule", "del"][..], &RULE].concat()).is_ok() {}
}

pub fn add_v6(ip: Ipv6Addr) -> Result<()> {
    // Unique local or link local: never an address of the public internet.
    if !(ip.is_unique_local() || ip.is_unicast_link_local()) {
        bail!("{ip} is not a private address");
    }
    run("ip", &["-6", "addr", "replace", &format!("{ip}/128"), "dev", DEV])
}

pub fn flush() -> Result<()> {
    run("ip", &["addr", "flush", "dev", DEV])
}

pub fn set_mtu(mtu: u32) -> Result<()> {
    if !MTU_RANGE.contains(&mtu) {
        bail!("the MTU must be between {} and {}", MTU_RANGE.start(), MTU_RANGE.end());
    }
    run("ip", &["link", "set", DEV, "mtu", &mtu.to_string()])
}

/// Sends the LAN discovery broadcasts of games to the VPN instead of the LAN.
pub fn set_broadcast(on: bool) -> Result<()> {
    for route in BROADCAST {
        if on {
            run("ip", &["route", "replace", route, "dev", DEV, "metric", "0"])?;
        } else {
            // Fails when there is nothing to remove, which is the goal.
            let _ = run("ip", &["route", "del", route, "dev", DEV]);
        }
    }
    Ok(())
}

/// Addresses, routes and settings go with the interface.
pub fn close() {
    unprioritize();
    if exists_now()
        && let Err(e) = run("ip", &["link", "delete", DEV])
    {
        eprintln!("linmin-vpnd: {e:#}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_unicast_macs() {
        assert!(valid_mac("02:3f:54:6a:4f:8c"));
        for bad in ["", "02:3f:54:6a:4f", "01:00:5e:00:00:01", "02:3f:54:6a:4f:8c up", "+2:3f:54:6a:4f:8c", "2:3f:54:6a:4f:8c:"] {
            assert!(!valid_mac(bad), "{bad}");
        }
    }

    #[test]
    fn addresses_outside_radmin_are_refused_before_anything_runs() {
        assert!(add_v4("192.168.0.1".parse().unwrap()).is_err());
        assert!(add_v6("2001:db8::1".parse().unwrap()).is_err());
        assert!(set_mtu(9000).is_err() && set_mtu(68).is_err());
    }
}
