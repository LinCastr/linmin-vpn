//! The `radminvpn0` interface.

use std::fs::{self, File, OpenOptions};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::AsRawFd;

use anyhow::{Context, Result, bail};
use serde_json::Value;

use crate::run::{exists, output, run};

/// The name Radmin VPN gives its adapter, and never taken from a caller.
pub const DEV: &str = "radminvpn0";
/// Radmin gives every machine an address in here.
pub const NETWORK: &str = "26.0.0.0/8";
/// Where some games (Minecraft) announce themselves on the LAN.
pub const DISCOVERY_GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 2, 60);
/// Of [`NETWORK`]. How the rest do; see `searches.rs`.
pub const BROADCAST: Ipv4Addr = Ipv4Addr::new(26, 255, 255, 255);

pub const MTU_RANGE: std::ops::RangeInclusive<u32> = 576..=1500;
const OWNER: &str = "io.github.lincastr.LinminVpn1";
const PRIORITY_OWNER: &str = "io.github.lincastr.LinminVpn1/route-priority";
const PROTOCOL: &str = "246";
const MAIN: &str = "254";
const PRIORITY_TABLE: &str = "2600";
const DISCOVERY_ROUTE: &str = "224.0.2.60";

fn sysfs(attribute: &str) -> Option<String> {
    fs::read_to_string(format!("/sys/class/net/{DEV}/{attribute}")).ok().map(|s| s.trim().into())
}

pub fn exists_now() -> bool {
    index().is_some()
}

pub fn index() -> Option<i32> {
    sysfs("ifindex")?.parse().ok()
}

pub fn owned_index() -> Option<i32> {
    let index = index()?;
    matches!(sysfs("ifalias").as_deref(), Some(OWNER | PRIORITY_OWNER)).then_some(index)
}

pub fn prioritized() -> bool {
    sysfs("ifalias").as_deref() == Some(PRIORITY_OWNER)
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
pub fn open(uid: u32, mac: &str) -> Result<i32> {
    if !valid_mac(mac) {
        bail!("not a unicast MAC address");
    }
    if !exists("ip") {
        bail!("the `ip` command (iproute2) is not installed");
    }
    if exists_now() {
        bail!("{DEV} is in use");
    }
    let routes = routes()?;
    route_available(&routes, NETWORK, MAIN, false)?;
    route_available(&routes, DISCOVERY_ROUTE, MAIN, false)?;

    // The fd owns the TAP until it is configured and marked. A partial setup
    // or a crash before persistence closes it and removes the link.
    let tap = create_tap(uid)?;
    run("ip", &["link", "set", "dev", DEV, "alias", OWNER])?;
    configure(mac)?;
    let index = owned_index().context("the new interface is gone")?;
    ioctl_value(&tap, libc::TUNSETPERSIST, 1)?;
    Ok(index)
}

fn create_tap(uid: u32) -> Result<File> {
    let tap = OpenOptions::new().read(true).write(true).open("/dev/net/tun").context("open /dev/net/tun")?;
    // SAFETY: ifreq is initialized, names fit in ifr_name, and TUNSETIFF takes its address.
    unsafe {
        let mut request: libc::ifreq = std::mem::zeroed();
        for (byte, ch) in request.ifr_name.iter_mut().zip(DEV.bytes()) {
            *byte = ch as libc::c_char;
        }
        request.ifr_ifru.ifru_flags = (libc::IFF_TAP | libc::IFF_NO_PI | libc::IFF_TUN_EXCL) as libc::c_short;
        if libc::ioctl(tap.as_raw_fd(), libc::TUNSETIFF, &mut request) < 0 {
            return Err(std::io::Error::last_os_error()).context("create the VPN interface");
        }
    }
    ioctl_value(&tap, libc::TUNSETOWNER, uid)?;
    Ok(tap)
}

fn ioctl_value(tap: &File, request: libc::Ioctl, argument: u32) -> Result<()> {
    // SAFETY: these TUNSETOWNER and TUNSETPERSIST requests take integer values.
    if unsafe { libc::ioctl(tap.as_raw_fd(), request, argument) } < 0 {
        return Err(std::io::Error::last_os_error()).context("configure the VPN interface");
    }
    Ok(())
}

fn configure(mac: &str) -> Result<()> {
    run("ip", &["link", "set", DEV, "address", mac])?;
    run("ip", &["link", "set", DEV, "multicast", "on", "allmulticast", "on", "up"])?;
    // Peers answer from addresses the strict reverse path check would drop. Loose,
    // not off: the kernel takes the higher of this and `all`, and some systems
    // set that one to strict, which is 1.
    sysctl("rp_filter", "2")?;
    sysctl("accept_local", "1")?;
    discovery()
}

fn sysctl(name: &str, value: &str) -> Result<()> {
    let path = format!("/proc/sys/net/ipv4/conf/{DEV}/{name}");
    fs::write(&path, value).with_context(|| path.clone())
}

pub fn add_v4(ip: Ipv4Addr) -> Result<()> {
    if ip.octets()[0] != 26 || ip.is_broadcast() {
        bail!("{ip} is not a Radmin address");
    }
    let routes = routes()?;
    route_available(&routes, NETWORK, MAIN, true)?;
    route_available(&routes, DISCOVERY_ROUTE, MAIN, true)?;
    run("ip", &["addr", "replace", &format!("{ip}/8"), "dev", DEV, "noprefixroute"])?;
    // The kernel dropped it if there was no address for a moment.
    discovery()?;
    route()
}

fn discovery() -> Result<()> {
    add_route(DISCOVERY_ROUTE, MAIN)
}

/// Puts the route to the peers back in first place.
pub fn route() -> Result<()> {
    add_route(NETWORK, MAIN)
}

fn routes() -> Result<Vec<Value>> {
    Ok(serde_json::from_str(&output("ip", &["-N", "-j", "-4", "route", "show", "table", "all"])?)?)
}

fn table(route: &Value) -> &str {
    route["table"].as_str().unwrap_or(MAIN)
}

fn own_route(route: &Value, destination: &str) -> bool {
    route["dst"] == destination && route["dev"] == DEV && route["protocol"] == PROTOCOL
        && route["metric"].as_u64().unwrap_or(0) == 0
        && route.get("gateway").is_none() && route.get("multipath").is_none()
}

fn route_available(routes: &[Value], destination: &str, routing_table: &str, allow_owned: bool) -> Result<bool> {
    let mut matching = routes.iter().filter(|route| {
        table(route) == routing_table && route["dst"] == destination && route["metric"].as_u64().unwrap_or(0) == 0
    });
    match (matching.next(), matching.next()) {
        (None, _) => Ok(false),
        (Some(route), None) if allow_owned && own_route(route, destination) => Ok(true),
        _ => bail!("a route for {destination} in table {routing_table} is already in use"),
    }
}

fn add_route(destination: &str, routing_table: &str) -> Result<()> {
    if !route_available(&routes()?, destination, routing_table, true)? {
        create_route(destination, routing_table)?;
    }
    Ok(())
}

fn create_route(destination: &str, routing_table: &str) -> Result<()> {
    run("ip", &["-4", "route", "add", destination, "dev", DEV, "table", routing_table, "proto", PROTOCOL])
}

const RULE: [&str; 8] = ["priority", "2600", "to", NETWORK, "lookup", PRIORITY_TABLE, "protocol", PROTOCOL];

fn priority_rules() -> Result<Vec<Value>> {
    Ok(serde_json::from_str(&output("ip", &["-N", "-j", "-4", "rule", "show", "priority", "2600"])?)?)
}

fn own_rule(rule: &Value) -> bool {
    // Extra selectors make this a different rule even if the table and priority match.
    rule.as_object().is_some_and(|fields| fields.len() == 6)
        && rule["priority"] == 2600 && rule["src"] == "all" && rule["dst"] == "26.0.0.0"
        && rule["dstlen"] == 8 && rule["table"] == PRIORITY_TABLE && rule["protocol"] == PROTOCOL
}

pub fn prioritize(on: bool) -> Result<()> {
    let already_owned = prioritized();
    if !on {
        if already_owned {
            unprioritize()?;
            run("ip", &["link", "set", "dev", DEV, "alias", OWNER])?;
        }
        return Ok(());
    }
    let rules = priority_rules()?;
    let route_exists = routes()?.into_iter().filter(|route| table(route) == PRIORITY_TABLE)
        .try_fold(false, |found, route| {
            if !already_owned || found || !own_route(&route, NETWORK) {
                bail!("routing table {PRIORITY_TABLE} is already in use");
            }
            Ok(true)
        })?;
    let rule_exists = match rules.as_slice() {
        [] => false,
        [rule] if already_owned && own_rule(rule) => true,
        _ => bail!("routing rule priority 2600 is already in use"),
    };
    if !already_owned {
        run("ip", &["link", "set", "dev", DEV, "alias", PRIORITY_OWNER])?;
    }
    if !route_exists && let Err(e) = create_route(NETWORK, PRIORITY_TABLE) {
        if !already_owned {
            let _ = run("ip", &["link", "set", "dev", DEV, "alias", OWNER]);
        }
        return Err(e);
    }
    if !rule_exists
        && let Err(e) = run("ip", &[&["-4", "rule", "add"][..], &RULE].concat())
    {
        if !route_exists && delete_priority_route().is_ok() && !already_owned {
            let _ = run("ip", &["link", "set", "dev", DEV, "alias", OWNER]);
        }
        return Err(e);
    }
    Ok(())
}

fn delete_priority_route() -> Result<()> {
    if routes()?.iter().any(|r| table(r) == PRIORITY_TABLE && own_route(r, NETWORK)) {
        run("ip", &["-4", "route", "del", NETWORK, "dev", DEV, "table", PRIORITY_TABLE, "proto", PROTOCOL])?;
    }
    Ok(())
}

fn unprioritize() -> Result<()> {
    let rules = priority_rules()?;
    match rules.iter().filter(|rule| own_rule(rule)).count() {
        0 => {}
        1 => run("ip", &[&["-4", "rule", "del"][..], &RULE, &["from", "all"]].concat())?,
        _ => bail!("multiple matching rules at priority 2600"),
    }
    delete_priority_route()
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

/// Addresses, routes and settings go with the interface.
pub fn close(index: i32) {
    if owned_index() != Some(index) {
        return;
    }
    if prioritized() && let Err(e) = unprioritize() {
        eprintln!("linmin-vpnd: {e:#}");
    }
    if owned_index() == Some(index) && let Err(e) = run("ip", &["link", "delete", DEV]) {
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
