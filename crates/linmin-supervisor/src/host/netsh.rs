//! The address changes Radmin makes through `netsh`.
//!
//! The runtime's `netsh.exe` stand-in appends shell text to a file and expects
//! someone to run it as root. Nothing here runs it: each line is matched against
//! the few shapes the stand-in can write and turned into a typed operation.

use super::proto::NetOp;

const DEV: &str = "radminvpn0";

/// The operations in one line, or the first command that is not recognised.
pub fn parse(line: &str) -> Result<Vec<NetOp>, String> {
    let mut ops = Vec::new();
    for command in line.split(';') {
        let words: Vec<&str> = command.split_whitespace().filter(|w| *w != "2>/dev/null").collect();
        match words[..] {
            [] => {}
            // The interface is up for as long as the session lasts.
            ["ip", "link", "set", DEV, "up"] => {}
            ["ip", "addr", "flush", "dev", DEV] => ops.push(NetOp::Flush),
            ["ip", "addr", "add", cidr, "dev", DEV] => {
                let ip = cidr.split('/').next().and_then(|a| a.parse().ok());
                ops.push(NetOp::AddV4(ip.ok_or(command.trim())?));
            }
            ["ip", "-6", "addr", "add", cidr, "dev", DEV] => {
                let ip = cidr.strip_suffix("/128").and_then(|a| a.parse().ok());
                ops.push(NetOp::AddV6(ip.ok_or(command.trim())?));
            }
            _ => return Err(command.trim().into()),
        }
    }
    Ok(ops)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    /// The exact strings in radmin-vpn-linux v1.1.0, `src/netsh_wrapper.c`.
    #[test]
    fn every_shape_the_stand_in_writes() {
        assert_eq!(
            parse("ip addr add 26.1.2.3/8 dev radminvpn0 2>/dev/null; ip link set radminvpn0 up 2>/dev/null"),
            Ok(vec![NetOp::AddV4(Ipv4Addr::new(26, 1, 2, 3))])
        );
        assert_eq!(parse("ip link set radminvpn0 up\r"), Ok(vec![]));
        assert_eq!(
            parse("ip -6 addr add fdfd::1a01:203/128 dev radminvpn0 2>/dev/null"),
            Ok(vec![NetOp::AddV6("fdfd::1a01:203".parse().unwrap())])
        );
        assert_eq!(parse("ip addr flush dev radminvpn0"), Ok(vec![NetOp::Flush]));
    }

    #[test]
    fn anything_else_is_refused() {
        for bad in [
            "rm -rf /",
            "ip addr add 26.1.2.3/8 dev eth0",
            "ip addr add $(id)/8 dev radminvpn0",
            "ip addr flush dev radminvpn0; reboot",
            "ip -6 addr add ::1/0 dev radminvpn0",
            "ip addr add 26.1.2.3/8 dev radminvpn0 && id",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }
}
