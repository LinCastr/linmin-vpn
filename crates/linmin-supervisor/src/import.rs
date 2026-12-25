//! Reads who this machine is to Radmin from the Wine installation, so the
//! native engine keeps the same address and networks.

use std::collections::HashMap;
use std::net::Ipv4Addr;

const KEY: &str = r"[Software\\Wow6432Node\\Famatech\\RadminVPN\\1.0";

/// The registry of the Wine prefix that earlier versions ran Radmin in.
pub fn hive_path() -> std::path::PathBuf {
    std::env::var_os("XDG_DATA_HOME")
        .map(std::path::PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| crate::home().join(".local/share"))
        .join("radmin-vpn-linux/wineprefix/system.reg")
}

/// openrad's identity record, or `None` if this installation never registered.
/// The record holds the password this machine proves itself with: never log it.
pub fn identity(hive: &str) -> Option<String> {
    // Long values continue on the next line after a backslash.
    let hive = hive.replace('\r', "").replace("\\\n  ", "");
    let mut values = HashMap::new();
    let mut inside = false;
    for line in hive.lines() {
        if let Some(rest) = line.strip_prefix(KEY) {
            inside = rest.starts_with(']') || rest.starts_with(r"\\Registration]");
        } else if line.starts_with('[') {
            inside = false;
        } else if inside && let Some((name, value)) = line.split_once('=') {
            values.insert(name.trim_matches('"'), value);
        }
    }
    let bytes = |name: &str| -> Option<Vec<u8>> {
        let (_, list) = values.get(name)?.split_once(':')?;
        list.split(',').map(|b| u8::from_str_radix(b.trim(), 16).ok()).collect()
    };
    let hex = |b: Vec<u8>| b.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let rid = u64::from_le_bytes(bytes("RID")?.try_into().ok()?);
    let ip = u32::from_str_radix(values.get("IPv4")?.strip_prefix("dword:")?, 16).ok()?;
    let record = serde_json::json!({
        "format": "openrad-identity-v1",
        "rid": rid,
        "vip": Ipv4Addr::from(ip),
        "node_name": text(values.get("Alias")?)?,
        "address": hex(bytes("IPv6")?),
        "credential": hex(bytes("ServerPassword")?),
        "server_address": text(values.get("ServerAddress")?)?,
    });
    Some(record.to_string())
}

/// A quoted registry string, with Wine's `\\`, `\"` and `\xNNNN` (UTF-16) escapes.
fn text(value: &str) -> Option<String> {
    let mut chars = value.strip_prefix('"')?.strip_suffix('"')?.chars().peekable();
    let mut units = Vec::new();
    while let Some(c) = chars.next() {
        let c = match c {
            '\\' => match chars.next()? {
                'x' => {
                    let mut unit = 0;
                    for _ in 0..4 {
                        let Some(digit) = chars.peek().and_then(|c| c.to_digit(16)) else { break };
                        unit = unit * 16 + digit as u16;
                        chars.next();
                    }
                    units.push(unit);
                    continue;
                }
                other => other,
            },
            other => other,
        };
        units.extend_from_slice(c.encode_utf16(&mut [0; 2]));
    }
    String::from_utf16(&units).ok()
}

#[cfg(test)]
mod tests {
    #[test]
    fn reads_a_registered_installation() {
        let hive = concat!(
            "[Software\\\\Wow6432Node\\\\Famatech\\\\RadminVPN\\\\1.0] 1\n",
            "\"Alias\"=\"Jo\\x00e3o\"\n\"IPv4\"=dword:1a010203\n\"RID\"=hex(b):07,00,00,00,00,00,00,00\n",
            "\"IPv6\"=hex:fd,fd,00,00,00,00,00,00,00,00,00,00,1a,01,\\\n  02,03\n",
            "\"ServerAddress\"=\"192.0.2.1\"\n\n",
            "[Software\\\\Wow6432Node\\\\Famatech\\\\RadminVPN\\\\1.0\\\\Registration] 1\n",
            "\"ServerPassword\"=hex:01,02,03,04,05,06\n",
        );
        let record = openrad::protocol::Identity::from_secret(super::identity(hive).unwrap().as_bytes()).unwrap();
        assert_eq!((record.rid, record.node_name.as_str()), (7, "João"));
        assert_eq!(record.vip.to_string(), "26.1.2.3");
        assert!(super::identity("[Software]\n").is_none());
    }
}
