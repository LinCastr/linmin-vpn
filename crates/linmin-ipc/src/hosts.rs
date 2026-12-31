//! The same deterministic mapping is used for previews and Linux sessions.
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::{Fault, FaultCode, Network};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Hosts {
    pub enabled: bool,
    pub suffix: String,
}

impl Default for Hosts {
    fn default() -> Self {
        Self {
            enabled: false,
            suffix: "linmin.internal".into(),
        }
    }
}

pub fn valid_label(label: &str) -> bool {
    (1..=63).contains(&label.len())
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub fn valid_vpn_ip(ip: Ipv4Addr) -> bool {
    ip.octets()[0] == 26 && !matches!(ip.octets(), [26, 0, 0, 0] | [26, 255, 255, 255])
}

fn label(alias: &str) -> Option<String> {
    if alias.chars().any(char::is_control) {
        return None;
    }
    let mut result = String::new();
    for c in alias.chars() {
        if result.len() == 63 {
            break;
        }
        if c.is_ascii_alphanumeric() {
            result.push(c.to_ascii_lowercase());
        } else if !result.is_empty() && !result.ends_with('-') {
            result.push('-');
        }
    }
    let result = result.trim_end_matches('-');
    valid_label(result).then(|| result.to_owned())
}

impl Hosts {
    pub fn validate(&self) -> Result<(), Fault> {
        // Leave room for a full peer label. Never shadow public DNS.
        if self.suffix.len() > 189
            || !self.suffix.ends_with(".internal")
            || !self.suffix.split('.').all(valid_label)
        {
            return Err(Fault::new(
                FaultCode::BadRequest,
                "expected a private suffix such as team.internal",
            ));
        }
        if self.enabled && !cfg!(target_os = "linux") {
            return Err(Fault::new(FaultCode::BadRequest, "local hostnames require Linux"));
        }
        Ok(())
    }

    pub fn preview(&self, networks: &[Network], own: Option<u64>) -> BTreeMap<String, Ipv4Addr> {
        let mut names = BTreeMap::new();
        if self.validate().is_err() {
            return names;
        }
        let mut peers = BTreeMap::new();
        for node in networks.iter().filter(|n| !n.disabled).flat_map(|n| &n.nodes) {
            if node.applicant || node.id == 0 || Some(node.id) == own {
                continue;
            }
            if let (Some(ip), Some(base)) = (node.ip.filter(|ip| valid_vpn_ip(*ip)), label(&node.alias)) {
                peers.insert(node.id, (base, ip));
            }
        }
        let mut seen = BTreeSet::new();
        let mut collisions = BTreeSet::new();
        for (base, _) in peers.values() {
            if !seen.insert(base.clone()) {
                collisions.insert(base.clone());
            }
        }
        // Reserve RID-suffixed labels first. A peer may itself be named "lab-7".
        for duplicate in [true, false] {
            for (id, (base, ip)) in &peers {
                if collisions.contains(base) != duplicate {
                    continue;
                }
                let mut name = format!("{base}.{}", self.suffix);
                if duplicate || names.contains_key(&name) {
                    let tail = format!("-{id}");
                    let stem = &base[..base.len().min(63 - tail.len())];
                    name = format!("{}{tail}.{}", stem.trim_end_matches('-'), self.suffix);
                }
                names.insert(name, *ip);
            }
        }
        names
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Node;

    #[test]
    fn only_private_names_and_usable_vpn_addresses() {
        assert!(!Hosts::default().enabled);
        for suffix in ["a.internal", "a-b.123.internal"] {
            assert!(
                Hosts {
                    suffix: suffix.into(),
                    ..Default::default()
                }
                .validate()
                .is_ok()
            );
        }
        for suffix in [
            "",
            "example.com",
            ".internal",
            "a..internal",
            "-a.internal",
            "a-.internal",
            "a.internal.",
            "www\n.internal",
            "a_b.internal",
            &format!("{}.internal", "a".repeat(64)),
        ] {
            assert!(
                Hosts {
                    suffix: suffix.into(),
                    ..Default::default()
                }
                .validate()
                .is_err()
            );
        }
        for ip in [[26, 0, 0, 0], [26, 255, 255, 255], [192, 0, 2, 1]] {
            assert!(!valid_vpn_ip(ip.into()));
        }
        assert!(label("a\nb").is_none());
        assert!(label("..--").is_none());
        assert_eq!(label("  My  PC! ").as_deref(), Some("my-pc"));
    }

    #[test]
    fn collision_handling_is_order_independent_and_bounded() {
        let aliases = [
            "Lab",
            "lab",
            "lab-1",
            "desktop",
            "ignored",
            "bad",
            "self",
            &"a".repeat(80),
            &"a".repeat(81),
        ];
        let mut network = Network {
            nodes: aliases
                .iter()
                .enumerate()
                .map(|(i, alias)| Node {
                    id: i as u64 + 1,
                    alias: alias.to_string(),
                    applicant: i == 4,
                    ip: Some([if i == 5 { 192 } else { 26 }, 0, 2, i as u8].into()),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        };
        let hosts = Hosts::default();
        let names = hosts.preview(&[network.clone(), network.clone()], Some(7));
        network.nodes.reverse();
        assert_eq!(names, hosts.preview(&[network], Some(7)));
        assert_eq!(names.len(), 6);
        for name in ["lab-1", "lab-2", "lab-1-3", "desktop"] {
            assert!(names.contains_key(&format!("{name}.linmin.internal")));
        }
        assert!(names.keys().all(|n| n.split('.').all(valid_label)));
    }
}
