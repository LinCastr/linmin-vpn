//! Reading and preparing the Wine prefix. Everything here is plain file work,
//! done while no Wine process runs in the prefix.

use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

/// The adapter's network class in the registry.
const NET_CLASS: &str = "{4d36e972-e325-11ce-bfc1-08002be10318}";

/// Wine's display drivers, in order. With no display the installer and the
/// service still create hidden windows, which needs the last one.
pub const GRAPHICS: &str = "x11,null";

const MAC_FILE: &str = "radmin_mac";
/// Waits in a new prefix until there is a registry to put it into.
const IDENTITY_FILE: &str = "radmin_identity";

pub struct Prefix(pub PathBuf);

pub struct Identity {
    registry: Vec<u8>,
    mac: Option<Vec<u8>>,
}

fn read(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(content) => Ok(Some(content)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Also true for a link that leads nowhere.
pub fn is_there(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

/// Radmin's own window. Nothing here needs it.
pub const GUI: &str = "RvRvpnGui.exe";

impl Prefix {
    pub fn radmin_dir(&self) -> PathBuf {
        self.0.join("drive_c/Program Files (x86)/Radmin VPN")
    }

    pub fn has_radmin(&self) -> bool {
        self.radmin_dir().join("RvControlSvc.exe").is_file()
    }

    /// Radmin updates itself, and under Wine that update takes the old window away
    /// without bringing the new one.
    pub fn has_window(&self) -> bool {
        self.radmin_dir().join(GUI).is_file()
    }

    fn windows(&self, rest: &str) -> PathBuf {
        self.0.join("drive_c/windows").join(rest)
    }

    pub fn service_log(&self) -> PathBuf {
        self.0.join("drive_c/ProgramData/Famatech/Radmin VPN/service.log")
    }

    /// The adapter's MAC, generated once and kept: a new one on every start
    /// would look like a new network card to Windows peers.
    pub fn mac(&self) -> Result<[u8; 6]> {
        let path = self.0.join(MAC_FILE);
        if let Some(mac) = fs::read_to_string(&path).ok().and_then(|s| parse_mac(s.trim())) {
            return Ok(mac);
        }
        let mut mac = [0u8; 6];
        fs::File::open("/dev/urandom")?.read_exact(&mut mac)?;
        mac[0] = 0x02; // locally administered, unicast
        fs::write(&path, format!("{}\n", format_mac(&mac))).context("save the adapter MAC")?;
        Ok(mac)
    }

    /// Who this machine is to Radmin: the parts of the registry that say so, as they
    /// are in the hive. `None` before it ever registered.
    pub fn identity(&self) -> io::Result<Option<Identity>> {
        let mac = read(&self.0.join(MAC_FILE))?;
        // Left by a reset, and no start since.
        let registry = match read(&self.0.join(IDENTITY_FILE))? {
            Some(waiting) => Some(waiting),
            None => read(&self.0.join("system.reg"))?.and_then(|hive| identity_in(&hive)),
        };
        Ok(registry.map(|registry| Identity { registry, mac }))
    }

    /// Whether the installation in this prefix ever got an identity.
    pub fn registered(&self) -> io::Result<bool> {
        Ok(read(&self.0.join("system.reg"))?.is_some_and(|hive| identity_in(&hive).is_some()))
    }

    /// For the installation that will be made here.
    pub fn leave_identity(&self, identity: &Identity) -> io::Result<()> {
        // It has the password that this machine proves itself with.
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(self.0.join(IDENTITY_FILE))?;
        file.write_all(&identity.registry)?;
        match &identity.mac {
            Some(mac) => fs::write(self.0.join(MAC_FILE), mac),
            None => Ok(()),
        }
    }

    /// Puts what [`Self::leave_identity`] left into the registry.
    pub fn take_identity(&self) -> Result<()> {
        let waiting = self.0.join(IDENTITY_FILE);
        let Some(identity) = read(&waiting)? else { return Ok(()) };
        self.add_to_registry(&identity)?;
        fs::remove_file(waiting)?;
        Ok(())
    }

    /// The installer has the service start with Windows. In a new prefix's first
    /// session Wine would do that before we set anything up, and the service would
    /// drop the identity it found.
    pub fn no_early_service(&self) -> Result<()> {
        self.add_to_registry(b"[System\\\\ControlSet001\\\\Services\\\\RvControlSvc] 1\n\"Start\"=dword:00000004\n")
    }

    /// Where a key comes twice, Wine merges them, and the later value counts.
    fn add_to_registry(&self, keys: &[u8]) -> Result<()> {
        let hive = self.0.join("system.reg");
        let mut text = fs::read(&hive).context("the registry")?;
        text.push(b'\n');
        text.extend(keys);
        let tmp = hive.with_extension("reg.linmin");
        fs::write(&tmp, text)?;
        fs::rename(&tmp, &hive)?;
        Ok(())
    }

    /// Removes Radmin's real NDIS miniport. Wine loads driver services when the
    /// prefix boots, and this one aborts Wine 11 in every process. `wine reg
    /// delete` would boot the prefix to do it, so the hive is edited offline.
    pub fn scrub_ndis_driver(&self) -> Result<()> {
        for sys in ["RvNetMP60.sys", "NetMP60_1_1_64.sys"] {
            let _ = fs::remove_file(self.windows("system32/drivers").join(sys));
        }
        let hive = self.0.join("system.reg");
        let Ok(text) = fs::read(&hive) else { return Ok(()) };
        if let Some(clean) = without_ndis_service(&text) {
            let tmp = hive.with_extension("reg.linmin");
            fs::write(&tmp, clean)?;
            fs::rename(&tmp, &hive)?;
        }
        Ok(())
    }

    /// Copies the runtime's Windows components over the installed files.
    pub fn install_components(&self, components: &Path) -> Result<()> {
        let radmin = self.radmin_dir();
        for (from, to) in [
            ("rvpnnetmp.sys", self.windows("system32/drivers/rvpnnetmp.sys")),
            ("adapter_hook.dll", radmin.join("adapter_hook.dll")),
            ("rvpn_launcher.exe", radmin.join("rvpn_launcher.exe")),
            // A stub: the real one would load the NDIS driver removed above.
            ("drvinst.exe", radmin.join("drvinst.exe")),
            ("netsh.exe", self.windows("syswow64/netsh.exe")),
            ("netsh64.exe", self.windows("system32/netsh.exe")),
        ] {
            // Replace rather than write through: Wine may have put a link to
            // the read-only runtime there.
            let _ = fs::remove_file(&to);
            fs::copy(components.join(from), &to)
                .with_context(|| format!("install {from} to {}", to.display()))?;
        }
        Ok(())
    }

    /// Writes the adapter's registry keys to `C:\linmin-setup.reg`, to import
    /// with one `regedit` run instead of twenty `reg add`.
    pub fn write_registry(&self, guid: &str) -> Result<()> {
        // UTF-16LE with a BOM, which regedit reads without guessing.
        let text: Vec<u8> = std::iter::once(0xfeff)
            .chain(registry_text(guid).encode_utf16())
            .flat_map(u16::to_le_bytes)
            .collect();
        fs::write(self.0.join("drive_c/linmin-setup.reg"), text)?;
        Ok(())
    }

    pub fn log_text(&self) -> String {
        utf16le(&fs::read(self.service_log()).unwrap_or_default())
    }
}

pub fn format_mac(mac: &[u8; 6]) -> String {
    mac.map(|b| format!("{b:02x}")).join(":")
}

fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let bytes: Option<Vec<u8>> =
        s.split(':').map(|h| u8::from_str_radix(h, 16).ok().filter(|_| h.len() == 2)).collect();
    bytes?.try_into().ok()
}

/// `system.reg` without the `RvNetMP60` service, or `None` if it is not there.
/// Works on bytes: the hive is not guaranteed to be UTF-8.
fn without_ndis_service(hive: &[u8]) -> Option<Vec<u8>> {
    const KEY: &[u8] = br"Services\\RvNetMP60";
    let mut out = Vec::with_capacity(hive.len());
    let (mut dropping, mut dropped) = (false, false);
    for line in hive.split_inclusive(|&b| b == b'\n') {
        if line.starts_with(b"[") {
            // The key itself or a subkey, not another one that shares the start.
            dropping = line
                .windows(KEY.len() + 1)
                .any(|w| w.starts_with(KEY) && matches!(w[KEY.len()], b']' | b'\\'));
            dropped |= dropping;
        }
        if !dropping {
            out.extend_from_slice(line);
        }
    }
    dropped.then_some(out)
}

/// The keys and values of a hive that make up the identity. Not the rest of
/// Radmin's settings, which may be what a reset is for.
fn identity_in(hive: &[u8]) -> Option<Vec<u8>> {
    const VALUES: &[&[u8]] = &[b"\"Alias\"=", b"\"IPv4\"=", b"\"IPv6\"=", b"\"RID\"="];
    const KEY: &[u8] = br"[Software\\Wow6432Node\\Famatech\\RadminVPN\\1.0";
    // Made up for each prefix, and the service reads it.
    const MACHINE_KEY: &[u8] = br"[Software\\Microsoft\\Cryptography]";
    const MACHINE_VALUES: &[&[u8]] = &[b"\"MachineGuid\"="];
    let mut out = Vec::new();
    // Which lines of the current key to take.
    enum Take {
        Nothing,
        Values(&'static [&'static [u8]]),
        Everything,
    }
    let mut take = Take::Nothing;
    let (mut taking, mut registered) = (false, false);
    for line in hive.split_inclusive(|&b| b == b'\n') {
        if line.starts_with(b"[") {
            take = match line.strip_prefix(KEY) {
                None if line.starts_with(MACHINE_KEY) => Take::Values(MACHINE_VALUES),
                Some(rest) if rest.starts_with(b"]") => Take::Values(VALUES),
                Some(rest) if rest.starts_with(br"\\Registration]") || rest.starts_with(br"\\Networks\\") => {
                    Take::Everything
                }
                _ => Take::Nothing,
            };
            if !matches!(take, Take::Nothing) {
                out.push(b'\n');
                out.extend_from_slice(line);
            }
            taking = false;
            continue;
        }
        if line.starts_with(b"\"") || line.starts_with(b"@") {
            taking = match take {
                Take::Nothing => false,
                Take::Values(names) => names.iter().any(|v| line.starts_with(v)),
                Take::Everything => true,
            };
            // The service clears an id that it cannot use.
            registered |= taking
                && line.starts_with(b"\"RID\"=")
                && !line.trim_ascii_end().ends_with(b"hex(b):00,00,00,00,00,00,00,00");
        }
        // Long values go on in the next lines, which are indented.
        if taking && !line.trim_ascii().is_empty() {
            out.extend_from_slice(line);
        }
    }
    registered.then_some(out)
}

fn registry_text(guid: &str) -> String {
    let control = r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control";
    let services = r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services";
    let driver: String = r"C:\windows\system32\drivers\rvpnnetmp.sys"
        .encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(",");
    format!(
        r#"Windows Registry Editor Version 5.00

[{control}\Class\{NET_CLASS}\0099]
"NetCfgInstanceId"="{guid}"
"MatchingDeviceId"="{guid}\\RvNetMP60"

[{control}\Network\{NET_CLASS}\{guid}\Connection]
"Name"="Radmin VPN"
"PnpInstanceID"="ROOT\\NET\\0099"

[HKEY_LOCAL_MACHINE\Software\Wow6432Node\Famatech\RadminVPN\1.0\Firewall]
"AdapterId"="{guid}"

[HKEY_LOCAL_MACHINE\SOFTWARE\Famatech\RadminVPN\1.0\Registration]

[HKEY_CURRENT_USER\Software\Wine\DllOverrides]
"winemenubuilder.exe"=""

[HKEY_CURRENT_USER\Software\Wine\Drivers]
"Graphics"="{GRAPHICS}"

[{services}\rvpnnetmp]
"DisplayName"="Radmin VPN TAP Bridge"
"ImagePath"=hex(2):{driver}
"Start"=dword:00000002
"Type"=dword:00000001
"Group"="NDIS"
"ErrorControl"=dword:00000000

[{services}\RvControlSvc]
"Start"=dword:00000004

[{control}\Session Manager\Memory Management]
"SystemPages"=dword:ffffffff
"ClearPageFileAtShutdown"=dword:00000000
"LargeSystemCache"=dword:00000001
"#
    )
    .replace('\n', "\r\n")
}

fn utf16le(bytes: &[u8]) -> String {
    let units = bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]]));
    char::decode_utf16(units).map(|c| c.unwrap_or('\u{fffd}')).filter(|&c| c != '\u{feff}').collect()
}

/// What `service.log` says about the session so far.
#[derive(Debug, PartialEq)]
pub enum LogState {
    /// `connected`: the Radmin servers have answered.
    Waiting { connected: bool },
    Ready(Ipv4Addr),
    /// Radmin 1.x registers but never gets ready on this driver.
    TooOld(String),
}

pub fn read_log(log: &str) -> LogState {
    if let Some(version) = log
        .lines()
        .find_map(|l| l.split_once("Service version:"))
        .map(|(_, v)| v.trim())
        .filter(|v| v.starts_with("1."))
    {
        return LogState::TooOld(version.into());
    }
    let address = log
        .lines()
        .rev()
        .filter(|l| l.contains("Registered as") || l.contains("IP:"))
        .find_map(vpn_address);
    match address {
        Some(ip) if log.contains("adapter ready") => LogState::Ready(ip),
        _ => LogState::Waiting { connected: log.contains("Connected to server") },
    }
}

/// The first 26.x.x.x address in a line.
fn vpn_address(line: &str) -> Option<Ipv4Addr> {
    line.split(|c: char| !c.is_ascii_digit() && c != '.')
        .filter_map(|w| w.trim_matches('.').parse::<Ipv4Addr>().ok())
        .find(|ip| ip.octets()[0] == 26)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ndis_service_is_cut_and_its_neighbours_stay() {
        let hive = b"[A\\\\Services\\\\RvNetMP5] 1\n\"x\"=1\n\n[A\\\\Services\\\\RvNetMP60] 1\n\"y\"=\xff\n\n\
[A\\\\Services\\\\RvNetMP60\\\\Parameters] 1\n\"z\"=1\n\n[A\\\\Services\\\\RvNetMP600] 1\n\"w\"=1\n";
        let clean = without_ndis_service(hive).unwrap();
        let text = String::from_utf8(clean.clone()).unwrap();
        assert!(text.contains("\"x\"") && text.contains("\"w\""));
        assert!(!text.contains("\"y\"") && !text.contains("\"z\""));
        assert_eq!(without_ndis_service(&clean), None);
    }

    #[test]
    fn the_identity_is_only_what_says_who_we_are() {
        let hive = br#"WINE REGISTRY Version 2

[Software\\Microsoft\\Cryptography] 1
"MachineGuid"="m"
"Other"="x"

[Software\\Wow6432Node\\Famatech\\RadminVPN\\1.0] 1
#time=1
"Alias"="ME"
"ProxyServers"=str(7):"a\0b"
"RID"=hex(b):07,00,00,00,\
  00,00,00,00
"ServerAddress"="x"

[Software\\Wow6432Node\\Famatech\\RadminVPN\\1.0\\Firewall] 1
"AdapterId"="{0}"

[Software\\Wow6432Node\\Famatech\\RadminVPN\\1.0\\Networks\\{1}] 1

[Software\\Wow6432Node\\Famatech\\RadminVPN\\1.0\\Registration] 1
"ServerPassword"=hex:01,\
  02
"#;
        let expected = br#"
[Software\\Microsoft\\Cryptography] 1
"MachineGuid"="m"

[Software\\Wow6432Node\\Famatech\\RadminVPN\\1.0] 1
"Alias"="ME"
"RID"=hex(b):07,00,00,00,\
  00,00,00,00

[Software\\Wow6432Node\\Famatech\\RadminVPN\\1.0\\Networks\\{1}] 1

[Software\\Wow6432Node\\Famatech\\RadminVPN\\1.0\\Registration] 1
"ServerPassword"=hex:01,\
  02
"#;
        let found = identity_in(hive).unwrap();
        assert_eq!(String::from_utf8_lossy(&found), String::from_utf8_lossy(expected));
        let cleared = b"[Software\\\\Wow6432Node\\\\Famatech\\\\RadminVPN\\\\1.0] 1\n\"RID\"=hex(b):00,00,00,00,00,00,00,00\n";
        assert_eq!(identity_in(cleared), None);
        // Installed, but never on the network.
        assert_eq!(identity_in(&hive.split(|&b| b == b'R').next().unwrap()), None);
    }

    #[test]
    fn log_states() {
        let start = "2026 INFO\tService version: 2.1.4951.1\n2026 INFO\tIP: 0.0.0.0\n";
        assert_eq!(read_log(start), LogState::Waiting { connected: false });
        let registered = format!("{start}2026 INFO\tConnected to server (16)\n2026 INFO\tRegistered as 7/26.1.2.3.\n");
        assert_eq!(read_log(&registered), LogState::Waiting { connected: true });
        let ready = format!("{registered}2026 INFO\tVPN adapter ready\n");
        assert_eq!(read_log(&ready), LogState::Ready(Ipv4Addr::new(26, 1, 2, 3)));
        assert_eq!(read_log("INFO\tService version: 1.4.1\n"), LogState::TooOld("1.4.1".into()));
    }

    #[test]
    fn registry_file_is_well_formed() {
        let text = registry_text("{00000007-0000-0000-0000-4E6574446576}");
        assert!(text.starts_with("Windows Registry Editor Version 5.00\r\n\r\n["));
        assert!(!text.replace("\r\n", "").contains('\n'));
        // "C:\" as REG_EXPAND_SZ bytes, NUL-terminated.
        assert!(text.contains("hex(2):43,00,3a,00,5c,00") && text.contains("73,00,00,00\r\n"));
    }

    #[test]
    fn macs_round_trip() {
        assert_eq!(parse_mac("02:04:42:a9:34:1f"), Some([2, 4, 0x42, 0xa9, 0x34, 0x1f]));
        assert_eq!(format_mac(&[2, 4, 0x42, 0xa9, 0x34, 0x1f]), "02:04:42:a9:34:1f");
        assert_eq!(parse_mac("02:04:42:a9:34"), None);
        assert_eq!(parse_mac("2:4:42:a9:34:1f"), None);
    }
}
