//! The real daemon on a private bus, with a stand-in for polkit, in user and
//! network namespaces of its own. Being root there is being root over nothing
//! else, so this needs no privileges and cannot touch the machine's network.
#![cfg(target_os = "linux")]

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use zbus::blocking::{Connection, connection::Builder};
use zbus::zvariant::{OwnedValue, Value};

const NAME: &str = "io.github.lincastr.LinminVpn1";
const PATH: &str = "/io/github/lincastr/LinminVpn1";
const MAC: &str = "02:3f:54:6a:4f:8c";

/// Actions the stand-in for polkit refuses.
static REFUSED: Mutex<Vec<String>> = Mutex::new(Vec::new());

struct FakePolkit;

#[zbus::interface(name = "org.freedesktop.PolicyKit1.Authority")]
impl FakePolkit {
    fn check_authorization(
        &self,
        subject: (String, HashMap<String, OwnedValue>),
        action: String,
        _details: HashMap<String, String>,
        _flags: u32,
        _cancellation: String,
    ) -> (bool, bool, HashMap<String, String>) {
        assert_eq!(subject.0, "system-bus-name");
        assert!(<&str>::try_from(&subject.1["name"]).unwrap().starts_with(":1."));
        (!REFUSED.lock().unwrap().contains(&action), false, HashMap::new())
    }
}

/// Kills the process it holds.
struct Kill(Child);

impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn sh(command: &str) -> String {
    let out = Command::new("sh").args(["-c", command]).output().unwrap();
    assert!(out.status.success(), "{command}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn wait(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn call<A: serde::Serialize + zbus::zvariant::DynamicType>(
    bus: &Connection,
    method: &str,
    args: &A,
) -> Result<zbus::Message, String> {
    bus.call_method(Some(NAME), PATH, Some(NAME), method, args).map_err(|e| e.to_string())
}

fn status(bus: &Connection) -> HashMap<String, OwnedValue> {
    call(bus, "Status", &()).unwrap().body().deserialize().unwrap()
}

fn exists(program: &str) -> bool {
    Command::new(program).arg("--version").output().is_ok_and(|o| o.status.success())
}

fn has_link() -> bool {
    PathBuf::from("/sys/class/net/radminvpn0").exists()
}

/// The side of the interface that Radmin's bridge holds: whole frames.
struct Tap(std::fs::File);

impl Tap {
    fn attach() -> Self {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open("/dev/net/tun")
            .unwrap();
        unsafe {
            let mut request: libc::ifreq = std::mem::zeroed();
            for (to, from) in request.ifr_name.iter_mut().zip(b"radminvpn0") {
                *to = *from as _;
            }
            request.ifr_ifru.ifru_flags = (libc::IFF_TAP | libc::IFF_NO_PI) as _;
            assert_eq!(libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF as _, &request), 0);
        }
        Self(file)
    }

    /// All UDP packets for this port that come within a moment: source,
    /// destination, content.
    fn udp(&mut self, port: u16) -> Vec<(Ipv4Addr, Ipv4Addr, Vec<u8>)> {
        let ip = |f: &[u8]| Ipv4Addr::new(f[0], f[1], f[2], f[3]);
        let mut found = Vec::new();
        let mut frame = [0; 2000];
        let end = Instant::now() + Duration::from_millis(400);
        while Instant::now() < end {
            let Ok(n) = self.0.read(&mut frame) else {
                std::thread::sleep(Duration::from_millis(5));
                continue;
            };
            let f = &frame[..n];
            if n >= 42 && f[12..14] == [8, 0] && f[23] == 17 && f[36..38] == port.to_be_bytes() {
                assert!(f[0] & 1 == 1, "a frame for everyone");
                found.push((ip(&f[26..]), ip(&f[30..]), f[42..].to_vec()));
            }
        }
        found
    }

    /// A friend's packet arrives.
    fn arrives(&mut self, to: Ipv4Addr, port: u16, payload: &[u8]) {
        let total = 28 + payload.len() as u16;
        let mut ip = vec![0x45, 0, 0, 0, 0, 1, 0, 0, 64, 17, 0, 0, 26, 9, 9, 9];
        ip[2..4].copy_from_slice(&total.to_be_bytes());
        ip.extend(to.octets());
        let sum = ip.chunks(2).map(|w| u32::from(u16::from_be_bytes([w[0], w[1]]))).sum::<u32>();
        let sum = !((sum & 0xffff) + (sum >> 16)) as u16;
        ip[10..12].copy_from_slice(&sum.to_be_bytes());
        let [_, b, c, d] = to.octets();
        let mac = if to.is_multicast() { [1, 0, 0x5e, b & 0x7f, c, d] } else { [0xff; 6] };
        let mut frame = [&mac[..], &[2, 0, 0, 0, 0, 9, 8, 0], &ip].concat();
        for word in [port, port, total - 20, 0] {
            frame.extend(word.to_be_bytes());
        }
        frame.extend(payload);
        self.0.write_all(&frame).unwrap();
    }
}

/// LAN searches on the way to the VPN and back, with a local network and a
/// second one beside it.
fn searches(app: &Connection) {
    let copy = |on: bool| {
        call(app, "SetTuning", &(HashMap::from([("lan_broadcast", Value::from(on))]),)).unwrap();
        assert_eq!(status(app)["lan_broadcast"], OwnedValue::from(on));
    };
    let ip = |s: &str| s.parse::<Ipv4Addr>().unwrap();
    // Without ARP the kernel does not address frames to everyone.
    sh("ip link add wan1 type dummy && ip addr add 198.51.100.2/25 dev wan1 && \
        ip link set wan1 arp on up && ip link set wan0 arp on");
    let mut tap = Tap::attach();
    let routes = sh("ip route");
    let game = UdpSocket::bind("0.0.0.0:6112").unwrap();
    game.set_broadcast(true).unwrap();
    let send = |to: &str, port: u16, what: &str| {
        game.send_to(what.as_bytes(), (ip(to), port)).unwrap();
    };

    send("255.255.255.255", 6112, "off");
    assert_eq!(tap.udp(6112), []);

    copy(true);
    assert_eq!(sh("ip route"), routes, "the local network keeps its own");
    let ours = ip("26.1.2.3");
    send("255.255.255.255", 6112, "everyone");
    // The local networks' own broadcast addresses, one of which looks like any other.
    send("192.0.2.255", 6112, "first");
    send("198.51.100.127", 6112, "second");
    send("239.1.2.3", 6112, "group");
    let all = ip("26.255.255.255");
    assert_eq!(
        tap.udp(6112),
        [
            (ours, ip("255.255.255.255"), b"everyone".to_vec()),
            (ours, all, b"first".to_vec()),
            (ours, all, b"second".to_vec()),
            (ours, ip("239.1.2.3"), b"group".to_vec()),
        ]
    );
    // Not for everyone, though it goes the same way.
    send("192.0.2.77", 6112, "one");
    assert_eq!(tap.udp(6112), []);
    for port in [137, 5353, 57621] {
        send("255.255.255.255", port, "home");
        assert_eq!(tap.udp(port), [], "{port}");
    }
    // The same from every interface, as some games do, is one search.
    for source in ["192.0.2.2", "198.51.100.2"] {
        let each = reusing(ip(source), 6200);
        each.set_broadcast(true).unwrap();
        let name = if source.starts_with("192") { "wan0" } else { "wan1" };
        bind_to(&each, name);
        each.send_to(b"each", (ip("255.255.255.255"), 6201)).unwrap();
    }
    assert_eq!(tap.udp(6201), [(ours, ip("255.255.255.255"), b"each".to_vec())]);

    // Friends search too. The game joined its group on the local network only.
    call(app, "SetFirewall", &(true,)).unwrap();
    game.join_multicast_v4(&ip("239.1.2.3"), &ip("192.0.2.2")).unwrap();
    wait("the group on the VPN", || sh("ip maddr show dev radminvpn0").contains("239.1.2.3"));
    game.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    for to in ["255.255.255.255", "26.255.255.255", "239.1.2.3"] {
        tap.arrives(ip(to), 6112, to.as_bytes());
        let mut buffer = [0; 100];
        let (n, from) = game.recv_from(&mut buffer).expect(to);
        assert_eq!((&buffer[..n], from.ip()), (to.as_bytes(), ip("26.9.9.9").into()));
    }
    // What came from the VPN does not go back there.
    assert_eq!(tap.udp(6112), []);
    game.leave_multicast_v4(&ip("239.1.2.3"), &ip("192.0.2.2")).unwrap();
    wait("the group to end", || !sh("ip maddr show dev radminvpn0").contains("239.1.2.3"));
    call(app, "SetFirewall", &(false,)).unwrap();

    // Radmin sets another address.
    call(app, "FlushAddresses", &()).unwrap();
    send("255.255.255.255", 6112, "no address");
    assert_eq!(tap.udp(6112), []);
    call(app, "AddAddress", &("26.1.2.3",)).unwrap();
    send("255.255.255.255", 6112, "back");
    assert_eq!(tap.udp(6112).len(), 1);

    copy(false);
    std::thread::sleep(Duration::from_millis(300));
    send("255.255.255.255", 6112, "off");
    assert_eq!(tap.udp(6112), []);
    sh("ip link del wan1");
}

/// A UDP socket on a port that others use as well.
/// Ports that stay closed to friends, with the firewall open and with none.
fn blocked_ports(app: &Connection) {
    let mut tap = Tap::attach();
    let ours: Ipv4Addr = "26.1.2.3".parse().unwrap();
    let servers = [27100u16, 27101].map(|port| {
        let socket = UdpSocket::bind(("0.0.0.0", port)).unwrap();
        socket.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
        (port, socket)
    });
    let block = |ports: &[u16]| call(app, "BlockPorts", &(ports.to_vec(),));
    let mut reached = || {
        servers.each_ref().map(|(port, socket)| {
            tap.arrives(ours, *port, b"hello");
            socket.recv(&mut [0; 16]).is_ok()
        })
    };
    call(app, "SetFirewall", &(true,)).unwrap();
    // The interface takes a moment after something attaches.
    (0..50).find(|_| reached() == [true, true]).expect("packets arrive");
    block(&[27100, 8080]).unwrap();
    assert_eq!(reached(), [false, true]);
    // Opening the firewall again does not open them.
    call(app, "SetFirewall", &(true,)).unwrap();
    assert_eq!(reached(), [false, true]);
    block(&[27101]).unwrap();
    assert_eq!(reached(), [true, false]);
    assert_eq!(status(app)["blocked_ports"], OwnedValue::from(1u32));
    // Not a request to close nothing.
    assert!(block(&[0]).is_err());
    assert!(block(&[1; 65]).is_err());
    assert_eq!(reached(), [true, false]);
    block(&[]).unwrap();
    assert_eq!(reached(), [true, true]);
    // `arrives` sends from 26.9.9.9. Ports and peers do not undo each other.
    let peers = |peers: &[&str]| call(app, "BlockPeers", &(peers.to_vec(),));
    peers(&["26.9.9.8"]).unwrap();
    assert_eq!(reached(), [true, true]);
    peers(&["26.9.9.8", "26.9.9.9"]).unwrap();
    assert_eq!(reached(), [false, false]);
    block(&[27100]).unwrap();
    assert_eq!(reached(), [false, false]);
    assert!(sh("nft list ruleset inet").contains("fdfd::1a09:908"));
    assert_eq!(status(app)["blocked_peers"], OwnedValue::from(2u32));
    for bad in [&["10.0.0.1"][..], &["26.1.1.1; flush ruleset"], &["26.1.1.1"; 65]] {
        assert!(peers(bad).is_err());
    }
    peers(&[]).unwrap();
    assert_eq!(reached(), [false, true]);
    block(&[]).unwrap();
    assert_eq!(reached(), [true, true]);
    // A system with iptables only.
    if exists("iptables") {
        let nft = sh("readlink -f \"$(command -v nft)\"");
        sh(&format!("mount --bind /dev/null {nft}"));
        block(&[27100]).unwrap();
        assert_eq!(reached(), [false, true]);
        block(&[27101]).unwrap();
        assert_eq!(reached(), [true, false]);
        peers(&["26.9.9.9"]).unwrap();
        assert_eq!(reached(), [false, false]);
        block(&[]).unwrap();
        assert_eq!(reached(), [false, false]);
        peers(&[]).unwrap();
        assert_eq!(reached(), [true, true]);
        sh(&format!("umount {nft}"));
    }
    call(app, "SetFirewall", &(false,)).unwrap();
}

fn reusing(ip: Ipv4Addr, port: u16) -> UdpSocket {
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0);
        let one = 1i32;
        libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, (&raw const one).cast(), 4);
        let mut address: libc::sockaddr_in = std::mem::zeroed();
        address.sin_family = libc::AF_INET as _;
        address.sin_port = port.to_be();
        address.sin_addr.s_addr = u32::from(ip).to_be();
        assert_eq!(libc::bind(fd, (&raw const address).cast(), size_of_val(&address) as _), 0);
        UdpSocket::from_raw_fd(fd)
    }
}

fn bind_to(socket: &UdpSocket, interface: &str) {
    let name = std::ffi::CString::new(interface).unwrap();
    let length = name.as_bytes().len() as _;
    let set = unsafe {
        libc::setsockopt(socket.as_raw_fd(), libc::SOL_SOCKET, libc::SO_BINDTODEVICE, name.as_ptr().cast(), length)
    };
    assert_eq!(set, 0);
}

/// Starts this test again inside the namespaces.
#[test]
fn sessions() {
    let out = Command::new("unshare")
        .args(["--user", "--map-root-user", "--net", "--mount", "--pid", "--fork", "--kill-child"])
        .args(["sh", "-c", "mount -t sysfs sysfs /sys && mount -t proc proc /proc && exec \"$0\" \"$@\""])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", "inside", "--ignored", "--nocapture"])
        .output()
        .expect("unshare");
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success() && text.contains("1 passed"), "{text}");
}

#[test]
#[ignore = "started by `sessions`, inside its namespaces"]
fn inside() {
    assert!(std::process::id() < 100, "only runs inside the namespaces");
    let dir = std::env::temp_dir().join(format!("linmin-vpnd-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    // A private bind mount ensures no daemon in this test can edit the host file.
    let hosts = dir.join("hosts");
    let original = "127.0.0.1 localhost\n";
    std::fs::write(&hosts, original).unwrap();
    assert!(Command::new("mount").arg("--bind").arg(&hosts).arg("/etc/hosts").status().unwrap().success());
    let records = (vec![("26.0.0.2", "lab.linmin.internal")],);
    let address = format!("unix:path={}/bus", dir.display());
    let config = dir.join("bus.conf");
    std::fs::write(
        &config,
        format!(
            "<busconfig><listen>{address}</listen><policy context=\"default\"><allow own=\"*\"/>\
             <allow send_destination=\"*\"/><allow eavesdrop=\"true\"/></policy></busconfig>"
        ),
    )
    .unwrap();
    let _dbus = Kill(
        Command::new("dbus-daemon")
            .arg(format!("--config-file={}", config.display()))
            .args(["--nofork", "--nopidfile"])
            .stdin(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait("the bus", || dir.join("bus").exists());
    let connect = || Builder::address(address.as_str()).unwrap().build().unwrap();
    let _polkit = Builder::address(address.as_str())
        .unwrap()
        .serve_at("/org/freedesktop/PolicyKit1/Authority", FakePolkit)
        .unwrap()
        .name("org.freedesktop.PolicyKit1")
        .unwrap()
        .build()
        .unwrap();
    sh("ip link set lo up");
    // A strict native firewall and one written by iptables, as ufw does.
    sh("nft add table inet filter; \
        nft 'add chain inet filter input { type filter hook input priority 0; policy drop; }'; \
        nft add rule inet filter input iifname lo accept");
    let iptables = Command::new("iptables").args(["-P", "INPUT", "DROP"]).status().is_ok_and(|s| s.success());
    let rules = || {
        let filter = if iptables { sh("iptables -S INPUT") } else { String::new() };
        // Handles differ from run to run; the rules are what matters.
        (sh("nft list ruleset inet"), filter)
    };
    let untouched = rules();

    let start = || {
        Kill(
            Command::new(env!("CARGO_BIN_EXE_linmin-vpnd"))
                .env("DBUS_SYSTEM_BUS_ADDRESS", &address)
                .stdin(Stdio::null())
                .spawn()
                .unwrap(),
        )
    };
    sh("ip link add radminvpn0 type dummy && ip addr add 192.0.2.10/24 dev radminvpn0");
    let foreign_link = sh("ip -j -4 addr show dev radminvpn0");
    let daemon = start();
    let app = connect();
    let owned = |app: &Connection| {
        zbus::blocking::fdo::DBusProxy::new(app).unwrap().name_has_owner(NAME.try_into().unwrap()).unwrap()
    };
    wait("the daemon", || owned(&app));
    assert_eq!(sh("ip -j -4 addr show dev radminvpn0"), foreign_link);
    assert!(call(&app, "OpenSession", &(MAC,)).unwrap_err().contains("in use"));
    assert_eq!(sh("ip -j -4 addr show dev radminvpn0"), foreign_link);
    sh("ip link del radminvpn0");

    // Nothing without polkit's word, and nothing without a session.
    REFUSED.lock().unwrap().push("io.github.lincastr.linmin-vpn.network".into());
    assert!(call(&app, "OpenSession", &(MAC,)).unwrap_err().contains("AccessDenied"));
    assert!(call(&app, "AddAddress", &("26.1.2.3",)).unwrap_err().contains("AccessDenied"));
    assert!(!has_link());
    REFUSED.lock().unwrap().clear();

    assert!(call(&app, "OpenSession", &("02:3f; reboot",)).is_err());
    assert!(!has_link());
    call(&app, "OpenSession", &(MAC,)).unwrap();
    assert!(sh("ip link show radminvpn0").contains(MAC));
    assert_eq!(sh("cat /proc/sys/net/ipv4/conf/radminvpn0/rp_filter").trim(), "2");
    assert!(sh("ip route").contains("224.0.2.60 dev radminvpn0"));

    call(&app, "AddAddress", &("26.1.2.3",)).unwrap();
    call(&app, "AddAddress", &("26.1.2.3",)).unwrap();
    call(&app, "AddAddress", &("fdfd::1a01:203",)).unwrap();
    for bad in ["8.8.8.8", "2001:db8::1", "26.1.2.3/8", "x"] {
        assert!(call(&app, "AddAddress", &(bad,)).is_err(), "{bad}");
    }
    let addresses = sh("ip addr show radminvpn0");
    assert!(addresses.contains("26.1.2.3/8") && addresses.contains("fdfd::1a01:203/128"), "{addresses}");
    assert!(sh("ip route get 26.9.9.9").contains("dev radminvpn0"));

    // Another client can look, not touch.
    let other = connect();
    assert_eq!(status(&other)["active"], OwnedValue::from(true));
    for (method, args) in [("FlushAddresses", ()), ("CloseSession", ())] {
        assert!(call(&other, method, &args).unwrap_err().contains("AccessDenied"));
    }
    assert!(call(&other, "OpenSession", &(MAC,)).unwrap_err().contains("in use"));

    assert!(call(&other, "SetHosts", &records).unwrap_err().contains("AccessDenied"));
    REFUSED.lock().unwrap().push("io.github.lincastr.linmin-vpn.hosts".into());
    assert!(call(&app, "SetHosts", &records).unwrap_err().contains("AccessDenied"));
    REFUSED.lock().unwrap().clear();
    assert!(call(&app, "SetHosts", &(vec![("192.0.2.1", "lab.linmin.internal")],)).is_err());
    assert!(call(&app, "SetHosts", &(vec![("26.0.0.2", "a.example.org")],)).is_err());
    assert_eq!(std::fs::read_to_string(&hosts).unwrap(), original);
    call(&app, "SetHosts", &records).unwrap();
    assert!(std::fs::read_to_string(&hosts).unwrap().contains("lab.linmin.internal"));
    call(&app, "SetHosts", &(Vec::<(String, String)>::new(),)).unwrap();
    assert_eq!(std::fs::read_to_string(&hosts).unwrap(), original);
    call(&app, "SetHosts", &records).unwrap();

    // Firewall: refused, opened, opened again without piling up, closed.
    REFUSED.lock().unwrap().push("io.github.lincastr.linmin-vpn.firewall".into());
    assert!(call(&app, "SetFirewall", &(true,)).unwrap_err().contains("AccessDenied"));
    assert_eq!(rules(), untouched);
    REFUSED.lock().unwrap().clear();
    for _ in 0..2 {
        let reply = call(&app, "SetFirewall", &(true,)).unwrap();
        let backends: String = reply.body().deserialize().unwrap();
        assert_eq!(backends, if iptables { "iptables + nftables" } else { "nftables" });
    }
    let (native, filter) = rules();
    assert_eq!(native.matches("linmin-vpn").count(), 2, "{native}");
    assert!(native.contains("26.0.0.0/8") && native.contains("1024-65535"), "{native}");
    if iptables {
        assert_eq!(filter.matches("linmin-vpn").count(), 3, "{filter}");
    }
    // Radmin's own port, on the way to the internet only.
    sh("ip link add wan0 type dummy && ip addr add 192.0.2.2/24 dev wan0 && ip link set wan0 up && \
        ip route add default via 192.0.2.1");
    for port in [50000u16, 50001] {
        call(&app, "OpenPorts", &(vec![("tcp", port), ("udp", port)],)).unwrap();
        let (native, filter) = rules();
        assert_eq!(native.matches("\"linmin-vpn-port\"").count(), 2, "{native}");
        assert!(native.contains(&format!("iifname \"wan0\" tcp dport {port}")), "{native}");
        assert!(!iptables || filter.contains(&format!("-i wan0 -p udp -m udp --dport {port}")), "{filter}");
    }
    assert!(call(&app, "OpenPorts", &(vec![("tcp", 22u16)],)).is_err());
    assert!(call(&other, "OpenPorts", &(vec![("tcp", 50000u16)],)).unwrap_err().contains("AccessDenied"));
    call(&app, "SetFirewall", &(false,)).unwrap();
    assert_eq!(rules(), untouched);
    assert!(call(&app, "OpenPorts", &(vec![("tcp", 50000u16)],)).unwrap_err().contains("not open"));

    blocked_ports(&app);
    assert!(call(&other, "BlockPorts", &(vec![8080u16],)).unwrap_err().contains("AccessDenied"));
    assert_eq!(rules(), untouched);

    let tune = |key: &'static str, value: Value<'static>| call(&app, "SetTuning", &(HashMap::from([(key, value)]),));
    tune("mtu", 1380u32.into()).unwrap();
    assert_eq!(status(&app)["mtu"], OwnedValue::from(1380u32));
    assert!(tune("mtu", 9000u32.into()).is_err());
    assert!(tune("mtu", "1380".into()).is_err());
    assert!(tune("gateway", true.into()).is_err());
    // A valid-looking alternative name is still outside the session contract.
    let uplink = sh("ip -j link show dev wan0");
    for name in ["wan0", "lo", "game-vpn", "../tun", "vpn;id"] {
        assert!(tune("interface_name", name.into()).unwrap_err().contains("InvalidArgs"));
        assert!(call(&app, "SetInterfaceName", &(name,)).is_err());
    }
    assert_eq!(sh("ip -j link show dev wan0"), uplink);
    assert!(sh("ip link show dev radminvpn0").contains(MAC));
    searches(&app);
    // Another VPN with a more specific route, and one with a rule of its own.
    sh("ip route add 26.0.0.0/9 dev wan0 && ip route add default dev wan0 table 52 && ip rule add priority 5270 lookup 52");
    assert!(sh("ip route get 26.9.9.9").contains("dev wan0"));
    for _ in 0..2 {
        tune("route_priority", true.into()).unwrap();
        assert!(sh("ip route get 26.9.9.9").contains("dev radminvpn0"));
        assert_eq!(sh("ip rule").matches("lookup 2600").count(), 1);
    }
    // Radmin sets its address anew, and the kernel drops every route meanwhile.
    call(&app, "FlushAddresses", &()).unwrap();
    call(&app, "AddAddress", &("26.1.2.3",)).unwrap();
    assert!(sh("ip route").contains("224.0.2.60 dev radminvpn0"));
    assert!(sh("ip route get 26.9.9.9").contains("dev radminvpn0"));

    // The app says goodbye.
    call(&app, "SetFirewall", &(true,)).unwrap();
    call(&app, "CloseSession", &()).unwrap();
    assert!(!has_link());
    assert_eq!(std::fs::read_to_string(&hosts).unwrap(), original);
    assert!(!sh("ip rule").contains("2600"));
    assert_eq!(rules(), untouched);

    // A competing VPN keeps its routes even if Linmin cannot open its own.
    for destination in ["26.0.0.0/8", "224.0.2.60/32"] {
        sh(&format!("ip route add {destination} dev wan0"));
        let before = sh("ip -j -4 route show table all");
        assert!(call(&app, "OpenSession", &(MAC,)).is_err());
        assert!(!has_link());
        assert_eq!(sh("ip -j -4 route show table all"), before);
        sh(&format!("ip route del {destination} dev wan0"));
    }

    // The conflict can appear between opening the link and assigning its address.
    call(&app, "OpenSession", &(MAC,)).unwrap();
    sh("ip route add 26.0.0.0/8 dev wan0");
    assert!(call(&app, "AddAddress", &("26.1.2.3",)).is_err());
    call(&app, "CloseSession", &()).unwrap();
    assert!(sh("ip route show exact 26.0.0.0/8").contains("dev wan0"));
    sh("ip route del 26.0.0.0/8 dev wan0");

    // Keep an identical legacy rule and other rules at the same priority.
    for foreign_rule in [
        "to 26.0.0.0/8 lookup 2600",
        "to 26.0.0.0/8 lookup 2600 protocol 246",
        "to 26.1.0.0/16 lookup 52",
    ] {
        sh(&format!("ip rule add priority 2600 {foreign_rule}"));
        sh("ip rule add priority 2600 to 26.255.0.0/16 lookup 52");
        let before = sh("ip -j -4 rule show");
        call(&app, "OpenSession", &(MAC,)).unwrap();
        call(&app, "AddAddress", &("26.1.2.3",)).unwrap();
        assert!(tune("route_priority", true.into()).is_err());
        call(&app, "CloseSession", &()).unwrap();
        assert_eq!(sh("ip -j -4 rule show"), before);
        sh(&format!("ip rule del priority 2600 {foreign_rule}"));
        sh("ip rule del priority 2600 to 26.255.0.0/16 lookup 52");
    }
    sh("ip route add 26.0.0.0/8 dev wan0 table 2600");
    let before = sh("ip -j -4 route show table 2600");
    call(&app, "OpenSession", &(MAC,)).unwrap();
    call(&app, "AddAddress", &("26.1.2.3",)).unwrap();
    assert!(tune("route_priority", true.into()).is_err());
    call(&app, "CloseSession", &()).unwrap();
    assert_eq!(sh("ip -j -4 route show table 2600"), before);
    sh("ip route del 26.0.0.0/8 dev wan0 table 2600");

    call(&app, "OpenSession", &(MAC,)).unwrap();
    sh("ip link del radminvpn0 && ip link add radminvpn0 type dummy");
    let replaced = sh("ip -j link show dev radminvpn0");
    assert!(call(&app, "AddAddress", &("26.1.2.3",)).is_err());
    call(&app, "CloseSession", &()).unwrap();
    assert_eq!(sh("ip -j link show dev radminvpn0"), replaced);
    sh("ip link del radminvpn0");

    // Tuning.
    // The app crashes.
    let crashing = connect();
    call(&crashing, "OpenSession", &(MAC,)).unwrap();
    call(&crashing, "SetFirewall", &(true,)).unwrap();
    call(&crashing, "BlockPorts", &(vec![8080u16],)).unwrap();
    assert!(rules().0.contains("linmin_vpn"));
    call(&crashing, "SetHosts", &records).unwrap();
    crashing.close().unwrap();
    wait("the cleanup after a crash", || !has_link());
    assert_eq!(rules(), untouched);

    assert_eq!(std::fs::read_to_string(&hosts).unwrap(), original);
    // The daemon crashes, and the next one cleans up.
    call(&app, "OpenSession", &(MAC,)).unwrap();
    call(&app, "AddAddress", &("26.1.2.3",)).unwrap();
    tune("route_priority", true.into()).unwrap();
    sh("ip route add 26.9.9.0/24 dev wan0 table 2600 && ip rule add priority 2600 to 26.1.0.0/16 lookup 52");
    call(&app, "SetFirewall", &(true,)).unwrap();
    call(&app, "BlockPorts", &(vec![8080u16],)).unwrap();
    call(&app, "SetHosts", &records).unwrap();
    drop(daemon);
    assert!(has_link());
    assert_ne!(rules(), untouched);
    let daemon = start();
    wait("the new daemon", || owned(&app));
    assert!(!has_link());
    assert_eq!(std::fs::read_to_string(&hosts).unwrap(), original);
    assert!(sh("ip route show table 2600").contains("26.9.9.0/24 dev wan0"));
    let remaining_rule = sh("ip rule show priority 2600");
    assert!(remaining_rule.contains("lookup 52") && !remaining_rule.contains("lookup 2600"));
    assert_eq!(rules(), untouched);

    // The system stops it in the middle of a session.
    call(&app, "OpenSession", &(MAC,)).unwrap();
    call(&app, "SetFirewall", &(true,)).unwrap();
    unsafe { libc::kill(daemon.0.id() as i32, libc::SIGTERM) };
    wait("the daemon to stop", || !owned(&app) && !has_link());
    assert_eq!(rules(), untouched);
    std::fs::remove_dir_all(&dir).unwrap();
}
