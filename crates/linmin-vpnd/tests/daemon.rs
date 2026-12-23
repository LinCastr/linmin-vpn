//! The real daemon on a private bus, with a stand-in for polkit, in user and
//! network namespaces of its own. Being root there is being root over nothing
//! else, so this needs no privileges and cannot touch the machine's network.

use std::collections::HashMap;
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

fn has_link() -> bool {
    PathBuf::from("/sys/class/net/radminvpn0").exists()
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
        (sh("nft list table inet filter"), filter)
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
    let daemon = start();
    let app = connect();
    let owned = |app: &Connection| {
        zbus::blocking::fdo::DBusProxy::new(app).unwrap().name_has_owner(NAME.try_into().unwrap()).unwrap()
    };
    wait("the daemon", || owned(&app));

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
    assert_eq!(sh("cat /proc/sys/net/ipv4/conf/radminvpn0/rp_filter").trim(), "0");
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

    // Tuning.
    let tune = |key: &'static str, value: Value<'static>| call(&app, "SetTuning", &(HashMap::from([(key, value)]),));
    tune("mtu", 1380u32.into()).unwrap();
    assert_eq!(status(&app)["mtu"], OwnedValue::from(1380u32));
    assert!(tune("mtu", 9000u32.into()).is_err());
    assert!(tune("mtu", "1380".into()).is_err());
    assert!(tune("gateway", true.into()).is_err());
    tune("lan_broadcast", true.into()).unwrap();
    assert!(sh("ip route").contains("224.0.0.0/4 dev radminvpn0"));
    tune("lan_broadcast", false.into()).unwrap();
    // Another VPN with a more specific route, and one with a rule of its own.
    sh("ip route add 26.0.0.0/9 dev wan0 && ip route add default dev wan0 table 52 && ip rule add priority 5270 lookup 52");
    assert!(sh("ip route get 26.9.9.9").contains("dev wan0"));
    for _ in 0..2 {
        tune("route_priority", true.into()).unwrap();
        assert!(sh("ip route get 26.9.9.9").contains("dev radminvpn0"));
        assert_eq!(sh("ip rule").matches("lookup 2600").count(), 1);
    }
    // Radmin sets its address anew, and the kernel drops every route meanwhile.
    tune("lan_broadcast", true.into()).unwrap();
    call(&app, "FlushAddresses", &()).unwrap();
    call(&app, "AddAddress", &("26.1.2.3",)).unwrap();
    let routes = sh("ip route");
    assert!(routes.contains("224.0.2.60 dev radminvpn0") && routes.contains("224.0.0.0/4 dev radminvpn0"), "{routes}");
    assert!(sh("ip route get 26.9.9.9").contains("dev radminvpn0"));
    tune("lan_broadcast", false.into()).unwrap();
    assert!(!sh("ip route").contains("224.0.0.0/4"));

    // The app says goodbye.
    call(&app, "SetFirewall", &(true,)).unwrap();
    call(&app, "CloseSession", &()).unwrap();
    assert!(!has_link());
    assert!(!sh("ip rule").contains("2600"));
    assert_eq!(rules(), untouched);

    // The app crashes.
    let crashing = connect();
    call(&crashing, "OpenSession", &(MAC,)).unwrap();
    call(&crashing, "SetFirewall", &(true,)).unwrap();
    crashing.close().unwrap();
    wait("the cleanup after a crash", || !has_link());
    assert_eq!(rules(), untouched);

    // The daemon crashes, and the next one cleans up.
    call(&app, "OpenSession", &(MAC,)).unwrap();
    call(&app, "SetFirewall", &(true,)).unwrap();
    drop(daemon);
    assert!(has_link());
    assert_ne!(rules(), untouched);
    let daemon = start();
    wait("the new daemon", || owned(&app));
    assert!(!has_link());
    assert_eq!(rules(), untouched);

    // The system stops it in the middle of a session.
    call(&app, "OpenSession", &(MAC,)).unwrap();
    call(&app, "SetFirewall", &(true,)).unwrap();
    unsafe { libc::kill(daemon.0.id() as i32, libc::SIGTERM) };
    wait("the daemon to stop", || !owned(&app) && !has_link());
    assert_eq!(rules(), untouched);
    std::fs::remove_dir_all(&dir).unwrap();
}
