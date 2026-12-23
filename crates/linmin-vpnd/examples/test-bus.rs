//! `test-bus DIR COMMAND…` runs COMMAND with a private system bus in DIR, on
//! which linmin-vpnd is served and polkit says yes to everything.
//!
//! For tests and development, inside `unshare --user --map-root-user --net`:
//! linmin-vpnd really changes the network it runs in.

use std::collections::HashMap;
use std::process::Command;
use std::time::Duration;

use zbus::zvariant::OwnedValue;

struct YesPolkit;

#[zbus::interface(name = "org.freedesktop.PolicyKit1.Authority")]
impl YesPolkit {
    fn check_authorization(
        &self,
        _subject: (String, HashMap<String, OwnedValue>),
        _action: String,
        _details: HashMap<String, String>,
        _flags: u32,
        _cancellation: String,
    ) -> (bool, bool, HashMap<String, String>) {
        (true, false, HashMap::new())
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [dir, command, rest @ ..] = &args[..] else { panic!("usage: test-bus DIR COMMAND…") };
    let vpnd = std::env::current_exe().unwrap().with_file_name("../linmin-vpnd");
    let address = format!("unix:path={dir}/bus");
    let config = format!("{dir}/bus.conf");
    // The bus starts the daemon on demand, as on a real system. Without a
    // setuid helper it only does that on a bus of type session.
    std::fs::write(
        &config,
        format!(
            "<busconfig><type>session</type><listen>{address}</listen><servicedir>{dir}</servicedir>\
             <policy context=\"default\"><allow own=\"*\"/><allow send_destination=\"*\"/>\
             <allow eavesdrop=\"true\"/></policy></busconfig>"
        ),
    )
    .unwrap();
    std::fs::write(
        format!("{dir}/io.github.lincastr.LinminVpn1.service"),
        format!("[D-BUS Service]\nName=io.github.lincastr.LinminVpn1\nExec={}\n", vpnd.display()),
    )
    .unwrap();
    let mut dbus = Command::new("dbus-daemon")
        .args([format!("--config-file={config}").as_str(), "--nofork", "--nopidfile"])
        .env("DBUS_SYSTEM_BUS_ADDRESS", &address)
        .spawn()
        .unwrap();
    while !std::path::Path::new(&format!("{dir}/bus")).exists() {
        std::thread::sleep(Duration::from_millis(20));
    }
    let _polkit = zbus::blocking::connection::Builder::address(address.as_str())
        .unwrap()
        .serve_at("/org/freedesktop/PolicyKit1/Authority", YesPolkit)
        .unwrap()
        .name("org.freedesktop.PolicyKit1")
        .unwrap()
        .build()
        .unwrap();
    let status = Command::new(command).args(rest).env("DBUS_SYSTEM_BUS_ADDRESS", &address).status().unwrap();
    let _ = dbus.kill();
    let _ = dbus.wait();
    std::process::exit(status.code().unwrap_or(1));
}
