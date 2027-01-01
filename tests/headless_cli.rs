#![cfg(not(feature = "desktop"))]

use std::io::Write;
use std::os::unix::net::UnixListener;
use std::process::{Command, Output, Stdio};

use linmin_ipc::{Network, NetworkId, Phase, Request, Response, Snapshot, read_message, write_message};

#[test]
fn manages_networks_without_a_desktop_session() {
    let runtime = std::env::temp_dir().join(format!("linmin-cli-{}", std::process::id()));
    std::fs::create_dir(&runtime).unwrap();
    std::fs::create_dir(runtime.join("linmin-vpn")).unwrap();
    let run = |args: &[&str], input: Option<&str>| -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_linmin-vpn"))
            .args(args)
            .env("XDG_RUNTIME_DIR", &runtime)
            .env("XDG_CONFIG_HOME", &runtime)
            .env("LC_ALL", "C")
            .env_remove("DISPLAY")
            .env_remove("WAYLAND_DISPLAY")
            .env_remove("DBUS_SESSION_BUS_ADDRESS")
            .stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        if let Some(input) = input {
            child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
        }
        child.wait_with_output().unwrap()
    };
    let cli = |args: &[&str], input: Option<&str>| -> Output {
        let output = run(args, input);
        assert!(output.status.success(), "{args:?}: {}", String::from_utf8_lossy(&output.stderr));
        output
    };
    let status = || -> serde_json::Value { serde_json::from_slice(&cli(&["status", "--json"], None).stdout).unwrap() };
    let status_text = || String::from_utf8(cli(&["status"], None).stdout).unwrap();
    assert_eq!(cli(&[], None).stdout, cli(&["--help"], None).stdout);
    assert!(!run(&["hosts", "on", "example.org"], None).status.success());
    if cfg!(target_os = "linux") {
        cli(&["hosts", "on", "Team.internal"], None);
        assert!(cli(&["hosts", "preview"], None).stdout.starts_with(b"enabled team.internal"));
        assert!(cli(&["hosts", "off"], None).stdout.starts_with(b"disabled team.internal"));
    }
    assert_eq!(status()["phase"], "off");
    assert_eq!(status_text(), "VPN             Off\n");
    for command in ["create", "join", "connect", "disconnect"] {
        let output = run(&[command, "Friends LAN"], None);
        assert_eq!(output.status.code(), Some(1));
        assert_eq!(output.stderr, b"linmin-vpn: The VPN is off. Run `linmin-vpn up` first.\n");
    }

    assert!(!run(&["broadcast", "include"], None).status.success());
    assert!(!run(&["broadcast", "exclude", "0"], None).status.success());
    cli(&["broadcast", "include", "8", "7", "7"], None);
    let saved: serde_json::Value = serde_json::from_slice(&cli(&["broadcast"], None).stdout).unwrap();
    assert_eq!(saved, serde_json::json!({"mode": "include", "peers": [7, 8]}));
    cli(&["broadcast", "all"], None);

    let listener = UnixListener::bind(runtime.join("linmin-vpn/supervisor.sock")).unwrap();
    let created = NetworkId([1; 16]);
    let joined = NetworkId([2; 16]);
    let supervisor = std::thread::spawn(move || {
        let mut snap = Snapshot { alias: "server".into(), networks: Some(vec![]), ..Snapshot::default() };
        let mut stopped = false;
        for mut stream in listener.incoming().map(Result::unwrap) {
            // The client's liveness probe connects and closes without sending a request.
            let Ok(request) = read_message::<Request>(&stream) else { continue };
            let response = match request {
                Request::Hello => Response::Hello { version: env!("CARGO_PKG_VERSION").into() },
                Request::SetServer(choice) => {
                    snap.server = Some(match choice {
                        Some(c) => {
                            assert!(c.modulus.is_absolute());
                            linmin_ipc::Server { custom: true, endpoint: std::net::SocketAddrV4::new(c.host, c.port) }
                        }
                        None => linmin_ipc::Server { custom: false, endpoint: "192.0.2.1:17301".parse().unwrap() },
                    });
                    Response::Done
                }
                Request::Start(_) => {
                    snap.phase = Phase::On;
                    snap.ip = Some([26, 0, 0, 1].into());
                    Response::Done
                }
                Request::Snapshot => Response::Snapshot(Box::new(snap.clone())),
                Request::CreateNetwork { name, password, allow_without_password } => {
                    assert_eq!((name.as_str(), password.as_str(), allow_without_password), ("Server LAN", "test-password", false));
                    snap.networks.as_mut().unwrap().push(Network { id: created, name, ..Network::default() });
                    Response::Done
                }
                Request::JoinNetwork { name, password, public } => {
                    assert_eq!((name.as_str(), password.as_str(), public), ("Friends LAN", "test-password", false));
                    snap.networks.as_mut().unwrap().push(Network { id: joined, name, ..Network::default() });
                    Response::Done
                }
                Request::SetNetworkEnabled { id, enabled } => {
                    assert_eq!(id, joined);
                    snap.networks.as_mut().unwrap().iter_mut().find(|network| network.id == id).unwrap().disabled = !enabled;
                    Response::Done
                }
                Request::Stop => {
                    snap.phase = Phase::Off;
                    stopped = true;
                    Response::Done
                }
                other => panic!("unexpected request {other:?}"),
            };
            write_message(&mut stream, &response).unwrap();
            if stopped && matches!(response, Response::Snapshot(_)) {
                break;
            }
        }
    });

    assert!(!run(&["server", "set", "example.org", "18301", "public.bin"], None).status.success());
    cli(&["server", "set", "192.0.2.3", "18301", "public.bin"], None);
    assert_eq!(cli(&["server", "status"], None).stdout, b"custom 192.0.2.3:18301\n");
    assert_eq!(cli(&["server", "official"], None).stdout, b"official 192.0.2.1:17301\n");
    assert_eq!(cli(&["up"], None).stdout, b"VPN address: 26.0.0.1\n");
    cli(&["create", "Server LAN"], Some("test-password\n"));
    cli(&["join", "Friends LAN"], Some("test-password\n"));
    cli(&["disconnect", "friends lan"], None);
    let snap = status();
    assert_eq!(snap["phase"], "on");
    assert_eq!(snap["networks"][0]["disabled"], false);
    assert_eq!(snap["networks"][1]["disabled"], true);
    let text = status_text();
    assert!(text.contains("VPN             Connected\n"));
    assert!(text.contains("  Server LAN  0/0\n"));
    assert!(text.contains("  Friends LAN  0/0  disabled\n"));
    let plain = String::from_utf8(cli(&["networks"], None).stdout).unwrap();
    assert_eq!(plain, "Server LAN  0/0\nFriends LAN  0/0  disabled\n");
    let with_ids = String::from_utf8(cli(&["networks", "--ids"], None).stdout).unwrap();
    assert_eq!(with_ids, format!("Server LAN  0/0  [{created}]\nFriends LAN  0/0  disabled  [{joined}]\n"));
    cli(&["connect", &joined.to_string()], None);
    assert_eq!(status()["networks"][1]["disabled"], false);
    cli(&["down"], None);
    supervisor.join().unwrap();
    assert_eq!(status()["phase"], "off");
    std::fs::remove_dir_all(runtime).unwrap();
}
