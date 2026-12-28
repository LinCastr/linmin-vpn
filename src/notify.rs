//! One desktop notification, for when no window or tray icon is left to say it.

use std::collections::HashMap;

use zbus::zvariant::Value;

/// Best effort: a session without a notification service just stays quiet.
pub fn send(text: &str) {
    if let Err(e) = try_send(text) {
        eprintln!("linmin-vpn: notification: {e}");
    }
}

fn try_send(text: &str) -> anyhow::Result<()> {
    if cfg!(target_os = "macos") {
        // The text is an argument, so nothing in it can run.
        let script = "on run argv\ndisplay notification (item 1 of argv) with title \"Linmin VPN\"\nend run";
        std::process::Command::new("osascript").args(["-e", script, text]).output()?;
        return Ok(());
    }
    let hints = HashMap::from([("desktop-entry", Value::from("linmin-vpn"))]);
    let actions: &[&str] = &[];
    zbus::blocking::Connection::session()?.call_method(
        Some("org.freedesktop.Notifications"),
        "/org/freedesktop/Notifications",
        Some("org.freedesktop.Notifications"),
        "Notify",
        &("Linmin VPN", 0u32, "linmin-vpn", "Linmin VPN", text, actions, hints, -1i32),
    )?;
    Ok(())
}
