//! One desktop notification, for when no window or tray icon is left to say it.

use std::collections::HashMap;

use zbus::zvariant::Value;

/// Best effort: a session without a notification service just stays quiet.
pub fn send(text: &str) {
    if let Err(e) = try_send(text) {
        eprintln!("linmin-vpn: notification: {e}");
    }
}

fn try_send(text: &str) -> zbus::Result<()> {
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
