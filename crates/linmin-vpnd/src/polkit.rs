//! Asks polkit whether a caller may do something.

use std::collections::HashMap;

use zbus::zvariant::Value;

pub const HOSTS: &str = "io.github.lincastr.linmin-vpn.hosts";
pub const NETWORK: &str = "io.github.lincastr.linmin-vpn.network";
pub const FIREWALL: &str = "io.github.lincastr.linmin-vpn.firewall";

/// The subject is the caller's bus name, which polkit resolves itself: unlike a
/// process id it cannot be reused by someone else in the meantime.
pub async fn check(bus: &zbus::Connection, sender: &str, action: &str) -> zbus::fdo::Result<()> {
    const ALLOW_USER_INTERACTION: u32 = 1;
    let subject = ("system-bus-name", HashMap::from([("name", Value::from(sender))]));
    let details: HashMap<&str, &str> = HashMap::new();
    let reply = bus
        .call_method(
            Some("org.freedesktop.PolicyKit1"),
            "/org/freedesktop/PolicyKit1/Authority",
            Some("org.freedesktop.PolicyKit1.Authority"),
            "CheckAuthorization",
            &(subject, action, details, ALLOW_USER_INTERACTION, ""),
        )
        .await
        .map_err(|e| zbus::fdo::Error::AuthFailed(format!("polkit: {e}")))?;
    let (authorized, _challenge, _details): (bool, bool, HashMap<String, String>) =
        reply.body().deserialize()?;
    if authorized {
        Ok(())
    } else {
        Err(zbus::fdo::Error::AccessDenied(format!("polkit did not authorize {action}")))
    }
}
