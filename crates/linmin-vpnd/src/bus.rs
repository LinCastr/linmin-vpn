//! The D-Bus interface, and the life of a session.
//!
//! A session belongs to the bus connection that opened it. When that connection
//! goes away, whether it said goodbye or crashed, everything is put back.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use zbus::blocking::fdo::DBusProxy as DBusProxyBlocking;
use zbus::fdo::{self, DBusProxy};
use zbus::message::Header;
use zbus::zvariant::{OwnedValue, Value};

use crate::searches::{Address, Copier};
use crate::{firewall, link, polkit};

const NAME: &str = "io.github.lincastr.LinminVpn1";
const PATH: &str = "/io/github/lincastr/LinminVpn1";
/// Radmin uses one or two.
const MAX_PORTS: usize = 8;
const MAX_BLOCKED: usize = 64;
const IDLE_EXIT: Duration = Duration::from_secs(60);

#[derive(Default)]
struct State {
    session: Option<Session>,
    /// Someone is being asked for a password.
    asking: u32,
    last_call: Option<Instant>,
}

struct Session {
    owner: String,
    hosts_authorized: bool,
    link_index: i32,
    firewall: Option<firewall::Opened>,
    /// Radmin's, for `searches`.
    address: Address,
    /// Copies LAN searches to the VPN while it is there.
    searches: Option<Copier>,
    /// What is kept away from this machine.
    blocked_ports: Vec<u16>,
    blocked_peers: Vec<Ipv4Addr>,
}

struct Daemon {
    /// Set only by the OpenWrt procd service.
    router_uid: Option<u32>,
    state: Arc<Mutex<State>>,
    /// For calls to other services. Not the connection that serves ours, whose
    /// executor runs the methods below and would wait for itself.
    tools: zbus::blocking::Connection,
}

fn failed(e: anyhow::Error) -> fdo::Error {
    fdo::Error::Failed(format!("{e:#}"))
}

impl Daemon {
    async fn authorize(&self, bus: &zbus::Connection, sender: &str, action: &str) -> fdo::Result<()> {
        self.state.lock().unwrap().asking += 1;
        let answer = polkit::check(bus, sender, action).await;
        let mut s = self.state.lock().unwrap();
        s.asking -= 1;
        s.last_call = Some(Instant::now());
        answer
    }

    /// Runs `f` on the caller's own session.
    fn own<T>(&self, header: &Header<'_>, f: impl FnOnce(&mut Session) -> Result<T>) -> fdo::Result<T> {
        let mut s = self.state.lock().unwrap();
        s.last_call = Some(Instant::now());
        match &mut s.session {
            Some(session) if session.owner == sender(header)? => {
                if link::owned_index() != Some(session.link_index) {
                    return Err(fdo::Error::Failed("the session's interface is gone".into()));
                }
                f(session).map_err(failed)
            }
            _ => Err(fdo::Error::AccessDenied("the session is not yours".into())),
        }
    }
}

fn sender(header: &Header<'_>) -> fdo::Result<String> {
    header.sender().map(|s| s.to_string()).ok_or_else(|| fdo::Error::AccessDenied("no sender".into()))
}

#[zbus::interface(name = "io.github.lincastr.LinminVpn1")]
impl Daemon {
    /// Creates the interface for the caller. Needs the `network` authorization.
    async fn open_session(
        &self,
        mac: String,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] bus: &zbus::Connection,
    ) -> fdo::Result<()> {
        let sender = sender(&header)?;
        if self.router_uid.is_none() {
            self.authorize(bus, &sender, polkit::NETWORK).await?;
        }
        let proxy = DBusProxy::new(bus).await?;
        let name = zbus::names::BusName::try_from(sender.as_str())
            .map_err(|e| fdo::Error::InvalidArgs(e.to_string()))?;
        let uid = proxy.get_connection_unix_user(name.clone()).await?;
        if self.router_uid.is_some_and(|expected| uid != expected) {
            return Err(fdo::Error::AccessDenied("requires the linmin account".into()));
        }
        {
            let mut s = self.state.lock().unwrap();
            if s.session.as_ref().is_some_and(|x| x.owner != sender) || link::busy() {
                return Err(fdo::Error::LimitsExceeded(format!("{} is in use", link::DEV)));
            }
            end(&mut s, &self.tools);
            let link_index = link::open(uid, &mac).map_err(failed)?;
            s.session = Some(Session {
                owner: sender.clone(),
                hosts_authorized: false,
                link_index,
                firewall: None,
                address: Address::default(),
                searches: None,
                blocked_ports: Vec::new(),
                blocked_peers: Vec::new(),
            });
        }
        // It may have left during the password dialog, before there was a
        // session for `watch_owner` to end.
        if !proxy.name_has_owner(name).await? {
            let mut s = self.state.lock().unwrap();
            if s.session.as_ref().is_some_and(|session| session.owner == sender) {
                end(&mut s, &self.tools);
            }
        }
        Ok(())
    }

    /// Adds a Radmin address: IPv4 in 26.0.0.0/8, or a private IPv6.
    fn add_address(&self, address: &str, #[zbus(header)] header: Header<'_>) -> fdo::Result<()> {
        let ip: IpAddr = address.parse().map_err(|_| fdo::Error::InvalidArgs("not an address".into()))?;
        self.own(&header, |session| match ip {
            IpAddr::V4(ip) => {
                link::add_v4(ip)?;
                session.address.set(Some(ip));
                // Flushing the old address took this route along.
                if link::prioritized() {
                    link::prioritize(true)?;
                }
                Ok(())
            }
            IpAddr::V6(ip) => link::add_v6(ip),
        })
    }

    fn flush_addresses(&self, #[zbus(header)] header: Header<'_>) -> fdo::Result<()> {
        self.own(&header, |session| {
            session.address.set(None);
            link::flush()
        })
    }

    /// The session owner needs independent administrator consent. Never
    /// prompt again for roster changes or cleanup during this session.
    async fn set_hosts(
        &self,
        entries: Vec<(String, String)>,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] bus: &zbus::Connection,
    ) -> fdo::Result<()> {
        let (index, allowed) = self.own(&header, |s| Ok((s.link_index, s.hosts_authorized)))?;
        if entries.is_empty() && !allowed {
            return Ok(());
        }
        crate::hosts::validate(&entries).map_err(|e| fdo::Error::InvalidArgs(e.to_string()))?;
        if !entries.is_empty() {
            if self.router_uid.is_some() {
                return Err(fdo::Error::AccessDenied("local peer hostnames require Polkit".into()));
            }
            crate::hosts::check_supported().map_err(|e| fdo::Error::Failed(e.to_string()))?;
        }
        if !allowed {
            self.authorize(bus, &sender(&header)?, polkit::HOSTS).await?;
        }
        self.own(&header, |s| {
            anyhow::ensure!(s.link_index == index, "VPN session changed");
            s.hosts_authorized = true;
            crate::hosts::apply(&entries)
        })
    }

    /// Opens or closes the firewall for Radmin peers and says which firewall
    /// that was. Needs the `firewall` authorization.
    async fn set_firewall(
        &self,
        open: bool,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] bus: &zbus::Connection,
    ) -> fdo::Result<String> {
        self.own(&header, |_| Ok(()))?;
        if open {
            if self.router_uid.is_some() {
                return Err(fdo::Error::AccessDenied("manage incoming connections with fw4".into()));
            }
            self.authorize(bus, &sender(&header)?, polkit::FIREWALL).await?;
        }
        self.own(&header, |session| {
            if open {
                if let Some(old) = session.firewall.as_mut() {
                    firewall::end(&self.tools, old)?;
                    session.firewall = None;
                }
                let opened = firewall::open(&self.tools)?;
                let text = opened.describe();
                session.firewall = Some(opened);
                return Ok(text);
            }
            if let Some(opened) = session.firewall.as_mut() {
                firewall::end(&self.tools, opened)?;
            } else {
                // A failed open can leave rules even without an Opened value.
                firewall::close(&self.tools)?;
            }
            session.firewall = None;
            Ok(String::new())
        })
    }

    /// Opens Radmin's own ports, for direct connections, instead of the ones
    /// from an earlier call. Needs an open firewall, and closes with it.
    fn open_ports(&self, ports: Vec<(String, u16)>, #[zbus(header)] header: Header<'_>) -> fdo::Result<()> {
        let ports = ports
            .iter()
            .take(MAX_PORTS)
            .map(|(protocol, number)| firewall::Port::new(protocol, *number))
            .collect::<Result<Vec<_>>>()
            .map_err(|e| fdo::Error::InvalidArgs(e.to_string()))?;
        self.own(&header, |session| {
            let opened = session.firewall.as_mut().context("the firewall is not open")?;
            firewall::open_ports(&self.tools, opened, &ports)
        })
    }

    /// Keeps peers away from these TCP and UDP ports, instead of the ones from an
    /// earlier call and whether or not the firewall is open.
    fn block_ports(&self, ports: Vec<u16>, #[zbus(header)] header: Header<'_>) -> fdo::Result<()> {
        if ports.len() > MAX_BLOCKED || ports.contains(&0) {
            return Err(fdo::Error::InvalidArgs(format!("up to {MAX_BLOCKED} ports from 1 to 65535")));
        }
        self.own(&header, |session| {
            firewall::block(&ports, &session.blocked_peers)?;
            session.blocked_ports = ports;
            Ok(())
        })
    }

    /// Drops everything these peers send, instead of the ones from an earlier
    /// call. By their address on the VPN, which only Radmin's servers give out.
    fn block_peers(&self, peers: Vec<String>, #[zbus(header)] header: Header<'_>) -> fdo::Result<()> {
        let parsed: Option<Vec<Ipv4Addr>> = peers.iter().map(|p| p.parse().ok()).collect();
        let peers = parsed
            .filter(|peers| peers.len() <= MAX_BLOCKED && peers.iter().all(|p| p.octets()[0] == 26))
            .ok_or_else(|| fdo::Error::InvalidArgs(format!("up to {MAX_BLOCKED} addresses in 26.0.0.0/8")))?;
        self.own(&header, |session| {
            firewall::block(&session.blocked_ports, &peers)?;
            session.blocked_peers = peers;
            Ok(())
        })
    }

    /// Adjusts the network for this session: `mtu` (u), `lan_broadcast` (b), and
    /// `route_priority` (b), which puts the VPN's route before any other.
    fn set_tuning(
        &self,
        options: HashMap<String, OwnedValue>,
        #[zbus(header)] header: Header<'_>,
    ) -> fdo::Result<()> {
        let invalid = |key: &str| fdo::Error::InvalidArgs(format!("option {key}"));
        let (mut mtu, mut broadcast, mut priority) = (None, None, None);
        for (key, value) in &options {
            match key.as_str() {
                "mtu" => mtu = Some(u32::try_from(value).map_err(|_| invalid(key))?),
                "lan_broadcast" => broadcast = Some(bool::try_from(value).map_err(|_| invalid(key))?),
                "route_priority" => priority = Some(bool::try_from(value).map_err(|_| invalid(key))?),
                _ => return Err(invalid(key)),
            }
        }
        self.own(&header, |session| {
            if let Some(mtu) = mtu {
                link::set_mtu(mtu)?;
            }
            if let Some(on) = broadcast {
                session.searches = if on { Some(Copier::start(session.address.clone())?) } else { None };
            }
            if let Some(on) = priority {
                link::route()?;
                link::prioritize(on)?;
            }
            Ok(())
        })
    }

    fn close_session(&self, #[zbus(header)] header: Header<'_>) -> fdo::Result<()> {
        let owner = sender(&header)?;
        let mut s = self.state.lock().unwrap();
        s.last_call = Some(Instant::now());
        if s.session.as_ref().is_none_or(|session| session.owner != owner) {
            return Err(fdo::Error::AccessDenied("the session is not yours".into()));
        }
        end(&mut s, &self.tools);
        Ok(())
    }

    /// What is in place now. Open to everyone; it names no user.
    fn status(&self) -> HashMap<String, Value<'static>> {
        let mut s = self.state.lock().unwrap();
        s.last_call = Some(Instant::now());
        let mut out: HashMap<String, Value<'static>> = HashMap::new();
        out.insert("version".into(), env!("CARGO_PKG_VERSION").into());
        out.insert("active".into(), s.session.is_some().into());
        if let Some(session) = &s.session {
            let firewall = session.firewall.as_ref().map(firewall::Opened::describe);
            out.insert("firewall".into(), firewall.unwrap_or_default().into());
            out.insert("blocked_ports".into(), (session.blocked_ports.len() as u32).into());
            out.insert("blocked_peers".into(), (session.blocked_peers.len() as u32).into());
            out.insert("lan_broadcast".into(), session.searches.is_some().into());
            out.insert("mtu".into(), link::mtu().unwrap_or_default().into());
        }
        out
    }
}

/// Puts everything back.
fn end(s: &mut State, tools: &zbus::blocking::Connection) {
    if let Some(session) = s.session.take() {
        if session.hosts_authorized {
            firewall::log_cleanup(crate::hosts::apply(&[]));
        }
        firewall::log_cleanup(match session.firewall {
            Some(mut opened) => firewall::end(tools, &mut opened),
            None => firewall::close(tools),
        });
        firewall::unblock();
        link::close(session.link_index);
    }
}

extern "C" fn on_signal(_: libc::c_int) {
    TERMINATED.store(true, std::sync::atomic::Ordering::Relaxed);
}

static TERMINATED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn serve() -> Result<()> {
    serve_for(None)
}

// OpenWrt uses local accounts. Fail closed if the dedicated account is
// missing or shares a UID with another account (including root).
fn router_uid(passwd: &str) -> Result<u32> {
    let accounts = passwd.lines().filter_map(|line| {
        let mut fields = line.split(':');
        Some((fields.next()?, fields.nth(1)?.parse::<u32>().ok()?))
    });
    let (_, uid) = accounts.clone().find(|(name, _)| *name == "linmin").context("missing linmin account")?;
    anyhow::ensure!(uid != 0 && accounts.filter(|(name, id)| *name == "linmin" || *id == uid).count() == 1,
        "linmin must have a unique non-root UID");
    Ok(uid)
}

#[test]
fn dedicated_account_only() {
    assert_eq!(router_uid("root:x:0:0\nlinmin:x:123:123").unwrap(), 123);
    for invalid in ["", "linmin:x:0:0", "linmin:x:12:12\nother:x:12:12", "linmin:x:bad:12"] {
        assert!(router_uid(invalid).is_err());
    }
}

pub fn serve_openwrt() -> Result<()> {
    let uid = router_uid(&std::fs::read_to_string("/etc/passwd")?)?;
    serve_for(Some(uid))
}

fn serve_for(router_uid: Option<u32>) -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        anyhow::bail!("must run as root; the system bus starts it when needed");
    }
    let handler = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
    unsafe {
        libc::signal(libc::SIGTERM, handler);
        libc::signal(libc::SIGINT, handler);
    }
    let tools = zbus::blocking::Connection::system().context("system bus")?;
    // A crash may have left rules and an interface behind.
    if !link::busy() {
        firewall::log_cleanup(crate::hosts::recover());
        firewall::log_cleanup(firewall::close(&tools));
        firewall::unblock();
        if let Some(index) = link::owned_index() {
            link::close(index);
        }
    }
    let state = Arc::new(Mutex::new(State { last_call: Some(Instant::now()), ..State::default() }));

    // Watch before serving, so no owner can leave unnoticed.
    // On a connection of its own: every name on the bus passes here, and a full
    // queue must not hold up the replies `tools` waits for.
    let watcher = DBusProxyBlocking::new(&zbus::blocking::Connection::system().context("system bus")?).context("system bus")?;
    let changes = watcher.receive_name_owner_changed().context("system bus")?;
    {
        let (state, tools) = (Arc::clone(&state), tools.clone());
        std::thread::spawn(move || {
            for change in changes {
                let Ok(args) = change.args() else { continue };
                if args.new_owner().is_none() {
                    let mut s = state.lock().unwrap();
                    if s.session.as_ref().is_some_and(|x| x.owner == args.name().as_str()) {
                        end(&mut s, &tools);
                    }
                }
            }
            // The bus is gone, and with it every caller.
            TERMINATED.store(true, std::sync::atomic::Ordering::Relaxed);
        });
    }
    let daemon = Daemon { router_uid, state: Arc::clone(&state), tools: tools.clone() };
    let _bus = zbus::blocking::connection::Builder::system()?
        .serve_at(PATH, daemon)?
        .name(NAME)?
        .build()
        .context("take the name on the system bus")?;

    loop {
        std::thread::sleep(Duration::from_millis(500));
        let mut s = state.lock().unwrap();
        let idle = router_uid.is_none() && s.session.is_none()
            && s.asking == 0
            && s.last_call.is_none_or(|t| t.elapsed() > IDLE_EXIT);
        if idle || TERMINATED.load(std::sync::atomic::Ordering::Relaxed) {
            end(&mut s, &tools);
            return Ok(());
        }
    }
}

/// For `ExecStopPost`: works even when the bus does not.
pub fn cleanup() {
    // After a normal exit [`serve`] has already put everything back, and an
    // interface that is there now belongs to another program.
    if std::env::var("SERVICE_RESULT").is_ok_and(|result| result == "success") {
        return;
    }
    firewall::log_cleanup(crate::hosts::recover());
    firewall::log_cleanup(match zbus::blocking::Connection::system() {
        Ok(bus) => firewall::close(&bus),
        Err(_) => firewall::close_local(),
    });
    firewall::unblock();
    if let Some(index) = link::owned_index() {
        link::close(index);
    }
}
