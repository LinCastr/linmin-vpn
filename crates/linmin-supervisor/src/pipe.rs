//! Native client for the Radmin service pipe, over the `rvrelay.exe` bridge.
//!
//! Wine owns the named pipe, so a Linux process cannot open it directly. The
//! host runs one `rvrelay.exe` in the service's own Wine prefix for every
//! connection to its Unix socket; the relay bridges raw bytes to the pipe. This
//! client frames commands out, reassembles event frames in, and folds them into
//! a shared [`State`].
//!
//! The real GUI window must not run at the same time: the service allows one GUI
//! client on the pipe.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};

use crate::chat::{self, Chats};
use crate::msg;
use crate::proto::{decode_body, encode_frame, Attr, FrameReader, Value};
use crate::state::{State, role};

const TAG_REQ_ID: u16 = 0x034a;
const TAG_RESULT: u16 = 0x0310;
const COMMAND_TIMEOUT: Duration = Duration::from_secs(15);

/// Result of a command that waits for the service's reply (`034a` + `0310`).
#[derive(Debug)]
pub enum CommandError {
    /// The service returned a non-zero error code in attribute `0310`.
    Service(u32),
    /// No reply arrived before the timeout elapsed.
    Timeout,
    /// The relay pipe closed before a reply arrived.
    Disconnected,
    /// Failed to write the command to the relay.
    Io(std::io::Error),
}

impl std::fmt::Display for CommandError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CommandError::Service(code) => write!(f, "service error {code}"),
            CommandError::Timeout => write!(f, "timed out waiting for service reply"),
            CommandError::Disconnected => write!(f, "service connection closed"),
            CommandError::Io(e) => write!(f, "write to the relay: {e}"),
        }
    }
}

impl std::error::Error for CommandError {}

type CommandResult<T = ()> = std::result::Result<T, CommandError>;
/// The result code of a reply and everything in it.
type Reply = (u32, Vec<Attr>);
type PendingReplies = Arc<Mutex<HashMap<u32, mpsc::Sender<Reply>>>>;

/// A live connection to the service through the relay. Dropping it stops the
/// relay and the reader/heartbeat threads.
pub struct Client {
    socket: UnixStream,
    writer: Mutex<UnixStream>,
    state: Arc<Mutex<State>>,
    chats: Arc<Mutex<Chats>>,
    pending: PendingReplies,
    next_id: AtomicU32,
    alive: Arc<AtomicBool>,
    heard: Arc<AtomicBool>,
    born: Instant,
}

impl Client {
    /// Connects through the host's relay socket and starts pumping frames.
    /// `before` is the last state another connection saw.
    pub fn connect(relay: &Path, chats: Arc<Mutex<Chats>>, before: Option<&State>) -> Result<Client> {
        let socket = UnixStream::connect(relay).context("relay socket")?;
        // A stuck relay fails the command instead of freezing its caller.
        socket.set_write_timeout(Some(COMMAND_TIMEOUT))?;
        let reader = socket.try_clone()?;
        let writer = Mutex::new(socket.try_clone()?);
        let state = Arc::new(Mutex::new(State::default()));
        let pending: PendingReplies = Arc::new(Mutex::new(HashMap::new()));
        let alive = Arc::new(AtomicBool::new(true));
        let heard = Arc::new(AtomicBool::new(false));
        chats.lock().unwrap().reconnected();

        // Reader: relay -> frames -> pending replies & state.
        {
            let latencies = before.cloned();
            let (state, chats) = (Arc::clone(&state), Arc::clone(&chats));
            let pending = Arc::clone(&pending);
            let (alive, heard) = (Arc::clone(&alive), Arc::clone(&heard));
            thread::spawn(move || read_loop(reader, state, chats, latencies, pending, alive, heard));
        }

        Ok(Client {
            socket,
            writer,
            state,
            chats,
            pending,
            next_id: AtomicU32::new(1),
            alive,
            heard,
            born: Instant::now(),
        })
    }

    /// Snapshot of the current state for the UI to render.
    pub fn snapshot(&self) -> State {
        self.state.lock().unwrap().clone()
    }

    /// How long ago this client connected.
    pub fn age(&self) -> Duration {
        self.born.elapsed()
    }

    /// True while the reader thread has not seen the relay close.
    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Relaxed)
    }

    /// Whether the service said anything on this connection.
    pub fn heard(&self) -> bool {
        self.heard.load(Ordering::Relaxed)
    }

    fn next_id(&self) -> u32 {
        // Wrap before the NO_REPLY sentinel so a real request never collides.
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        if id >= msg::NO_REPLY { 1 } else { id }
    }

    fn send(&self, attrs: &[Attr]) -> CommandResult {
        let frame = encode_frame(attrs);
        let mut w = self.writer.lock().unwrap();
        w.write_all(&frame).and_then(|()| w.flush()).map_err(CommandError::Io)
    }

    fn send_and_wait(
        &self,
        req_id: u32,
        attrs: &[Attr],
        timeout: Duration,
    ) -> CommandResult<Vec<Attr>> {
        let (tx, rx) = mpsc::channel();
        self.pending.lock().unwrap().insert(req_id, tx);
        if let Err(e) = self.send(attrs) {
            self.pending.lock().unwrap().remove(&req_id);
            return Err(e);
        }
        match rx.recv_timeout(timeout) {
            // 0 = OK; 1029 (0x405) shares the empty/OK handler in RvRvpnGui.exe.
            Ok((0 | 1029, reply)) => Ok(reply),
            Ok((code, _)) => Err(CommandError::Service(code)),
            Err(RecvTimeoutError::Timeout) => {
                self.pending.lock().unwrap().remove(&req_id);
                Err(CommandError::Timeout)
            }
            Err(RecvTimeoutError::Disconnected) => Err(CommandError::Disconnected),
        }
    }

    // -- mapped commands -----------------------------------------------------

    pub fn create_network(
        &self,
        name: &str,
        password: &str,
        allow_without_password: bool,
    ) -> CommandResult {
        let id = self.next_id();
        let attrs = msg::create_network(id, name, password, allow_without_password);
        self.send_and_wait(id, &attrs, COMMAND_TIMEOUT).map(drop)
    }

    pub fn join_network(
        &self,
        name: &str,
        password: &str,
        public: bool,
    ) -> CommandResult {
        let id = self.next_id();
        let attrs = msg::join_network(id, name, password, public);
        self.send_and_wait(id, &attrs, COMMAND_TIMEOUT).map(drop)
    }

    pub fn switch_power(&self, on: bool) -> CommandResult {
        self.send(&msg::switch_power(self.next_id(), on))
    }

    pub fn leave_network(&self, net: [u8; 16]) -> CommandResult {
        self.send(&msg::leave_network(self.next_id(), net))
    }

    pub fn approve_join(&self, net: [u8; 16], node: u64) -> CommandResult {
        self.send(&msg::approve_join(self.next_id(), net, node))?;
        self.state.lock().unwrap().set_role(net, node, role::MEMBER);
        Ok(())
    }

    pub fn kick_node(&self, net: [u8; 16], node: u64) -> CommandResult {
        let id = self.next_id();
        self.send_and_wait(id, &msg::kick_node(id, net, node), COMMAND_TIMEOUT)?;
        self.state.lock().unwrap().remove_node(net, node);
        Ok(())
    }

    pub fn set_admin(&self, net: [u8; 16], node: u64, admin: bool) -> CommandResult {
        let id = self.next_id();
        self.send_and_wait(id, &msg::set_admin(id, net, node, admin), COMMAND_TIMEOUT)?;
        self.state.lock().unwrap().set_role(net, node, if admin { role::ADMIN } else { role::MEMBER });
        Ok(())
    }

    pub fn enable_network(&self, net: [u8; 16], enabled: bool) -> CommandResult {
        let id = self.next_id();
        self.send_and_wait(id, &msg::enable_network(id, net, enabled), COMMAND_TIMEOUT)?;
        self.state.lock().unwrap().set_disabled(net, !enabled);
        Ok(())
    }

    pub fn public_networks(&self, filter: &str) -> CommandResult<Vec<linmin_ipc::PublicNetwork>> {
        let id = self.next_id();
        let reply = self.send_and_wait(id, &msg::enum_public_networks(id, filter), COMMAND_TIMEOUT)?;
        Ok(parse_public_networks(&reply))
    }

    /// Fetches the last messages of a chat into [`Chats`].
    pub fn chat_history(&self, chat: u64) -> CommandResult {
        let id = self.next_id();
        self.send_and_wait(id, &msg::chat_history(id, chat), COMMAND_TIMEOUT)?;
        self.chats.lock().unwrap().set_complete(chat, true);
        Ok(())
    }

    /// The chat with one person, opening it when there is none yet.
    pub fn private_chat(&self, node: u64) -> CommandResult<u64> {
        if let Some(chat) = self.chats.lock().unwrap().private(node) {
            return Ok(chat);
        }
        let id = self.next_id();
        let reply = self.send_and_wait(id, &msg::chat_start(id, node), COMMAND_TIMEOUT)?;
        // Some answers may only say yes, and the chat follows as an event.
        for _ in 0..20 {
            let chat = chat::chat_of(&reply).or(self.chats.lock().unwrap().private(node));
            if let Some(chat) = chat {
                self.chats.lock().unwrap().set_private(node, chat);
                return Ok(chat);
            }
            thread::sleep(Duration::from_millis(100));
        }
        Err(CommandError::Timeout)
    }

    pub fn chat_post(&self, chat: u64, text: &str) -> CommandResult {
        let id = self.next_id();
        self.send_and_wait(id, &msg::chat_post(id, chat, id, text), COMMAND_TIMEOUT)?;
        // The service may not echo it as news.
        self.chats.lock().unwrap().set_complete(chat, false);
        Ok(())
    }

    pub fn delete_network(&self, net: [u8; 16]) -> CommandResult {
        self.send(&msg::delete_network(self.next_id(), net))
    }

    pub fn change_alias(&self, alias: &str) -> CommandResult {
        self.state.lock().unwrap().self_alias = alias.to_string();
        self.send(&msg::change_alias(self.next_id(), alias))
    }

    pub fn update_network(
        &self,
        net: [u8; 16],
        name: &str,
        allow_without_password: bool,
        block_new_members: bool,
        new_password: Option<&str>,
    ) -> CommandResult {
        self.state
            .lock()
            .unwrap()
            .update_network_props(net, allow_without_password, block_new_members);
        self.send(&msg::update_network(
            self.next_id(),
            net,
            name,
            allow_without_password,
            block_new_members,
            new_password,
        ))
    }

    /// Sends the visible-nodes heartbeat once, for every node currently known.
    pub fn ping_visible_nodes(&self) -> CommandResult {
        let ids: Vec<u64> = {
            let st = self.state.lock().unwrap();
            st.networks.iter().flat_map(|n| n.nodes.iter().map(|x| x.id)).collect()
        };
        self.send(&msg::update_visible_nodes(&ids))
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.alive.store(false, Ordering::Relaxed);
        // The host ends this connection's relay when the socket closes.
        let _ = self.socket.shutdown(Shutdown::Both);
    }
}

/// `1310` { total, `1333` { name, members }… }
fn parse_public_networks(reply: &[Attr]) -> Vec<linmin_ipc::PublicNetwork> {
    let inside = |attrs: &[Attr], tag: u16| -> Vec<Vec<Attr>> {
        let found = attrs.iter().filter(|a| a.tag == tag);
        found.filter_map(|a| if let Value::Container(c) = &a.value { Some(c.clone()) } else { None }).collect()
    };
    let entry = |fields: &Vec<Attr>| {
        let name = fields.iter().find_map(|a| match &a.value {
            Value::Str(s) if a.tag == 0x0306 => Some(s.clone()),
            _ => None,
        })?;
        let members = fields.iter().find_map(|a| match a.value {
            Value::U32(n) if a.tag == 0x0341 => Some(n),
            _ => None,
        });
        Some(linmin_ipc::PublicNetwork { name, members: members.unwrap_or(0) })
    };
    inside(reply, 0x1310).iter().flat_map(|list| inside(list, 0x1333)).filter_map(|e| entry(&e)).collect()
}

/// Extracts `(req_id, result_code)` from a command reply frame (`034a` + `0310`).
fn parse_reply(attrs: &[Attr]) -> Option<(u32, u32)> {
    let mut req_id = None;
    let mut result = None;
    for a in attrs {
        if let Value::U32(v) = a.value {
            if a.tag == TAG_REQ_ID {
                req_id = Some(v);
            } else if a.tag == TAG_RESULT {
                result = Some(v);
            }
        }
    }
    Some((req_id?, result?))
}

/// Reads the relay until it closes, dispatching command replies and folding
/// events into the state.
fn read_loop(
    mut relay: impl Read,
    state: Arc<Mutex<State>>,
    chats: Arc<Mutex<Chats>>,
    before: Option<State>,
    pending: PendingReplies,
    alive: Arc<AtomicBool>,
    heard: Arc<AtomicBool>,
) {
    let mut reader = FrameReader::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = match relay.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        reader.feed(&buf[..n]);
        while let Some(body) = reader.next_frame() {
            if let Ok(attrs) = decode_body(&body) {
                heard.store(true, Ordering::Relaxed);
                if std::env::var_os("LINMIN_PIPE_RAW").is_some() {
                    eprintln!("--- frame ({} bytes) ---\n{attrs:#x?}", body.len());
                }
                let own_id = {
                    let mut state = state.lock().unwrap();
                    let first = state.networks.is_empty();
                    if state.apply(&attrs) && first {
                        if let Some(before) = &before {
                            state.keep_latencies(before);
                        }
                    }
                    state.self_id
                };
                chats.lock().unwrap().apply(&attrs, own_id);
                // Last, so that whoever waits finds the news already in place.
                if let Some((req_id, result)) = parse_reply(&attrs) {
                    if let Some(tx) = pending.lock().unwrap().remove(&req_id) {
                        let _ = tx.send((result, attrs));
                    }
                }
            }
        }
    }
    pending.lock().unwrap().clear();
    alive.store(false, Ordering::Relaxed);
}

/// Spawns a background heartbeat that pings visible nodes every ~3 s, matching
/// the original GUI, until the client dies. Call once after `connect`.
pub fn spawn_heartbeat(client: &Arc<Client>) {
    // Only a weak handle, so dropping the client (resync, VPN off) still runs
    // its Drop and kills the relay.
    let weak = Arc::downgrade(client);
    thread::spawn(move || {
        while let Some(client) = weak.upgrade().filter(|c| c.is_alive()) {
            let _ = client.ping_visible_nodes();
            drop(client);
            thread::sleep(Duration::from_secs(3));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn read_loop_dispatches_service_error_reply() {
        let frame = encode_frame(&[
            Attr::u32(0x0300, msg::cmd::JOIN_NETWORK),
            Attr::u32(TAG_RESULT, 1002),
            Attr::u32(TAG_REQ_ID, 42),
        ]);
        let state = Arc::new(Mutex::new(State::default()));
        let pending: PendingReplies = Arc::new(Mutex::new(HashMap::new()));
        let alive = Arc::new(AtomicBool::new(true));
        let heard = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel();
        pending.lock().unwrap().insert(42, tx);

        read_loop(Cursor::new(frame), state, Arc::default(), None, Arc::clone(&pending), Arc::clone(&alive), Arc::clone(&heard));

        assert!(heard.load(Ordering::Relaxed));
        assert_eq!(rx.recv_timeout(Duration::from_millis(50)).map(|r| r.0), Ok(1002));
        assert!(!alive.load(Ordering::Relaxed));
    }

    #[test]
    fn public_networks_come_out_of_their_reply() {
        let one = |name: &str, n| Attr::container(0x1333, vec![Attr::str(0x0306, name), Attr::u32(0x0341, n)]);
        let list = vec![Attr::str(0x0306, "filter"), Attr::u32(0x0341, 2), one("Chess", 12), one("Racing", 0)];
        let found = parse_public_networks(&[Attr::u32(TAG_RESULT, 0), Attr::container(0x1310, list)]);
        assert_eq!(found.iter().map(|n| (n.name.as_str(), n.members)).collect::<Vec<_>>(), [("Chess", 12), ("Racing", 0)]);
        assert!(parse_public_networks(&[]).is_empty());
    }

    #[test]
    fn read_loop_unblocks_pending_waiters_on_eof() {
        let state = Arc::new(Mutex::new(State::default()));
        let pending: PendingReplies = Arc::new(Mutex::new(HashMap::new()));
        let alive = Arc::new(AtomicBool::new(true));
        let (tx, rx) = mpsc::channel();
        pending.lock().unwrap().insert(99, tx);

        let heard = Arc::new(AtomicBool::new(false));
        read_loop(Cursor::new(Vec::<u8>::new()), state, Arc::default(), None, Arc::clone(&pending), alive, heard);

        assert_eq!(
            rx.recv_timeout(Duration::from_millis(50)),
            Err(RecvTimeoutError::Disconnected)
        );
    }
}
