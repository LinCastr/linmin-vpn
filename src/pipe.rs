//! Native client for the Radmin service pipe, over the `rvrelay.exe` bridge.
//!
//! Wine owns the named pipe, so a Linux process cannot open it directly. The
//! app spawns `rvrelay.exe` inside the service's own Wine prefix with its
//! stdin/stdout wired here; the relay bridges raw bytes to the pipe. This client
//! frames commands out, reassembles event frames in, and folds them into a
//! shared [`State`].
//!
//! NOTE: the transport and state parsing have unit tests, but the end-to-end
//! path (relay + live service) has not yet been exercised against a running
//! Radmin service — see `docs/PROTOCOL.md` "Next steps". The real GUI window
//! must not run at the same time: the service allows one GUI client on the pipe.

#![allow(dead_code)]

use std::collections::HashMap;
use std::io::{Read, Write};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};

use crate::msg;
use crate::proto::{decode_body, encode_frame, Attr, FrameReader, Value};
use crate::setup;
use crate::state::State;
use crate::vpn;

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
    Io(anyhow::Error),
}

impl std::fmt::Display for CommandError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CommandError::Service(code) => write!(f, "service error {code}"),
            CommandError::Timeout => write!(f, "timed out waiting for service reply"),
            CommandError::Disconnected => write!(f, "service connection closed"),
            CommandError::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for CommandError {}

type PendingReplies = Arc<Mutex<HashMap<u32, mpsc::Sender<u32>>>>;

/// A live connection to the service through the relay. Dropping it stops the
/// relay and the reader/heartbeat threads.
pub struct Client {
    child: Child,
    stdin: Mutex<ChildStdin>,
    state: Arc<Mutex<State>>,
    pending: PendingReplies,
    next_id: AtomicU32,
    alive: Arc<AtomicBool>,
    born: Instant,
}

impl Client {
    /// Spawns the relay in the service's Wine prefix and starts pumping frames.
    /// `relay_exe` is the Linux path to `rvrelay.exe`.
    pub fn connect(relay_exe: &Path) -> Result<Client> {
        let env = vpn::wine_env()?;
        let mut child = Command::new(&env.wine)
            .arg(relay_exe)
            .current_dir(&env.radmin_dir)
            .env_clear()
            .envs(env.vars.iter().map(|(k, v)| (k, v)))
            .env("WINEDEBUG", "-all")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .context("wine rvrelay.exe")?;

        let stdin = child.stdin.take().context("relay stdin")?;
        let stdout = child.stdout.take().context("relay stdout")?;
        let state = Arc::new(Mutex::new(State::default()));
        let pending: PendingReplies = Arc::new(Mutex::new(HashMap::new()));
        let alive = Arc::new(AtomicBool::new(true));

        // Reader: relay stdout -> frames -> pending replies & state.
        {
            let state = Arc::clone(&state);
            let pending = Arc::clone(&pending);
            let alive = Arc::clone(&alive);
            thread::spawn(move || read_loop(stdout, state, pending, alive));
        }

        let client = Client {
            child,
            stdin: Mutex::new(stdin),
            state,
            pending,
            next_id: AtomicU32::new(1),
            alive,
            born: Instant::now(),
        };
        Ok(client)
    }

    /// Installs the relay if needed, then connects. The convenience entry point
    /// for the app.
    pub fn connect_installed() -> Result<Client> {
        let relay = setup::ensure_relay()?;
        Client::connect(&relay)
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

    fn next_id(&self) -> u32 {
        // Wrap before the NO_REPLY sentinel so a real request never collides.
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        if id >= msg::NO_REPLY { 1 } else { id }
    }

    fn send(&self, attrs: &[Attr]) -> Result<()> {
        let frame = encode_frame(attrs);
        let mut w = self.stdin.lock().unwrap();
        w.write_all(&frame).context("write to relay")?;
        w.flush().context("flush relay")?;
        Ok(())
    }

    fn send_and_wait(
        &self,
        req_id: u32,
        attrs: &[Attr],
        timeout: Duration,
    ) -> std::result::Result<(), CommandError> {
        let (tx, rx) = mpsc::channel();
        self.pending.lock().unwrap().insert(req_id, tx);
        if let Err(e) = self.send(attrs) {
            self.pending.lock().unwrap().remove(&req_id);
            return Err(CommandError::Io(e));
        }
        match rx.recv_timeout(timeout) {
            // 0 = OK; 1029 (0x405) shares the empty/OK handler in RvRvpnGui.exe.
            Ok(0 | 1029) => Ok(()),
            Ok(code) => Err(CommandError::Service(code)),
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
    ) -> std::result::Result<(), CommandError> {
        let id = self.next_id();
        let attrs = msg::create_network(id, name, password, allow_without_password);
        self.send_and_wait(id, &attrs, COMMAND_TIMEOUT)
    }

    pub fn join_network(
        &self,
        name: &str,
        password: &str,
    ) -> std::result::Result<(), CommandError> {
        let id = self.next_id();
        let attrs = msg::join_network(id, name, password);
        self.send_and_wait(id, &attrs, COMMAND_TIMEOUT)
    }

    pub fn switch_power(&self, on: bool) -> Result<()> {
        self.send(&msg::switch_power(self.next_id(), on))
    }

    pub fn leave_network(&self, net: [u8; 16]) -> Result<()> {
        self.send(&msg::leave_network(self.next_id(), net))
    }

    pub fn approve_join(&self, net: [u8; 16], node: u64) -> Result<()> {
        self.send(&msg::approve_join(self.next_id(), net, node))?;
        self.state.lock().unwrap().mark_approved(net, node);
        Ok(())
    }

    pub fn delete_network(&self, net: [u8; 16]) -> Result<()> {
        self.send(&msg::delete_network(self.next_id(), net))
    }

    pub fn change_alias(&self, alias: &str) -> Result<()> {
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
    ) -> Result<()> {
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
    pub fn ping_visible_nodes(&self) -> Result<()> {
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
        // Closing stdin makes the relay's input pump exit; then kill the child
        // so Wine does not leave a lingering process.
        // Reap off-thread: Drop runs on the UI thread on every resync.
        let _ = self.child.kill();
        let pid = self.child.id() as i32;
        thread::spawn(move || unsafe {
            libc::waitpid(pid, std::ptr::null_mut(), 0);
        });
    }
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

/// Reads relay stdout until it closes, dispatching command replies and folding
/// events into the state.
fn read_loop(
    mut stdout: impl Read,
    state: Arc<Mutex<State>>,
    pending: PendingReplies,
    alive: Arc<AtomicBool>,
) {
    let mut reader = FrameReader::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = match stdout.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        reader.feed(&buf[..n]);
        while let Some(body) = reader.next_frame() {
            if let Ok(attrs) = decode_body(&body) {
                if std::env::var_os("LINMIN_PIPE_RAW").is_some() {
                    eprintln!("--- frame ({} bytes) ---\n{attrs:#x?}", body.len());
                }
                if let Some((req_id, result)) = parse_reply(&attrs) {
                    if let Some(tx) = pending.lock().unwrap().remove(&req_id) {
                        let _ = tx.send(result);
                    }
                }
                state.lock().unwrap().apply(&attrs);
            }
        }
    }
    pending.lock().unwrap().clear();
    alive.store(false, Ordering::Relaxed);
}

/// Spawns a background heartbeat that pings visible nodes every ~3 s, matching
/// the original GUI, until the client dies. Call once after `connect`.
pub fn spawn_heartbeat(client: Arc<Client>) {
    // Hold only a weak handle so dropping the client (resync, VPN off) still
    // runs its Drop and kills the relay.
    let weak = Arc::downgrade(&client);
    drop(client);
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
        let (tx, rx) = mpsc::channel();
        pending.lock().unwrap().insert(42, tx);

        read_loop(Cursor::new(frame), state, Arc::clone(&pending), Arc::clone(&alive));

        assert_eq!(rx.recv_timeout(Duration::from_millis(50)), Ok(1002));
        assert!(!alive.load(Ordering::Relaxed));
    }

    #[test]
    fn read_loop_unblocks_pending_waiters_on_eof() {
        let state = Arc::new(Mutex::new(State::default()));
        let pending: PendingReplies = Arc::new(Mutex::new(HashMap::new()));
        let alive = Arc::new(AtomicBool::new(true));
        let (tx, rx) = mpsc::channel();
        pending.lock().unwrap().insert(99, tx);

        read_loop(Cursor::new(Vec::<u8>::new()), state, Arc::clone(&pending), alive);

        assert_eq!(
            rx.recv_timeout(Duration::from_millis(50)),
            Err(RecvTimeoutError::Disconnected)
        );
    }
}
