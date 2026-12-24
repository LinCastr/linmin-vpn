# The Wine boundary

What sits on the far side of the supervisor, and every contract that crosses it.
Compiled from this repository and from the sources of the pinned runtime,
[radmin-vpn-linux v1.1.3](https://github.com/baptisterajaut/radmin-vpn-linux/tree/v1.1.3)
(GPL-3.0). `run.sh` and `lib.sh` at that tag are byte-identical to the ones inside
the pinned AppImage. Of Famatech's binaries, only the function of `RvControlSvc.exe`
that loads the identity was disassembled, to find out why a reset lost it.

## Who talks to whom

```
linmin-vpn (UI, CLI, tray)
    │  JSON lines, versioned, Unix socket 0700          crates/linmin-ipc
linmin-supervisor ── D-Bus, polkit ── linmin-vpnd     network-service.md
    │  JSON lines over stdin/stdout: steps, net requests, orders
    │  Radmin frames over a Unix socket                 docs/PROTOCOL.md
╔═══╪═══════════════════════ sandbox (bubblewrap) ═════════════════════════╗
║ linmin-supervisor host                                                   ║
║ rvrelay.exe ── \\.\pipe\RadminVpnGuiChannel ── RvControlSvc.exe ─────────╫── Famatech
║                                                    │                     ║
║                                     rvpnnetmp.sys (virtual adapter)      ║
║                                                    │  FIFOs in /tmp      ║
║                                               tap_bridge ────────────────╫── TAP radminvpn0
╚══════════════════════════════════════════════════════════════════════════╝
```

The front end links only `linmin-ipc`. It cannot name a prefix, a Wine binary or
a pipe, because no type in that crate describes one.

## The host

`linmin-supervisor host` is the same binary in a second role: the only process
that starts Wine. It replaces the runtime's `AppRun` and `run.sh`, so there is no
bash, python3 or sudo in the path. It has no bus, no supervisor socket and no
privileges. It gets one configuration line, reports steps, and *asks* for network
changes, which come in four shapes (`Open`, `AddV4`, `AddV6`, `Flush`).

Inside the sandbox:

| | |
|---|---|
| System | `/usr`, `/sys` and the few `/etc` files a networked program needs, read-only |
| Home | empty, except the prefix (writable), the runtime and the installer (read-only) |
| `/tmp` | private, so the fixed paths below cannot clash with or be read by others |
| Processes | own PID namespace: when the host goes, everything in it goes |
| Network | the machine's own; a VPN is the point |
| Devices | the minimal `/dev`, plus `/dev/net/tun` |
| X11 | the socket is visible; the cookie arrives only when the user opens Radmin's own window |

SysV shared memory stays shared, because the X server identifies Wine's segments
by number. Where user namespaces are forbidden the host runs without a sandbox,
and the snapshot carries `no_sandbox` so that the user knows.

If the host dies, hangs (20 s after a stop) or the supervisor dies, the sandbox
is killed and the interface removed.

## Supervisor IPC

One request and one answer per connection, each a single JSON line carrying
`"v": 1`. A different version is refused with `protocol_mismatch`. The socket is
in a 0700 directory and the peer's uid is checked as well.

| Request | Effect | Answers |
|---|---|---|
| `hello` | version check | supervisor version |
| `snapshot` | none | phase, address, networks, runtime state, notices |
| `start` (options), `stop` | turn the VPN on or off | at once; progress is in the snapshot |
| `configure` (options) | firewall, port mapping, LAN broadcast, blocked ports and blocked people, applied live | |
| `check_health`, `tune` | measure the connection; `tune` first applies the fixes | findings and one entry per peer ([health-check.md](health-check.md)) |
| `ping` | one ping to a 26.x address | the time, or nothing |
| `logs` | none | the ends of `session.log` and `service.log` |
| `reset_radmin`, `undo_reset` | below; refused while the VPN is on | when done |
| `clear_failure` | forget the last error | |
| `install_runtime` | fetch and verify the pinned runtime | at once; progress is in the snapshot |
| `create_network`, `join_network` | Radmin commands 2 and 3 | after the service replies (15 s limit) |
| `update_network`, `leave_network`, `delete_network`, `approve_join`, `rename` | commands 14, 5, 15, 10, 18 | once written to the pipe |
| `kick_member`, `set_admin`, `set_network_enabled` | commands 6, 16 and 17, 8 | after the service replies |
| `public_networks` | command 19 | names and member counts |
| `chat`, `send_chat` | command 29, the messages of a network or a person; reading marks them as read ([PROTOCOL.md](../PROTOCOL.md)) | the messages |
| `open_radmin_window` | runs `RvRvpnGui.exe` and stands the native client down; refused when Radmin's own update took that program away, which it does under Wine | |
| `shutdown` | exit, refused while the VPN is on | |

## Radmin pipe

- One GUI client at a time. The supervisor either holds the pipe or lends it to
  Radmin's own window, never both.
- The full state (event 34) comes only right after a client connects. Events keep
  it current; the supervisor also reconnects every 20 s, after 4 s if the list came
  empty, and after 2 s when an event says that something changed but not what.
- `UpdateVisibleNodes` (command 20) goes out every 3 s, as the original does.

## Connecting again

`revive.rs` keeps a session that the user turned on. It has two parts:

- **The network moved.** The computer slept for 10 s or more, was without a network for
  30 s, or now reaches the internet from another address. Once the address has settled
  for 3 s, the supervisor asks the router for the port again and switches Radmin off and
  on through the pipe. If `service.log` shows no new connection to the server within 30 s,
  the whole session starts again.
- **The session ended by itself**, such as when `RvControlSvc.exe` crashes. It starts
  again after 2, 5, 15, 30 and then 60 s, at most ten times in a row, and only while there
  is a network. Faults that another try cannot cure, such as a missing runtime or a
  refused password, are reported at once.

Meanwhile the phase is `starting` and the snapshot says `reconnecting`. Turning the VPN
off ends it.

## Authentication

- **Machine identity.** Radmin registers the prefix with Famatech on first start
  and keeps the resulting id in the prefix's registry. Deleting the prefix
  deletes the identity. A reset copies it from the old prefix to the new one, unless
  the user wants a new one. It never leaves the machine or enters a log or report.
- **Network passwords.** They cross the pipe in the `030d` blob described in
  `docs/PROTOCOL.md`. They are never written to disk or logged.
- **Local user.** Peer uid on the supervisor socket; polkit for root operations.

## Prefix lifecycle

The prefix is `~/.local/share/radmin-vpn-linux/wineprefix`, the path the upstream
launcher uses, so an existing identity carries over. On every start:

1. Remove the real NDIS driver (`RvNetMP60`) from `system.reg`, offline. Wine 11
   crashes in every process of a prefix that has it registered.
2. If `RvControlSvc.exe` is missing: `wineboot --init`, then the official
   installer with `/VERYSILENT /NORESTART`. Wine's `Graphics` is set to
   `x11,null`, because the installer needs to create a window and there may be no
   display. The installer has the service start with Windows, which is turned off
   right away, offline: Wine would start it in the next session, before the adapter
   is set up, and the service would clear the identity it found.
3. Copy the runtime components: `rvpnnetmp.sys`, `adapter_hook.dll`,
   `rvpn_launcher.exe`, `drvinst.exe` (a stub), and both `netsh.exe`.
4. Write the adapter's registry keys and set `RvControlSvc` to `Start=4`, or
   Wine's service manager starts a second, unhooked copy.
5. Boot `wineserver -p` with `rvpn_reuseport.so` preloaded. The sockets belong to
   wineserver, so the shim has to be there and nowhere else.
6. Run `rvpn_launcher.exe /run` with `rvpn_dnsfix.so` preloaded.
7. Wait for `adapter ready` and `Registered as 26.…` in the UTF-16 `service.log`.

Shutdown is `wineserver -k`, then the bridge, then the interface.

A **reset** (`reset.rs`) renames the prefix to `wineprefix.before-reset` and the next
start makes a new one. To keep the identity, these go along, put into the new registry
before any Wine session: Radmin's `Alias`, `RID`, `IPv4` and `IPv6`, its `Registration`
and `Networks` keys, Windows' `MachineGuid`, and the adapter's MAC. The other settings
do not, since they may be what is wrong. One earlier prefix is kept; undoing the reset
puts it back and deletes the new one. The test with Wine confirms that the service
loads the identity, and resets on live networks showed that Famatech's servers accept it.

How a start can fail, and what the front end gets: `prefix_failed`,
`install_failed`, `network_failed`, `service_exited`, `unsupported_version` (1.x),
`handshake_rejected` (90 s without an answer from the servers) and
`service_not_ready` (an answer, but no adapter).

## The runtime

`crates/linmin-supervisor/runtime.lock` pins the upstream AppImage, the official
Radmin installer, the files that get executed, and a digest of the whole tree.
The AppImage serves as an archive: its `--appimage-extract` needs no FUSE. What
comes out is trimmed (headers, static libraries, man pages), compared with the
digest and moved into place in one rename, to
`~/.local/share/linmin-vpn/runtime/<version>`. A package can ship the same tree as
`runtime/` next to the supervisor (`linmin-supervisor runtime build`). The files
that get executed are checked again before every start.

When a release pins another version, the snapshot says `runtime_outdated` until the
user downloads it. The runtimes of other versions are removed after that, or before
the download if there is no room for both.

## Virtual adapter handoff

| Path | Writer | Reader | Content |
|---|---|---|---|
| `/tmp/rvpn_mac` | host | driver | 6 raw bytes, must equal the TAP's MAC |
| `/tmp/rvpn_b2d` | `tap_bridge` | driver | frames from Linux to Radmin |
| `/tmp/rvpn_d2b_high`, `/tmp/rvpn_d2b_low` | driver | `tap_bridge` | frames from Radmin, by priority |
| `/tmp/radmin_netsh_cmd` | `netsh.exe` stand-in | host | address changes, as shell text |

`tap_bridge` here is `linmin-supervisor tap-bridge`: upstream's source, in
`bridge/tap_bridge.c`, linked into the supervisor. The one in the runtime is not run,
because it needs glibc 2.38.

The names are compiled into the components. `radmin_netsh_cmd` holds exactly four
shapes: add an IPv4 address and bring the link up, bring it up, add an IPv6 /128,
and flush all addresses. The host parses those and refuses the rest.

LAN discovery relies on the TAP having multicast and allmulticast on, reverse-path
filtering off, and a /32 route to 224.0.2.60 (Minecraft).
Broadcast and general multicast stay on the default route. A switch in the settings
sends copies to the VPN ([network-service.md](network-service.md#lan-searches)).
