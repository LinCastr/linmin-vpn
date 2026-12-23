# The Wine boundary

What sits on the far side of the supervisor, and every contract that crosses it.
Compiled from this repository and from the sources of the pinned runtime,
[radmin-vpn-linux v1.1.0](https://github.com/baptisterajaut/radmin-vpn-linux/tree/v1.1.0)
(GPL-3.0). `run.sh` and `lib.sh` at that tag are byte-identical to the ones inside
the pinned AppImage. No Famatech binary was disassembled for this document.

## Who talks to whom

```
linmin-vpn (UI, CLI, tray)
    │  JSON lines, versioned, Unix socket 0700          crates/linmin-ipc
linmin-supervisor
    │  Radmin frames over stdin/stdout                  docs/PROTOCOL.md
rvrelay.exe ── \\.\pipe\RadminVpnGuiChannel ── RvControlSvc.exe ── Famatech servers
                                                    │
                                     rvpnnetmp.sys (virtual adapter)
                                                    │  FIFOs in /tmp
                                               tap_bridge ── TAP radminvpn0 ── kernel
```

The front end links only `linmin-ipc`. It cannot name a prefix, a Wine binary or
a pipe, because no type in that crate describes one.

## Supervisor IPC

One request and one answer per connection, each a single JSON line carrying
`"v": 1`. A different version is refused with `protocol_mismatch`. The socket is
in a 0700 directory and the peer's uid is checked as well.

| Request | Effect | Answers |
|---|---|---|
| `hello` | version check | supervisor version |
| `snapshot` | none | phase, address, networks, runtime state, notices |
| `start`, `stop` | turn the VPN on or off | at once; progress is in the snapshot |
| `clear_failure` | forget the last error | |
| `install_runtime` | fetch and verify the pinned runtime | at once; progress is in the snapshot |
| `create_network`, `join_network` | Radmin commands 2 and 3 | after the service replies (15 s limit) |
| `update_network`, `leave_network`, `delete_network`, `approve_join`, `rename` | commands 14, 5, 15, 10, 18 | once written to the pipe |
| `open_radmin_window` | runs `RvRvpnGui.exe` and stands the native client down | |
| `shutdown` | exit, refused while the VPN is on | |

## Radmin pipe

- One GUI client at a time. The supervisor either holds the pipe or lends it to
  Radmin's own window, never both.
- The full state (event 34) comes only right after a client connects, so the
  supervisor reconnects every 20 s, or after 4 s if the list came empty.
- `UpdateVisibleNodes` (command 20) goes out every 3 s, as the original does.

## Authentication

- **Machine identity.** Radmin registers the prefix with Famatech on first start
  and keeps the resulting id in the prefix's registry. Deleting the prefix
  deletes the identity. Nothing in this project reads or copies it.
- **Network passwords.** They cross the pipe in the `030d` blob described in
  `docs/PROTOCOL.md`. They are never written to disk or logged.
- **Local user.** Peer uid on the supervisor socket; polkit for root operations.

## Prefix lifecycle

The prefix is `~/.local/share/radmin-vpn-linux/wineprefix`, the path the upstream
launcher uses, so an existing identity carries over. On every start:

1. Remove the real NDIS driver (`RvNetMP60`) from `system.reg`, offline. Wine 11
   crashes in every process of a prefix that has it registered.
2. If `RvControlSvc.exe` is missing: `wineboot --init`, then the official
   installer with `/VERYSILENT /NORESTART`.
3. Copy the runtime components: `rvpnnetmp.sys`, `adapter_hook.dll`,
   `rvpn_launcher.exe`, `drvinst.exe` (a stub), and both `netsh.exe`.
4. Write the adapter's registry keys and set `RvControlSvc` to `Start=4`, or
   Wine's service manager starts a second, unhooked copy.
5. Boot `wineserver -p` with `rvpn_reuseport.so` preloaded. The sockets belong to
   wineserver, so the shim has to be there and nowhere else.
6. Run `rvpn_launcher.exe /run` with `rvpn_dnsfix.so` preloaded.
7. Wait for `adapter ready` and `Registered as 26.…` in the UTF-16 `service.log`.

Shutdown is `wineserver -k`, then the bridge, then the interface.

## Virtual adapter handoff

| Path | Writer | Reader | Content |
|---|---|---|---|
| `/tmp/rvpn_mac` | launcher | driver | 6 raw bytes, must equal the TAP's MAC |
| `/tmp/rvpn_b2d` | `tap_bridge` | driver | frames from Linux to Radmin |
| `/tmp/rvpn_d2b_high`, `/tmp/rvpn_d2b_low` | driver | `tap_bridge` | frames from Radmin, by priority |
| `/tmp/radmin_netsh_cmd` | `netsh.exe` stand-in | launcher | address changes, as shell text |

The names are compiled into the components. `radmin_netsh_cmd` holds exactly four
shapes: add an IPv4 address and bring the link up, bring it up, add an IPv6 /128,
and flush all addresses.

LAN discovery relies on the TAP having multicast and allmulticast on, reverse-path
filtering off, membership in 224.0.2.60 and a /32 route to it (Minecraft).
Broadcast and general multicast stay on the default route.
