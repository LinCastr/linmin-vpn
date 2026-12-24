# Architecture

Four processes, each with one job and only the rights that job needs.

```
linmin-vpn            window, tray, command line          your user
   │ Unix socket
linmin-supervisor     runs a VPN session                  your user
   │ D-Bus                      │ bubblewrap
linmin-vpnd                  linmin-supervisor host       your user, sandboxed
root, confined by systemd        └─ Wine, Radmin's service, bridge
```

- **`linmin-vpn`** draws and asks. It knows nothing about Wine: it depends only on
  `linmin-ipc`, whose types cannot name a prefix or a Wine binary.
- **`linmin-supervisor`** fetches and verifies the runtime, starts the sandbox,
  speaks to Radmin's service, and talks to the router (UPnP). If the window
  crashes, the VPN stays on.
- **`linmin-supervisor host`** is the only process that starts Wine. It cannot
  change the network; it asks the supervisor, which passes on four kinds of request.
- **`linmin-vpnd`** creates `radminvpn0`, sets its addresses and opens the firewall.
  It undoes all of it when the supervisor goes away, however that happens.

## What is open and what is not

| Part | Source | License | How it gets here |
|---|---|---|---|
| Linmin VPN, including `rvrelay.exe` | this repository | GPL-3.0-or-later | built from source |
| Bridge components (`rvpnnetmp.sys`, `adapter_hook.dll`, …) | [radmin-vpn-linux](https://github.com/baptisterajaut/radmin-vpn-linux) | GPL-3.0 | prebuilt by its author, pinned by SHA-256 |
| `bridge/tap_bridge.c` | the same project, code unchanged | GPL-3.0 | built into the supervisor: the prebuilt one needs glibc 2.38 |
| Wine | [WineHQ](https://www.winehq.org/), as packed by radmin-vpn-linux | LGPL-2.1-or-later | prebuilt, pinned by SHA-256 |
| Radmin VPN (`RvControlSvc.exe`, `RvRvpnGui.exe`, …) | Famatech, closed | proprietary | official installer from Famatech, pinned by SHA-256 |

Linmin VPN neither ships nor changes Famatech's programs. They run as they are, and
that is what keeps us compatible with Windows. Two consequences:

- The prebuilt parts can be identified, not audited, through a checksum. The sandbox
  exists because of that.
- Radmin's service can update itself inside its prefix, as it does on Windows. The
  pin covers what gets installed first, not what Famatech installs later.

## Why it needs permissions

| Permission | Why | Without it |
|---|---|---|
| Creating a network interface (root, once) | a VPN needs one; Linux reserves that for `CAP_NET_ADMIN` | the VPN cannot start |
| Changing the firewall (same service) | friends could not reach a game you host | hosting may fail; joining works |
| UPnP on your router | lets friends connect directly | traffic goes through Famatech's relays, slower |
| Internet access for Wine | Radmin's service talks to its servers and peers | nothing works |

The firewall and UPnP have a switch each under Settings → Network.

## The Wine prefix

One prefix, `~/.local/share/radmin-vpn-linux/wineprefix`, used for nothing else. It is
where the upstream launcher keeps it, so an existing Radmin identity carries over.
Your own `~/.wine` is neither read nor visible: inside the sandbox the home directory
is empty except for this prefix. The Wine that uses it comes with the runtime, in
`~/.local/share/linmin-vpn/runtime/`; Wine from your distribution is not involved.

Deleting the prefix deletes the machine's Radmin identity, so Linmin VPN never does.

## In detail

- [The Wine boundary](docs/architecture/wine-boundary.md): the sandbox, the IPC, the
  prefix's life, the files handed to the virtual adapter
- [The network service](docs/architecture/network-service.md): D-Bus interface,
  Polkit, firewall, port mapping
- [The health check](docs/architecture/health-check.md)
- [Dependency graph checkpoints](docs/architecture/graph.md)
- [Radmin's local pipe protocol](docs/PROTOCOL.md)
