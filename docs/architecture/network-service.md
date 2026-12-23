# The network service

`linmin-vpnd` is the only part of Linmin VPN that runs as root. It creates one
network interface, opens the firewall for it, and takes both away again. It never
runs Wine, reads the user's files or opens a connection.

## Privileges, and what each is for

| Granted in `linmin-vpnd.service` | Needed for |
|---|---|
| `CAP_NET_ADMIN` | the TAP interface, its addresses and routes, firewall rules |
| `CAP_NET_RAW` | copying LAN searches (below); the legacy `iptables`, which talks to the kernel over a raw socket |
| `/dev/net/tun` | creating the TAP |
| write access to `/proc/sys/net/ipv4/conf` | reverse-path filtering off on `radminvpn0` |

Everything else is closed: read-only file system, no home directories, no other
device, no new privileges, no namespaces, no connections over IP (`IPAddressDeny=any`).
`systemd-analyze security` rates the unit 2.7 ("OK").

The bus starts it on the first call and it exits after a minute without work.

## Interface

`io.github.lincastr.LinminVpn1` on the system bus, at
`/io/github/lincastr/LinminVpn1`.

| Method | Polkit action | Effect |
|---|---|---|
| `OpenSession(s mac)` | `….network` | creates `radminvpn0`, owned by the caller's user |
| `AddAddress(s)`, `FlushAddresses()` | session owner | IPv4 in 26.0.0.0/8 or a private IPv6, nothing else |
| `SetFirewall(b) → s` | `….firewall` | opens or closes the firewall, returns which one |
| `OpenPorts(a(sq))` | session owner, firewall open | Radmin's own ports on the internet-facing interface |
| `BlockPorts(aq)` | session owner | closes these TCP and UDP ports to the VPN, at most 64; an empty list opens them |
| `BlockPeers(as)` | session owner | drops everything from these peers (26.x addresses), at most 64; an empty list lets them in |
| `SetTuning(a{sv})` | session owner | `mtu` (576–1500), `lan_broadcast`, `route_priority` |
| `CloseSession()` | session owner | removes everything |
| `Status() → a{sv}` | none | what is in place now |

A session belongs to the bus connection that opened it. When that connection
closes, for any reason, the service undoes the session. If the service itself is
killed, `ExecStopPost` and the next start both clean up.

## Who may use it

`50-linmin-vpn.rules` answers yes for members of `wheel`, `sudo` or `netdev` who
sit at an active local session. Everyone else gets polkit's defaults: an
administrator password. On polkit 0.105, which has no JavaScript rules, the
installer adds the equivalent `.pkla`.

## LAN searches

Older games find each other by broadcast or multicast, and the kernel sends those
packets to the local network only. With "Send LAN searches to the VPN" on
(`lan_broadcast`, off by default), `searches.rs` sends a copy of each to the VPN,
from our 26.x address so that answers come back. The local network keeps its own.

- **Only what this machine sends.** A filter in the kernel passes on nothing but its
  outgoing UDP packets for everyone. What other devices send is never copied, so
  nothing circles either.
- **Not everything.** Ports below 1024 and those of common services at home (mDNS,
  UPnP, Spotify, KDE Connect and others) stay at home. No such list is complete, and
  members of your networks see whatever else your programs announce. That is why it
  is off by default.
- **A network's own broadcast address**, such as 192.168.1.255, becomes 26.255.255.255.
- **Multicast in the other direction:** the service joins on `radminvpn0` the groups
  that programs joined elsewhere, or the kernel would drop what friends send.
- **Not covered:** a game that listens on the local network's address only gets no
  answers, and neither does one that turns off `IP_MULTICAST_ALL`, as Java does, for
  multicast. Minecraft's group has a route of its own and works without the switch.

## Firewall

| Found | Changed with | Lasts until |
|---|---|---|
| firewalld | runtime rich rules in the interface's zone, over D-Bus | session end or reload; after a crash of the service, Radmin's own port closes within an hour |
| iptables, including ufw | rules in `INPUT` | session end or reload |
| other nftables input chains | rules in each `filter` input chain | session end or reload |

What opens is pings and TCP/UDP ports 1024–65535, only on `radminvpn0`, only from
26.0.0.0/8. System services below 1024 (SSH, SMB, CUPS, RPC) stay as closed as the
system's firewall keeps them; **without a firewall nothing closes them**. Services on
high ports do not: anything listening there on all addresses can be reached by members
of the networks you join. The switch in the settings turns this off.

Every rule carries the comment `linmin-vpn` or `linmin-vpn-port`; that is how they
are found again. A firewall that cannot be changed is reported in the app and
leaves the VPN running.

## Blocked ports

"Ports closed to friends" in the settings drops what arrives on `radminvpn0` for those
ports, IPv4 and IPv6. The rules are in a table of our own, `inet linmin_vpn`, which runs
before the others: in nftables a drop is final, so this works beside any firewall and
without one. Where there is no `nft`, they go to `INPUT` of the `mangle` table.

"Block" in a person's menu does the same for everything that comes from their address on
the VPN, IPv4 and IPv6. Radmin's servers give that address to the person's machine, so it
follows them through every network. They are not told, and still see this machine online.

Both are in place before the firewall opens and go away with the session. If they cannot
be set, the VPN stays on and the app says so.

## Port mapping

This one needs no privilege and lives in the supervisor (`upnp.rs`). It finds the
port Radmin listens on, asks the default gateway over UPnP to forward it for an
hour, renews that every 25 minutes and deletes it at the end. An answer from any
device other than the default gateway is refused. Radmin works without it, through
Famatech's relays.

## Without a package

`linmin-vpnd install` (run by the "Allow" button through `pkexec`) writes the
files the packages ship, with paths under `/usr/local`; `uninstall` removes them.
No shell is involved. Where `/usr` is read-only the files go to `/usr/local/share`.

## Tests

`cargo test -p linmin-vpnd` runs the real service on a private bus inside user,
network and PID namespaces, with a stand-in for polkit: refusals, foreign callers,
`iptables` and `nft` rules, blocked ports with real packets, LAN searches read as frames on the other side of the
interface, client crash, service crash and termination. Not
covered there: firewalld, polkit itself, and the systemd sandbox.
