# The network service

`linmin-vpnd` is the only part of Linmin VPN that runs as root. It creates one
network interface, opens the firewall for it, and takes both away again. It never
runs Wine, reads the user's files or talks to a network.

## Privileges, and what each is for

| Granted in `linmin-vpnd.service` | Needed for |
|---|---|
| `CAP_NET_ADMIN` | the TAP interface, its addresses and routes, firewall rules |
| `CAP_NET_RAW` | the legacy `iptables`, which talks to the kernel over a raw socket |
| `/dev/net/tun` | creating the TAP |
| write access to `/proc/sys/net/ipv4/conf` | reverse-path filtering off on `radminvpn0` |

Everything else is closed: read-only file system, no home directories, no other
device, no new privileges, no namespaces, no IP traffic (`IPAddressDeny=any`).
`systemd-analyze security` rates the unit 2.5 ("OK").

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

## Firewall

| Found | Changed with | Lasts until |
|---|---|---|
| firewalld | runtime rich rules in the interface's zone, over D-Bus | session end or reload; after a crash of the service, Radmin's own port closes within an hour |
| iptables, including ufw | rules in `INPUT` | session end or reload |
| other nftables input chains | rules in each `filter` input chain | session end or reload |

What opens is pings and TCP/UDP ports 1024–65535, only on `radminvpn0`, only from
26.0.0.0/8. System services below 1024 (SSH, SMB, CUPS, RPC) stay closed to peers.
Services on high ports do not: anything listening there on all addresses can be
reached by members of the networks you join. The switch in the settings turns this
off.

Every rule carries the comment `linmin-vpn` or `linmin-vpn-port`; that is how they
are found again. A firewall that cannot be changed is reported in the app and
leaves the VPN running.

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
`iptables` and `nft` rules, client crash, service crash and termination. Not
covered there: firewalld, polkit itself, and the systemd sandbox.
