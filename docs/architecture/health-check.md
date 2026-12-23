# The health check

System → Check connection, or `linmin-vpn check`. "Fix", or `linmin-vpn tune`, does
what can be done and checks again. What it changes about the network lasts until the
VPN turns off and does not touch the saved settings.

The supervisor measures (`probe.rs`, `health.rs`) without any privilege and returns
typed facts; the front end words them (`src/health.rs`).

| Check | How | What the fix does |
|---|---|---|
| Radmin files | the pinned runtime is there and whole | downloads it |
| Network service | `linmin-vpnd` answers | installs it, after the password; a package's is left alone |
| Interface | state and MTU of `radminvpn0` | turns the VPN off and on |
| Address | IPv4 address on the interface | turns the VPN off and on |
| Radmin service | it sent something in the last 30 s, across reconnections | turns the VPN off and on |
| Isolation | whether bubblewrap works here | |
| Route | the source address the kernel picks towards each peer | a routing rule of its own, before those of other VPNs |
| Firewall | what `linmin-vpnd` opened | opens it |
| Router | the UPnP mapping | asks for one |
| NAT | the same socket seen by two STUN servers, compared with what the router says | |
| LAN searches | whether they go to the VPN; a note with a link that turns it on, only with friends online | |
| Blocked ports | what `linmin-vpnd` closed, when the settings name any | turns the VPN off and on |
| Friends can reach | programs that wait on all addresses or on ours, from `/proc`; a note, so that the user can block what is not for friends | |
| Programs out of reach | the user's sockets that wait on `127.0.0.1` or on the local network's address only, from `/proc`; a note, since most do so on purpose | |
| Each online peer | relay or direct from `service.log`; 10 pings, their loss and how much they vary; Radmin's own latency | |
| Path MTU | pings that may not be fragmented, by bisection, when full-size ones vanish | lowers the MTU to what gets through |

Ports below 1024 are listed only where no firewall closes them. UDP ports that the
system hands out at random are left out, and so are those of discovery protocols.
Programs of other users and of the system show up without their names.

With the VPN off it checks what turning it on depends on: the runtime, the network
service and the NAT.

A peer's menu has a page that pings once a second while it is open, with the average,
the variation and the loss of the last 40 seconds.

## The report

"Save report" on the same page, or `linmin-vpn report`, writes a text file for bug
reports: versions, settings, the check and both logs (`src/report.rs`). Names, network
names, addresses, MACs, ids and the home folder become labels, the same one each time.
The logs are Radmin's and Wine's, so the file opens for the user to read before it goes
anywhere. Nothing is sent.

## Limits

- Windows ignores pings unless told otherwise. Without an answer there is no loss
  or MTU figure, and that alone is not reported as a fault.
- Lowering the MTU also lowers the segment size TCP announces, so both directions
  benefit. UDP games that send larger packets still depend on fragmentation.
- NAT type comes from two servers and one socket. It says what usually works, not
  what a given pair of routers will do.

**What leaves the machine:** a check sends STUN requests to
`stun.cloudflare.com` and `stun.l.google.com`. They see the public address, as any
server does, and nothing else. Nothing is sent unless the user runs a check.
