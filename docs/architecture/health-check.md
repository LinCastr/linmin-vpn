# The health check

System → Check connection, or `linmin-vpn check`. "Fix for now", or
`linmin-vpn tune`, applies what can be applied and checks again. Fixes last until
the VPN turns off and do not touch the saved settings.

The supervisor measures (`probe.rs`, `health.rs`) without any privilege and returns
typed facts; the front end words them (`src/health.rs`).

| Check | How | What the fix does |
|---|---|---|
| Interface | state and MTU of `radminvpn0` | |
| Address | IPv4 address on the interface | |
| Radmin service | it sent something in the last 30 s, across reconnections | |
| Isolation | whether bubblewrap works here | |
| Route | the source address the kernel picks towards each peer | a routing rule of its own, before those of other VPNs |
| Firewall | what `linmin-vpnd` opened | opens it |
| Router | the UPnP mapping | asks for one |
| NAT | the same socket seen by two STUN servers, compared with what the router says | |
| Programs out of reach | the user's sockets that wait on `127.0.0.1` or on the local network's address only, from `/proc`; a note, since most do so on purpose | |
| Each online peer | relay or direct from `service.log`; 10 pings; Radmin's own latency | |
| Path MTU | pings that may not be fragmented, by bisection, when full-size ones vanish | lowers the MTU to what gets through |

Ports below 1024 and those the system hands out at random are left out of the
programs: nobody could join there. Programs of other users cannot be seen.

With the VPN off it checks what turning it on depends on: the runtime, the network
service and the NAT.

Limits:

- Windows ignores pings unless told otherwise. Without an answer there is no loss
  or MTU figure, and that alone is not reported as a fault.
- Lowering the MTU also lowers the segment size TCP announces, so both directions
  benefit. UDP games that send larger packets still depend on fragmentation.
- NAT type comes from two servers and one socket. It says what usually works, not
  what a given pair of routers will do.

**What leaves the machine:** a check sends STUN requests to
`stun.cloudflare.com` and `stun.l.google.com`. They see the public address, as any
server does, and nothing else. Nothing is sent unless the user runs a check.
