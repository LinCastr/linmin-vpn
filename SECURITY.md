# Security

## Reporting a problem

Use [private vulnerability reporting](https://github.com/LinCastr/linmin-vpn/security/advisories/new)
on GitHub, not a public issue. Leave out your 26.x address, network names and
passwords. Only the latest release gets fixes.

Problems in Radmin VPN and its servers belong to Famatech, and problems in the protocol
implementation to [openrad](https://github.com/gringoestrangeiro/openrad). If unsure,
report here.

## What is trusted with what

| Part | Trusted with | Kept from |
|---|---|---|
| `linmin-supervisor` (speaks the protocol, reads what peers send) | everything your user can do | root |
| `linmin-vpnd` | `CAP_NET_ADMIN`, `CAP_NET_RAW`, `/dev/net/tun`, the existing `/etc/hosts` file on Linux | your files, the internet, other devices |
| Members of your networks | pings and ports 1024–65535 on `radminvpn0` | ports below 1024 (SSH, file sharing, printing), if your system has a firewall; the ports you block |

**The people in your networks are the main exposure.** With the firewall switch on,
any program of yours listening on all addresses on a high port can be reached by
them, as in a LAN. **Without a firewall on your system, so can the ones below 1024.**
The connection check lists what friends can reach, and "Ports closed to friends" under
Settings → Network closes what is not for them, with or without a firewall. Join
networks of people you know, or turn the switch off when you do not host.

**"Send LAN searches to the VPN" tells them more.** While it is on, broadcasts of the
programs on this computer also reach every member of your networks. Common services at
home are left out, but no list has them all. It is off unless you turn it on.

**There is no sandbox.** The engine that parses what servers and peers send runs as your user.

**Without a password** means this: a member of `wheel`, `sudo` or `netdev` at an active
local session may start the VPN without typing one. So may any program that person
runs. What it gains is `radminvpn0` with an address in 26.0.0.0/8, and firewall
openings on that interface. It may also open up to eight ports from 1024 up on the
interface that leads to the internet: the app does not ask for any, but
the service cannot tell who does.

For headless servers, administrators can grant the same network and firewall
permissions to selected accounts through the `linmin-vpn` group. This applies
in SSH sessions and systemd user services. The supervisor still runs as the
account that starts the VPN.

**Local peer hostnames** are off by default. Linux requires separate administrator
authorization for the session. The network and firewall grants above do not
authorize this operation. Names in the managed block affect all local users.
Only use a dedicated suffix below `.internal` and trusted networks. Peer aliases
can change, so verify SSH host keys independently. The helper accepts at most
1,024 validated names and VPN addresses from the session owner. It takes no
file path. The systemd unit grants write access only to the existing hosts file
under `/etc`. The helper locks that file, preserves its inode and permissions,
and restores the old tail on write errors. This in-place update is not crash
atomic. Avoid simultaneous edits. If the block is malformed or ambiguous,
the helper refuses to rewrite it. Inspect it manually after an interrupted write.

**On macOS** (experimental) the service answers root and whoever is logged in at the
Mac's own screen, over a socket. It gives the app the frames of its own interface,
`feth2600`, and never the device it reads them with. It has no sandbox around it, and
the packet filter blocks what you block; everything else is up to the macOS firewall.

## What leaves your machine

| To | When | What |
|---|---|---|
| Selected coordination service (Famatech by default) | while the VPN is on | what Radmin VPN sends on Windows too |
| Members of your networks | while the VPN is on | VPN traffic; your public address, if connected directly |
| `github.com` | on start and updates | version check, downloads |
| `stun.cloudflare.com`, `stun.l.google.com` | only when you run the connection check | an empty STUN request |

There is no telemetry. A copy installed by a package manager does not check for updates.

A report for bug reports stays on your computer until you send it. It leaves out names
and addresses, but read it first.

Network passwords go to the selected service as Radmin sends them. Only use a trusted server and independently verify its public modulus. They are not stored or logged by us.

## Checking a download

Every release has `SHA256SUMS` and a signed statement of which commit and workflow
built it. With the [GitHub CLI](https://cli.github.com/):

```bash
gh attestation verify linmin-vpn-x86_64.tar.gz --repo LinCastr/linmin-vpn
```

The updater inside the app checks the SHA-256 published next to the file. That catches
a damaged download, not a compromised GitHub account; the attestation is the stronger
check.
