# Security

## Reporting a problem

Use [private vulnerability reporting](https://github.com/LinCastr/linmin-vpn/security/advisories/new)
on GitHub, not a public issue. Leave out your 26.x address, network names and
passwords. Only the latest release gets fixes.

Problems in Radmin VPN itself belong to Famatech, and problems in the Wine bridge to
[radmin-vpn-linux](https://github.com/baptisterajaut/radmin-vpn-linux). If unsure,
report here.

## What is trusted with what

| Part | Trusted with | Kept from |
|---|---|---|
| Radmin's service and Wine | the VPN's traffic, the Wine prefix, the internet | your files, D-Bus, root |
| `linmin-supervisor` | everything your user can do | root |
| `linmin-vpnd` | `CAP_NET_ADMIN`, `CAP_NET_RAW`, `/dev/net/tun` | your files, the internet, other devices |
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

**The sandbox has limits.** It hides your files, but it shares the machine's network
with Wine, and lets it see the X11 socket. Where the system forbids user namespaces
there is no sandbox at all, and the app says so.

**Without a password** means this: a member of `wheel`, `sudo` or `netdev` at an active
local session may start the VPN without typing one. So may any program that person
runs. What it gains is `radminvpn0` with an address in 26.0.0.0/8, and firewall
openings on that interface. It may also open up to eight ports from 1024 up on the
interface that leads to the internet: the app asks for the ones Radmin listens on, but
the service cannot tell whose they are.

## What leaves your machine

| To | When | What |
|---|---|---|
| Famatech's servers | while the VPN is on | what Radmin VPN sends on Windows too |
| Members of your networks | while the VPN is on | VPN traffic; your public address, if connected directly |
| Your router | while the VPN is on, if port mapping is on | a UPnP request |
| `github.com` | on start, updates and first setup | version check, downloads |
| `download.radmin-vpn.com` | first setup | download of the installer |
| `stun.cloudflare.com`, `stun.l.google.com` | only when you run the connection check | an empty STUN request |

There is no telemetry. A copy installed by a package manager does not check for updates.

A report for bug reports stays on your computer until you send it. It leaves out names
and addresses, but read it first.

Network passwords go straight to Radmin's service. They are not stored or logged by us.

## Checking a download

Every release has `SHA256SUMS` and a signed statement of which commit and workflow
built it. With the [GitHub CLI](https://cli.github.com/):

```bash
gh attestation verify linmin-vpn-x86_64.tar.gz --repo LinCastr/linmin-vpn
```

You can also build it yourself and compare: see [docs/RELEASING.md](docs/RELEASING.md).
The updater inside the app checks the SHA-256 published next to the file. That catches
a damaged download, not a compromised GitHub account; the attestation is the stronger
check.
