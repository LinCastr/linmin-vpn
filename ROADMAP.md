# Linmin VPN in restricted networks

The goal is a network that its members can operate even when a provider's
coordination or relay infrastructure is unreachable, including in Russia.
This checkout adds client controls. It still needs a compatible service.
There is no bundled coordination server, censorship-resistance guarantee or
working exit node.

## Available in this checkout

The v1.1.0 baseline has a native Linux client, headless CLI, network and member
management, chat, direct and relayed channels, automatic reconnect, firewall
controls, diagnostics and six languages. The compact Simple view remains the
default. Choose **System → Settings → View → Full** for the sidebar, peer
endpoints, network management, session counters and **Policies & Diagnostics**.
The changes below are source-tree capabilities, not a claim about published
v1.1.0 binaries. Update the supervisor, Linux helper, systemd unit and Polkit
policy together with the client.

### Coordination server

Stop the VPN before changing servers. The CLI accepts a relative or absolute
path. The Full dialog requires an absolute path. Supply the **raw big-endian
public RSA modulus** obtained through a trusted channel. A PEM certificate or
private key is unsuitable. Structural validation cannot establish who runs
the service.

```sh
linmin-vpn down
linmin-vpn server status
linmin-vpn server set 192.0.2.10 18301 ./modulus.bin
linmin-vpn server official
```

The address is illustrative. The last command restores the official selection.
The next start uses the selected bootstrap. A custom slot is keyed by IPv4
address and port and retains its own modulus and identity. The official
profile and legacy Wine import stay separate. The selected bootstrap may
differ from the assigned home server. A valid file and successful switch do
not establish reachability or compatibility.

### Outgoing broadcasts

```sh
linmin-vpn broadcast status
linmin-vpn broadcast include 10001 10003
linmin-vpn broadcast exclude 10002
linmin-vpn broadcast all
```

Use peer RIDs from the roster. Selection applies across networks, survives
renames and is saved in the user's network settings in `config.json`. It
applies before connection and through the live engine command. Empty lists
are rejected. **All** is the default. This selects VPN broadcast recipients.
LAN search copying, unicast, direction-specific blocks and firewall policy
are separate controls. Review saved RIDs when moving between deployments.
The CLI reports the saved choice. A failed live update can leave the previous
policy in effect until retry or restart.

### Local names on Linux

```sh
linmin-vpn hosts preview
linmin-vpn hosts on
linmin-vpn hosts on team.internal
linmin-vpn hosts
linmin-vpn hosts off
```

Off by default. The preview uses the current roster, even with the switch
off. For example, an alias of `Lab PC` can become `lab-pc.linmin.internal`.
Use `ssh lab-pc.linmin.internal` if the peer already allows SSH. Enabling
names does not open SSH or run a DNS service. Duplicate labels receive RID
suffixes. Aliases without usable ASCII letters or digits are omitted.

Use a dedicated private suffix below `.internal`. Each label must be 1–63
ASCII letters, digits or internal hyphens. The suffix may use up to 189 bytes.
The helper requires separate administrator consent and validates at most
1,024 names with usable VPN addresses. This affects all users on the machine.
Changes are asynchronous. Inspect `linmin-vpn hosts` for failures.

The dedicated helper operation owns only the lines between
`# BEGIN linmin-vpn` and `# END linmin-vpn`. It removes them on disable,
session close or owner loss, and checks for leftovers after a crash.
The service can write the existing file under `/etc` and cannot rename its
neighbors. Updates use a locked in-place write with error rollback. See
[Security](SECURITY.md) for crash and concurrent-edit limits.

### Linux interface name remains fixed

The OpenRad setting alone cannot rename the TAP. The privileged helper creates
`radminvpn0` exclusively, marks it with an ownership alias, checks its index,
and uses that fixed name to recover after a crash. The supervisor attaches
by name. Route ownership, sysctl paths, nftables, iptables, firewalld, and
NetworkManager and NixOS exclusions also depend on this contract.

A replacement needs session-bound name and index tracking, exclusive creation,
durable recovery after losing process state, and consistent firewall cleanup
and packaging. It must reject existing links and hostile names and survive
replacement of a link with the same name. Changing only the engine preference
would leave those safety checks inconsistent. The namespace suite exercises
refusal of rename requests and preservation of unrelated interfaces.

### Experimental routing preview on Linux

```sh
linmin-vpn routes plan "$PEER_VPN_IP" 10.20.0.0/16 192.168.40.0/24
linmin-vpn routes plan "$PEER_VPN_IP" exit
```

Choose a connected peer. The Full dialog and CLI preview IPv4 plans only.
The CLI returns JSON with `applied: false`. No forwarding, NAT, firewall
change, gateway or route is installed. The helper still rejects `gateway`.

The planner accepts canonical, non-overlapping RFC 1918 prefixes or an
explicit exit request. It requires endpoint information and proposes a
separate routing table. More specific Linux throw routes resume the prior
policy lookup for the VPN range, bootstrap, home server, discovery servers,
peer coordinators, direct endpoints and relays. The lookup rule comes last
and is removed first. Rollback reverses only successful exclusive additions.
This is a snapshot. It cannot protect future endpoints or track a changed
uplink. An executor would need to reserve an unused table and rule priority,
refresh exceptions before dialing, and verify ownership during recovery.

OpenRad's Ethernet forwarding checks authenticated source and destination
addresses. A default route via another peer alone cannot carry arbitrary
destinations or return packets. A working Linux-to-Linux implementation
needs explicit peer capability negotiation, authenticated routed traffic,
source and destination policy, forwarding and return-path handling, and
tests of failover, teardown and isolation on two real hosts.

## Missing service and client work

### Self-hosted coordination and relay

The vendored OpenRad code implements **clients**. Its local control socket,
peer listeners and test fixtures do not provision other clients or operate a
relay. A deployment must implement the following observable contracts.

| Client path | Required service behavior |
| --- | --- |
| `session.rs` and `config.rs` | Accept framed TCP service sessions on the configured port, shared by bootstrap, home and peer coordination hosts. Complete the version exchange, RSA bootstrap, authenticated challenge and confirmation, and encrypted channel transition expected by the client. |
| `Session::provision_controlled` and `Identity::registered` | For registration purpose 3, handle login and optional IPv4 redirect (operation 12), then LoginComplete (21) and Registered (8). Persist a unique RID, VPN address, device credentials and home assignment. Recover safely from uncertain registration outcomes. |
| `Session::attach_with_stop` and `runtime.rs` | For purpose 4, accept the assigned identity, return LoginComplete, discovery hosts, membership and the device address, then maintain state updates, network operations, role checks, presence and chat. |
| `PeerChannel` and `incoming.rs` | For purpose 5, coordinate both ends for the target RID, issue correlated NewConnection (11) data, exchange TCP and UDP candidates and support mapped-address discovery. |
| `RelayOffer` and `RelayPreparation` | Issue a matching relay offer (23) with connection ID, host, port and 256-byte ticket. Pair authorized TCP connections, acknowledge the ticket before peer authentication, then carry the peer channel. Enforce expiry, replay protection, quotas and cleanup. |

No server-side credential store, membership authority, coordinator, ticket
issuer or production relay pairing service is provided. Interoperability
requires independent server and client tests, including two fresh profiles,
rejoin, revoked membership, forced relay and failure recovery.

### Remaining milestones

- **Reachability in restricted networks.** Add configurable relay discovery
  and health checks, a custom relay list and a mutually supported TLS transport
  over TCP 443. Verify certificate handling and measure performance under
  real filtering and DPI. Changing the existing TCP port does not add TLS.
- **Access control and identity.** Enforce declarative ACLs on authenticated
  devices and subnet advertisements. Add expiration, revocation and rotation
  of keys, enrollment and SSO through OIDC.
- **Windows and mobile.** Build native Windows, Android and iOS clients
  with equivalent server selection, local naming, routing and ACL support.
  Official Windows Radmin interoperability on the official network does not
  provide those extensions or enroll Windows peers in a custom deployment.
- **macOS.** Complete the menu bar icon, LAN search forwarding, in-app updates,
  signing and notarization, and automated release ZIP production and testing.

## Verification boundary

Linux coverage includes isolated supervisor and CLI tests, profile switching,
live command dispatch, private-name generation, a real helper on a private
D-Bus with test Polkit and a bind-mounted hosts fixture, and pure route
validation and rollback tests. Headless Wayland captures cover the compact
window and Full controls. These checks do not establish live VPN or custom
server interoperability, two-host routing, resistance to filtering in any
country, or behavior on macOS, Windows or mobile devices.
