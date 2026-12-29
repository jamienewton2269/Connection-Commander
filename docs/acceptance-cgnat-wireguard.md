# Packet-level CGNAT and direct WireGuard acceptance

Date: 2026-12-28. Tested source: `6bd19d241ebbb7b851d4ff512da0a1100324b9b5`.
All 148 Python regression tests passed. The native Linux packet lab ran on
a non-root user's isolated network namespaces with pinned libjuice v1.7.6
(commit `9924b454794e00237192c799b7d07d9c7b00af2e`).

## Actual topology and results

One Linux endpoint was behind one NAT; the other behind an inner residential
NAT and an outer shared-address-space CGNAT (100.64.0.0/10). A simulated public
segment contained the existing directory HTTP API and an isolated STUN binding
responder. There was no TURN or payload relay. No real network interfaces,
firewalls, or production servers were changed.

- Ordinary Linux masquerading: a packet trace demonstrated an outer source
  port change between the STUN-observed flow and a peer connectivity check.
  With strict filtering, the observed attempt failed. This is useful evidence,
  not a universal claim about Linux NAT or all carriers.
- Explicit compatible NAT profile: real kernel NAT rules implemented stable
  UDP mappings and a contacted-peer filter. STUN observed both public
  candidates, actual libjuice ICE checks succeeded, each endpoint generated
  its temporary WireGuard key locally, and authenticated directory signalling
  exchanged the public keys. Native kernel WireGuard handshakes and TCP
  application data succeeded across all three NAT boundaries.
- Restrictive profile: different UDP source-port mappings for STUN and peer
  destinations at the outer NATs, with strict filtering, resulted in a
  correctly reported unavailable direct route. No WireGuard interface was
  created and no relay fallback was attempted.

The successful test carries WireGuard ciphertext through the same live
selected ICE agent/socket rather than starting a separate internet-facing UDP
socket that could obtain a different NAT mapping. The local adapter only binds
loopback; the tunnel configuration restricts routes to the remote tunnel IP.
The example MTU is 1100 to keep encrypted UDP datagrams within the current
1200-byte adapter limit. No session payload traverses the directory API or STUN
responder. Linux namespace teardown removes the lab interfaces and routes.

The authenticated directory is trusted to associate public keys with the
selected device identities. WireGuard private keys are generated and retained
on the endpoints. Remote-control service authentication remains independent.
Production endpoint identity binding/key lifecycle and service-level route
restriction require additional integration and acceptance testing.

## Reproduction

Run from the repository root on an unprivileged Linux account allowing user
and network namespaces, with iproute2, nftables, WireGuard, and the pinned
libjuice shared library available. The lab refuses to run without a fresh
isolated network namespace and a non-root user mapping.

```sh
COMMANDER_LAB_PARENT_NETNS="$(readlink /proc/self/ns/net)" PYTHONPATH=. \
  unshare -Urn python3 tools/test_cgnat_wireguard.py /path/to/libjuice.so
COMMANDER_LAB_PARENT_NETNS="$(readlink /proc/self/ns/net)" PYTHONPATH=. \
  unshare -Urn python3 tools/test_cgnat_wireguard.py /path/to/libjuice.so --restrictive
```

Optional `--trace` captures UDP headers in the isolated namespace only.
`--masquerade` selects ordinary kernel masquerading for exploratory tests;
its outcome is intentionally not guaranteed. The default compatible profile
uses an explicitly modelled stable mapping, not a claim that all NATs behave
that way. The lab uses a minimal IPv4 STUN responder only inside the private
test topology; it is not a public-service deployment configuration.

## Remaining production work

- Integrate endpoint tunnel setup/teardown, authorization and narrow
  service routes on supported platforms, using the reusable direct ICE
  WireGuard adapter.
- Commission a hardened STUN-only public binding facility if required,
  without adding a payload relay; the existing HTTPS API handles signalling.
- Verify true external mobile/carrier NAT cases, path changes, sustained
  traffic, loss, MTU, security and native viewer launch.
- Retain the direct-only failure behavior for incompatible NAT pairs.

## Reusable endpoint lifecycle update

The newer lab exercises the shared TunnelLease and native LinuxTunnel
backend rather than configuring WireGuard directly in the worker. Each
endpoint uses a private /32, a route to only its peer /32, and an ephemeral
nftables table that permits the selected service in the proper direction.
It also tests a connection to a second, non-authorized listening TCP port
and verifies the viewer's output drop counter. The worker checks that its
interface and firewall table have been removed before namespace cleanup.
No production infrastructure is used by this test.

## Supervised Linux endpoint owner

The Linux peer acceptance and CGNAT packet workers use a separate spawned
owner process that exclusively holds the native kernel adapter and local
private key. The caller owns the ICE bridge and a private local IPC pipe.
Normal close or caller death (pipe EOF) triggers scoped cleanup; the owner
retains the firewall until it confirms native interface removal. No relay or
network service is introduced.

Run the real caller crash recovery check in a fresh unprivileged disposable
namespace (never on a production network):

```sh
COMMANDER_LAB_PARENT_NETNS="$(readlink /proc/self/ns/net)" PYTHONPATH=. \
  unshare -Urn python3 -m tools.test_linux_supervised_cleanup
```

The fixture confirms a real adapter and dedicated firewall table exist,
kills only the caller, then waits for the separate owner to remove both.
Simultaneous owner/caller termination or a failing kernel cleanup operation
remains a production recovery gate. No claim is made that all crashes or
host shutdowns are covered.
