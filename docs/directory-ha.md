# Directory HA phase 1 — opt-in static-membership pilot

Connection Commander is a control plane, never a relay. An established native
direct session does not depend on broker availability; a transport or endpoint
address failure may still require fresh negotiation. The goal is independent
hosting sites, identical authorized membership, authenticated presence sharing,
and clients that can use any available directory without a single DNS or VPN
dependency.

This pilot implements active-active **presence only** with bounded pull gossip
and client failover. It is not production HA for enrollment or ICE. Use fresh
dedicated databases, isolated test devices and separately provisioned identical
static credential maps (device ID -> [group, SHA256 token digest]). Do not
enable on the existing invitation-managed Fasthost server. Dynamic enrollment
and ICE are explicitly disabled in cluster mode. Do not use this pilot for
revocation or permission changes: shut down all members and recreate pilot
databases with the new identical membership before restarting.

Each server's private config retains database, credentials and port, plus:
```json
{"cluster":{"id":"a","peers":{"b":{"origin":"https://b.example.org","key":"PAIRWISE_64_LOWERCASE_HEX"}}}}
```
Set the reciprocal member configuration on B with A's own origin and the same
pairwise key. Generate independent 32-byte random keys per unordered pair
out of band; never commit them. All origins must have correctly verified TLS
and must be explicitly operator approved. Configure the reverse proxy to pass
the cluster endpoint only over HTTPS, with request limits. No public
unauthenticated cluster endpoint, no shared database or device token transfer.
The peer authorization proof binds the direction and identical membership to
the pairwise secret; it is a reusable TLS-protected credential, not a
challenge-response or mutual TLS protocol. All authorized cluster members
are equally trusted with the full directory metadata. Pairwise key compromise
requires rotation of that key and incident review.

Client private configuration adds `"alternate_servers":["https://b.example.org"]`
alongside the existing primary `server` and pre-provisioned credentials.
Only explicitly configured origins receive credentials. Python agents report
to all configured brokers in parallel; reads prefer the last successful
broker and fail over on connection or gateway failures, not permission
denial. No automatic discovered server is trusted. Android/Apple not yet
integrated. Read pages can change during outage; refresh the directory after
failover.

Each member pulls bounded fresh presence pages from trusted peers every five
seconds after a pass. Original seen times are preserved, older replica data
cannot replace newer records, and entries expire after 90 seconds; gossip
loops cannot extend leases. Synchronize clocks via independent reliable time
sources. A future timestamp is ignored rather than counted as online.
Metadata is eventually consistent across partitions; transient duplicates,
stale addresses and missing records are possible. This is not consensus.

Production phase 2: implement consistent identity/invitation/revocation state
and replicated signalling using a proven quorum store (three independent
failure domains recommended), enforce revocation under partitions, idempotent
session creation and expiry, and authenticated membership distribution.
Provide a stable bootstrap list and per-client broker health status; consider
signed manifests and independent STUN discovery. Test outage during
negotiation, recovery, partition, stale credentials and actual carrier NAT.
Existing direct application flows must never be restarted simply because
the directory fails. No TURN, VPN concentrator, relay or payload forwarding.

## Mandatory product architecture update

Standalone mode must retain full functionality with exactly one server. Adding
an independently authorised member is optional; no minimum quorum for ordinary
already-authorised discovery or direct sessions. Security-critical membership
and revocation changes cannot silently conflict during partitions; define an
explicit administrative authority and bounded offline authorization policy.
Cluster health and loss of redundancy must be visible to viewers. The static
pilot above is not yet the production implementation of this requirement.
Every installation should retain a signed offline [recovery seed](software-dna.md)
so a healthy member can reproduce an application instance without external
repositories, then admit it using a new identity via authorised enrollment.
