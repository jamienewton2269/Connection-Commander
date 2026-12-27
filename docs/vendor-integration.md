# Vendor-neutral connectivity service

Connection Commander is a directory and signalling control plane, not a remote desktop product or relay. Third-party vendors should be able to integrate via a versioned HTTPS API and optional endpoint SDK. Preserve existing application authentication, encryption, licensing and peer identity checks.

## Proposed interface
- Authenticated endpoint registration and expiring network address candidates.
- Authorized service discovery with extensible vendor/service identifiers and port/transport metadata.
- Endpoint-local reachability measurements and route selection using LAN, global IPv6, IPv4, and compatible direct NAT traversal.
- Optional negotiated endpoint-to-endpoint WireGuard with local private keys, restricted routes and teardown. Never route application or tunnel traffic through the directory server.
- Explicit no_direct_route result when no authorized direct path exists.

## Security
Tenant and device scoped authorization, short-lived session grants, authenticated peer identity, candidate validation, rate limits, replay protection and audit events. Do not treat TCP reachability as peer authentication. Network location is endpoint addressing, not GPS tracking. Do not expose arbitrary third-party endpoints to probing.

## Implementation order
First complete existing SAGE/VEYRA BMW enrollment and directory-assisted direct RU test. Then generalize service schema, publish OpenAPI contract, implement SDK and sample adapters, add direct traversal negotiation, and test across independent networks. No relay fallback. Current APIs are experimental; this document is a proposed integration contract, not implemented functionality.

The historical RU Linux relay handover is a separate repository. Never copy current Connection Commander code into that handover.
