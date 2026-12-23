# Architecture — v2.0 proposal

A small cross-platform agent registers a durable node identity, reports address changes and maintains presence using an outbound authenticated control channel. A permitted viewer requests a node connection; the coordinator authorizes the request and coordinates peer establishment. Prefer IPv6 underlay, support IPv4 and legacy ISPs. Use stable overlay IPv4 and IPv6 addresses independent of changing internet endpoints. Direct connections are preferred; use encrypted relay fallback where NAT or firewalls prevent direct connectivity.

## Initial engine
Headscale with compatible Tailscale clients (WireGuard data plane) is the proposed first implementation, not yet installed. Use established NAT traversal and self-hosted DERP fallback rather than implementing VPN cryptography. Headscale manages a mesh and policy; strictly on-demand peer creation/removal is a separate future feature. Evaluate platform support and upstream licensing before distributing clients. Keep our directory/UI/API separate from the connectivity engine.

## Security
Enroll devices explicitly; private keys remain local. Use trusted TLS, per-device identities, least-privilege access policies, revocation and auditable authorization. Do not expose application ports publicly. Limit initial access to the approved viewer and host on TCP 5650 over the overlay. Do not enable subnet routes, exit nodes or broad mesh access by default. Preserve Remote Utilities authentication, certificates and licensing.

## Deployment
Production: Fasthosts VM, commander.jnsystems.xyz, Cloudflare DNS-only. Public HTTPS TCP 443 and trusted certificate required; UDP 3478 for STUN when using embedded DERP, subject to selected configuration. Verify origin addresses and existing services before deployment. Preserve sailing club services. Development: Debian 13 LXC.

## Platforms
Windows, Linux and macOS first; Android, BSD and iOS subject to client availability, OS permissions and background restrictions. Support ordinary IP applications including RU, SSH, RDP, file transfer and diagnostics. Future management features are separate plugins. No AI or Codex required at runtime.
