# Broker commissioning — 2026-12-24

Headscale v0.29.9 AMD64 installed from upstream package with matching release checksum. Caddy 2.6.2-14 installed from Ubuntu packages. Both systemd services enabled and active. SQLite initialized. Default-deny ACL (`{"acls":[]}`). Control and metrics bind loopback. Embedded DERP enabled with client verification, external DERP map disabled. MagicDNS uses a dedicated node subdomain; local DNS override disabled. Existing services preserved.

## Acceptance results

- DNS resolves to intended origin: PASS.
- Public HTTPS certificate issued by Let's Encrypt: PASS.
- Remote HTTPS `/health`: PASS, status pass.
- Remote `/derp/probe`: HTTP 200; probe only, not relay data test.
- External STUN binding request UDP 3478: TIMEOUT. Check provider firewall.
- Client enrollment, direct WireGuard, forced relay, stock Remote Utilities TCP 5650: NOT TESTED.
- Management UI and reproducible deployment installer: NOT IMPLEMENTED.

Do not open public SSH. Do not publish private keys, enrollment tokens, or private infrastructure inventory in this public repository. Preserve existing management transport. Production readiness requires all acceptance gates, backup/restore validation and client interoperability tests.
