# Development status — 2026-12-27

## Architecture
Directory and authenticated signalling only on Fasthosts; no application relay or mandatory VPN. Prefer direct LAN, IPv6, IPv4 and ICE/STUN; optional direct endpoint WireGuard. Existing applications retain their own authentication and encryption.

## Verified baseline
- 102 regression tests previously passed; libjuice direct IPv4/IPv6 same-machine tests passed. Independent NAT tests outstanding.
- HTTPS directory deployed; production enrollment and ICE deployment unverified.
- Android Kotlin lookup alpha 0.1.0 built by Actions run 52141491931; artifact 17989450178. Aurora reports App not installed; exact cause unknown. Local ADB acceptance deferred until phone returns home.
- SAGE has Android SDK, JDK17, Gradle and NDK. MCP long-running execution and status reporting unreliable; use CI for independent build validation.

## Infrastructure follow-up (separate from application development)
Aurora VPN handshake and SAGE-to-Aurora ping verified after temporary route and runtime firewall changes. ADB pairing failed. Disable wireless debugging when not testing; remove temporary broad TCP permissions and SAGE route when no longer needed. Permanent DrayTek route pending; verify HA next hop before commissioning. Do not change production routing without authorization.

## Next milestones
1. APK signature, manifest and archive validation in CI; stable signing via protected credentials, never commit private keys.
2. Secure Android credential storage and device dashboard.
3. Native libjuice NDK integration and authenticated negotiation; secure data transport and application adapters.
4. Windows integration and production enrollment.
5. Local Android installation diagnosis, independent-network direct tests, and proof of no relay.

Distinguish implemented, compiled, tested, deployed and commissioned. Continue independent development despite deferred phone acceptance. No claim of production readiness.

## Aurora acceptance update — 2026-12-27
- CI run 52153643305 completed successfully, including APK verification; artifact 17992854213.
- User confirmed local wireless ADB installation success and supplied screenshot of running credential-management UI.
- Original installation failure cause remains unknown. Latest installation and launch acceptance passed.
- Screenshot shows clipped title; correct system-bar insets for target SDK 35.
- Credential encryption persistence, authenticated lookup, production enrollment and independent network negotiation remain unverified.
- MCP remote execution unavailable; manual local ADB used successfully.
