# Development history and release gates

Historical RU protocol and relay laboratory work is retained separately.
The active project is an application-independent, direct-only directory.

## Verified milestones

- HTTPS directory, secure single-use enrollment and device presence/discovery.
- Windows and Linux direct application launch profiles; Android pilot installed
  and tested on physical hardware.
- Packet-level Linux direct ICE and WireGuard-over-ICE acceptance across single
  and compatible double NAT, including restrictive NAT failure detection.
- macOS and BSD native desktop command profiles and shared Apple Swift library
  are included in the platform development scope; native acceptance is pending.

## Outstanding work

1. Implement automatic endpoint tunnel lifecycle on Windows, Linux, Android,
   macOS, iOS/iPadOS and BSD with narrowly scoped routes and local keys.
2. Commission hardened STUN-only binding when required; keep the directory
   signalling-only and never relay remote application payloads.
3. Verify external IPv4/IPv6, carrier NAT, blocked UDP, roaming, reconnect,
   revocation, teardown and sustained application traffic on real devices.
4. Complete native viewer integration for SSH, RDP, VNC and supported vendor
   applications; verify native authentication remains unchanged.
5. Build signed installers, Apple app/extension targets, BSD service packaging
   and cross-platform automated and physical acceptance. See [platform support](platform-support.md).
6. Publish documented third-party integration APIs and SDKs.

No production-ready platform claim until its applicable end-to-end tests pass.
