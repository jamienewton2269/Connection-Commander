# Development history and release gates

- v0.9: passive RU XML framing parser.
- v1.0-lab: Python asyncio relay with mTLS, scoped registration, lookup, expiring single-use pairing tickets and opaque forwarding. Handover reports nine framing checks and fifteen socket checks per address family passed. Not stock RU compatible.
- v2.0: pivot to application-independent WireGuard coordination; proprietary RU negotiation suspended. Headscale selected provisionally. No new broker installed.

## Outstanding work
1. Confirm public DNS, TLS, Fasthosts access, prerequisites, upstream versions and licensing; preserve existing deployment and rollback.
2. Deploy self-hosted coordination and DERP, default-deny policy, persistent state, backups and service monitoring.
3. Enroll approved Windows viewer and host; verify overlay addresses and restricted access.
4. Test unmodified RU direct-IP connection with ordinary authentication; demonstrate operation without Windows RU Server.
5. Test IPv6 and IPv4 underlays, NAT/CGNAT, blocked UDP fallback, roaming, reconnect, revocation and reboot. Record actual direct/relay path and resource use.
6. Build directory UI/API and optional on-demand lifecycle automation; package cross-platform installers and reproducible deployment. Test mobile limitations.

No production-ready claim until end-to-end tests pass.
