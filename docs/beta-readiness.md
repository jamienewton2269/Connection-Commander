# Beta acceptance and handover — 29 December 2026

Current tested source baseline: `5bf0652acc406ce2bd7bda0493906e18e7f9dde6` (macOS lab app merge). This is a development candidate, not an unconditional production release.

| Area | Evidence |
| --- | --- |
| Core directory and portable CLI | 208 regression tests (current source; BSD results below); actual HTTPS enroll/discover/revoke and direct TCP exchange |
| Windows temporary tunnel | [Outbound encrypted traffic](https://github.com/jamienewton2269/Connection-Commander/actions/runs/52426581230), [inbound scoped traffic](https://github.com/jamienewton2269/Connection-Commander/actions/runs/52430621659), [caller death cleanup](https://github.com/jamienewton2269/Connection-Commander/actions/runs/52446383228). Real Windows adapter, temporary narrow lab firewall allowance removed. Not physical Windows-to-Linux. |
| Linux temporary tunnel | Actual kernel WireGuard over direct ICE, three simulated NAT boundaries, IPv6 outer path, permitted TCP and blocked unrelated service, restrictive NAT fails without relay. Two separate packaged owners achieved stock OpenSSH authentication in isolated namespaces. |
| Owner packages | [Windows executable](https://github.com/jamienewton2269/Connection-Commander/actions/runs/52454048781), [Linux portable package](https://github.com/jamienewton2269/Connection-Commander/actions/runs/52454048739). See [owner package](owner-package.md). |
| Android | Physical A71 direct SSH verified; separate 0.3.1 QR pilot [build](https://github.com/jamienewton2269/Connection-Commander/actions/runs/52495306459) passed. Reciprocal IPv4/TCP scope and packet-gate [unit tests/build passed](https://github.com/jamienewton2269/Connection-Commander/actions/runs/52502986123). Native x86_64 Android API 35 [ICE UDP runtime passed](https://github.com/jamienewton2269/Connection-Commander/actions/runs/52506463090); physical QR handoff, JNI and actual Android tunnel remain pending. |
| Apple | [macOS lab app](https://github.com/jamienewton2269/Connection-Commander/actions/runs/52478448007): universal binary, ad hoc signature and executable smoke test; five Swift tests, iOS simulator arm64 and x86_64 build. Physical and distribution signing not verified. |
| DragonFly BSD | [Native VM acceptance](https://github.com/jamienewton2269/Connection-Commander/actions/runs/52499898443): HTTPS, direct TCP and UDP passed. OpenBSD 7.9, NetBSD 11.0 and DragonFly [all passed](https://github.com/jamienewton2269/Connection-Commander/actions/runs/52506064973), including automatic LAN prefix discovery. | 
| FreeBSD | [Actual VM acceptance](https://github.com/jamienewton2269/Connection-Commander/actions/runs/52469913107): native portable CLI, HTTPS, TCP and UDP. No kernel tunnel or physical viewer claim. |

## Definition of the next working Windows/Linux beta

1. Use separately authorized Windows and Linux endpoints with the existing compatible HTTPS directory, isolated test identities, verified native component hashes and reciprocal versioned service scope. Do not create a new directory service or relay.
2. Demonstrate an actual native-client authenticated session through a direct temporary encrypted path in both host/viewer roles, scoped unrelated-port denial and bounded teardown. Verify the normal user launches the viewer independently of the network-administration owner.
3. Compare before/after interface, routes, service state and firewall policy. Existing production VPN, identities and other services must remain unchanged. Demonstrate the caller crash path; simultaneous native owner loss is an explicit remaining gate.
4. Verify separately network boundaries, including restrictive cases where a direct path cannot be constructed. Report unreachable, not a relay or false success. Do not claim real carrier NAT acceptance from a simulator.
5. Publish verified source and reproducible packages; report platform and physical acceptance gaps honestly.

Current scope: direct directory/signalling only; user-supplied compatible directory endpoint, no hard-coded infrastructure, no payload relay, no mandatory permanent VPN. No server-side application/tunnel forwarding. App authentication remains with the selected native client. Android, Apple and BSD temporary-tunnel adapters remain separate platform work; no unattended phone-host claims.
