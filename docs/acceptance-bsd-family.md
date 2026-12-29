# Additional BSD native acceptance

The existing FreeBSD acceptance is extended to disposable OpenBSD 7.9,
NetBSD 11.0 and DragonFly BSD 6.4.0 x86-64 VMs. Each job runs independently
in GitHub Actions with pinned VM action revisions (see the workflow).

The common acceptance script requires the full regression suite, packaged CLI,
verified local HTTPS enrollment/discovery/revocation, direct TCP exchange,
pinned endpoint-only ICE compilation, actual UDP/signalling/bridge fixtures,
and artifact checksums. The generated test TLS certificate uses an explicit
SAN config for OpenSSL and LibreSSL portability.

No production host, routes, kernel firewall, relay or persistent VPN are
configured. VM package installation is disposable; no application secrets,
external application listeners or remote debugging are supplied.

The workflow is a test gate, not a support claim. Results must be recorded
per OS, with failures separated from successful native execution. Kernel
WireGuard/tun scope enforcement and native viewer authentication remain
separate tests on each BSD family.

Initial OpenBSD run exposed the LibreSSL system trust override difference.
The portable client now accepts an explicit process-scoped CA bundle, with
certificate and hostname verification unchanged. The lab uses that option;
no OS trust store is modified. A fresh VM rerun is required.

Initial results: [DragonFly BSD 6.4.0](https://github.com/jamienewton2269/Connection-Commander/actions/runs/52499898443) passed all 201 regressions, actual HTTPS lifecycle, direct TCP, native UDP and bridge fixtures, and produced an artifact. OpenBSD passed 204 regressions and real verified HTTPS/TCP on the [second run](https://github.com/jamienewton2269/Connection-Commander/actions/runs/52500415540), then compiled libjuice but failed to locate the versioned installed shared library. The selector now handles unique versioned OpenBSD binaries without accepting ambiguous builds. Full native UDP acceptance is pending on OpenBSD and NetBSD.

OpenBSD 7.9 [third run](https://github.com/jamienewton2269/Connection-Commander/actions/runs/52500886060) passed all 206 regressions, HTTPS/TCP, native ICE UDP and bridge checks and produced a verified artifact. DragonFly also passed on that revision. NetBSD did not reach the tests: pkgsrc incorporates SQLite into Python itself, so the obsolete separate package was removed; SCP avoids the redundant rsync package install. A new native run is required.

[All three BSD VMs passed](https://github.com/jamienewton2269/Connection-Commander/actions/runs/52502702470) after the package correction, with 206 regressions, real HTTPS/TCP, ICE UDP/bridge and artifacts. NetBSD's native LAN prefix diagnostic was empty, despite the direct acceptance fixture supplying its known test prefix. The parser now recognises NetBSD's Ethernet `address:` format only for known active link interfaces and the native VM gate requires the detected prefix to cover the actual bound test address. A fresh VM run verifies this final automatic discovery improvement.

The strengthened NetBSD check still returned an empty automatically detected prefix after the first parser adjustment. Actual TLS/TCP/UDP and ICE remained successful. The failure-only diagnostic now captures the disposable VM's interface syntax to determine the remaining difference rather than loosening physical-interface validation.

NetBSD's diagnostic identified CIDR notation (`inet ADDRESS/PREFIX`) on the active wm driver. Support is restricted to NetBSD's known physical interfaces, with matching address family and unscoped addresses. A regression fixture reproduces the VM format and retains tunnel-interface exclusion. The full native acceptance reruns.

**Verified final run, 29 December 2026:** [all three additional BSD VMs passed](https://github.com/jamienewton2269/Connection-Commander/actions/runs/52506064973), each running 208 regressions and the actual HTTPS/TCP/UDP and bridge fixtures. NetBSD reported `192.168.122.0/24`, covering its native test address. No BSD kernel WireGuard/tun backend is claimed.
