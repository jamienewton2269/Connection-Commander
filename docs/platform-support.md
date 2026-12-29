# Platform support and acceptance

Connection Commander uses a small HTTPS control plane and endpoint-specific
client adapters. It must support major desktop, server and mobile operating
systems using the same directory identity and connection protocol. Native
remote-control applications retain their own authentication. There is no
server-side session relay or mandatory permanent VPN.

| Platform | Directory and native viewer | Host role | Temporary direct tunnel |
| --- | --- | --- | --- |
| Windows x64/ARM64 | Desktop UI; RDP, SSH, VNC, RU when installed | Report configured services | Native WireGuardNT 1.1 adapter, real inbound/outbound encrypted TCP, scoped denial and caller crash passed on disposable Windows CI; physical cross-platform pending |
| Linux x64/ARM64 | Python agent/desktop UI; SSH, FreeRDP, VNC | Report configured services | Scoped supervised Linux lease; isolated packet and caller-crash acceptance; simultaneous owner failure recovery pending |
| macOS Intel/Apple Silicon | Python agent; native launcher profiles; universal SwiftUI lab app built and smoke-tested | SSH or Screen Sharing/VNC when explicitly enabled | Signed macOS Network Extension or supported local adapter pending |
| iOS and iPadOS | Swift directory/Keychain/SwiftUI library; both simulator architectures compiled; signed device app pending | App-scoped capabilities only; system-wide unattended host is not promised | Signed packet tunnel extension, user consent and physical testing pending |
| Android | Android directory pilot on physical hardware; 0.3.0 native viewer handoff built, physical acceptance pending | App-scoped permitted services; no root requirement | Android VpnService integration and user consent pending |
| FreeBSD | Native VM HTTPS enrollment, direct TCP and native ICE UDP validated; physical viewer pending | Report configured services | OS-specific WireGuard/tun integration and service lifecycle pending |
| DragonFly BSD | Native VM HTTPS, TCP and ICE UDP acceptance passed | Report configured services | OS-specific WireGuard/tun integration and service lifecycle pending |
| OpenBSD | Native VM HTTPS, TCP and ICE UDP acceptance passed | Report configured services | OS-specific WireGuard/tun integration and service lifecycle pending |
| NetBSD | Native VM HTTPS, TCP and ICE UDP plus automatic LAN prefix discovery passed | Report configured services | OS-specific WireGuard/tun integration and service lifecycle pending |
| ChromeOS | Android or Linux environment where supported | Environment-specific, no assumed system-wide host | Acceptance pending |
| Other Apple platforms (tvOS, watchOS, visionOS) | Evaluate companion or viewer capabilities if useful | Subject to OS restrictions | No unsupported host claims |

The desktop profiles are tested by command construction on Linux with simulated
platform identifiers; this is not a native test on each BSD or macOS.
Terminal launch uses an argv-capable installed terminal (WezTerm, kitty or
xterm on macOS, and the platform's available terminal on other Unix desktops).
FreeRDP and VNC viewers must be installed separately where available. Remote
Utilities automatic launch is currently Windows specific; manual direct
handoff to other vendor-supported viewers may be possible.

## Portable direct traversal

The endpoint-only libjuice v1.7.6 build is pinned to an exact upstream commit.
Run `python -m tools.verify_native_ice` with Git, CMake, a C compiler and Python
on Windows, Linux, macOS or BSD. The acceptance checks real bidirectional UDP
connectivity, authenticated session/key signalling, and WireGuard-framed
datagrams through the endpoint-local bridge. The fixture packets are not
cryptographic WireGuard handshakes; see the separate Linux CGNAT packet lab
for real kernel WireGuard acceptance. No relay, root access or system routing
changes are needed for these portable checks.

The native ICE CI matrix targets Linux, Windows, and macOS on Apple Silicon
and Intel. FreeBSD 14.4 has passed native compilation and direct UDP/TCP acceptance;
see [FreeBSD acceptance](acceptance-freebsd.md). Other BSD families and actual
BSD WireGuard/firewall lifecycle remain acceptance gates.
Native Apple mobile integration requires a separate app/extension build.

## Temporary tunnel lifecycle

The shared TunnelScope/TunnelLease contract in commander/tunnel.py limits a
session to two private endpoint IPs, one TCP or UDP service, a bounded
lifetime, and an explicit viewer or host role. There is no default route or
relay fallback. The Linux backend creates an ephemeral WireGuard interface,
route to the peer only, and its own scoped nftables table. It removes those
objects on normal close, negotiation failure, expiry or pump failure; the
separate supervised Linux owner cleans on caller death/IPC EOF. If the owner
also dies or kernel cleanup fails, persistent scoped nftables rules remain;
production supervisor recovery of residual resources still requires testing. It requires a local
administrator and currently supports IPv4 tunnel addresses only. Apple and BSD
backends must enforce the equivalent policy before being enabled.

## Windows development

The Windows native scope guard under native/windows uses a dynamic,
transactional Windows Filtering Platform session with block-only rules for
a dedicated adapter. The corresponding Python binding validates the scope
and handles the guard lifetime. It is an experimental component: compile
and invalid-adapter checks alone do not test native packet filtering; subsequent disposable Windows packet and caller-crash tests passed. The WindowsTunnel lifecycle orchestrator now implements the tested ordering
through a driver contract; an experimental concrete WireGuardNT 1.1 driver is now available. It must create an initially down adapter, install the guard
before enabling the adapter, remove its routes and interface before releasing
the guard, and prove that approved traffic works and unrelated traffic is
blocked (including during crash recovery). No existing firewall policy is
disabled and no system-wide VPN is configured. Do not enable this guard
on a pre-existing network interface or deploy it before packet acceptance. Unit tests simulate the driver and guard and verify
rollback, route-conflict refusal, and retaining the guard if adapter removal
fails. This does not establish crash-atomic cleanup across Windows driver and
WFP process lifetimes.

## Apple development

The Swift package under `apple/` includes validated configurable HTTPS
origins, manual one-time enrollment, origin-bound credentials, Keychain storage,
and a reusable SwiftUI discovery screen. It builds as a library for macOS 13+
and iOS/iPadOS 16+. A universal macOS test app is built from the shared library;
see [macOS lab build](../apple/MACOS-LAB.md). It is ad hoc signed, not notarized,
and uses session-only credentials. A distribution-signed app, iOS/iPadOS host
app, camera QR support, local network permissions as required, and physical device
testing remain. The candidate library now performs a
fresh authenticated lookup, numeric local Ethernet/Wi-Fi or global IP
ranking, bounded Network.framework TCP probe, and native URI/explicit
clipboard handoff. RU has no assumed URL scheme. The selected client
retains its own authentication, and no relay is attempted. The embedding
app must declare the appropriate local-network usage description on iOS
and iPadOS. Compilation and tests are not physical viewer login evidence.
macOS Data Protection Keychain use also requires the appropriate signed app
configuration. No keychain access is assumed in an unsigned unit test.

The [Apple CI workflow](https://github.com/jamienewton2269/Connection-Commander/actions/runs/52478448007) passed 201 Python tests, five Swift tests including a real loopback TCP probe, both iOS simulator architectures, and universal macOS app executable smoke testing. An iPad uses the same iOS target; a native iPad interaction test
is still required. For Apple packet tunnels, implement an entitlement-backed
Network Extension, following Apple's official
[NEPacketTunnelProvider documentation](https://developer.apple.com/documentation/networkextension/nepackettunnelprovider).
Only the selected peer/service should be routed. App signing, distribution,
and user authorization are deployment requirements.

## BSD development

Keep the portable Python directory protocol independent of Linux-specific
network namespace, nftables and WireGuard configuration commands. Use the
OS's native tun/wg support and service manager through a dedicated adapter;
support is determined by installed tooling and OS version. Acceptance requires
a real VM or machine for each BSD family and checks for reconnect, teardown,
permissions and native viewer interoperability.

## Release gates

Every supported platform must demonstrate enrollment, credential persistence,
directory presence/discovery, reachable direct native service, clean failure
when no direct path exists, and tunnel setup/teardown where supported. Mobile
background behavior and unattended-host capability must be tested within OS
restrictions. All runtime addresses are operator-provided; no mandatory public
server address or provider-specific VPN is embedded.


The explicit experimental factory `commander.tunnel_windows.native_windows_tunnel`
takes trusted absolute paths to the official architecture-matched WireGuardNT
1.1 DLL (with an independently verified SHA256), the installed WireGuard
key utility, and the compiled Commander native helper. The driver generates a
key locally, creates a new down adapter, configures one peer and a loopback
endpoint, and uses IP Helper active-only /32 addressing and routing.
It checks route conflicts and confirms adapter removal before dropping the
WFP guard. No driver package is automatically downloaded or installed.
The Windows CI additionally compiles a static ABI check against upstream
WireGuardNT 1.1 source revision fef7bc4377a4f49ffa7c30841b48808fda578cad
and verifies the header SHA256. The separate disposable Windows native lab has verified real encrypted
TCP traffic and scope enforcement in both directions, as well as abrupt
caller termination cleanup; physical Windows-to-Linux acceptance remains. The official binary is
not bundled, and the implementation must not be enabled on production
endpoints until successful native Windows-to-Linux testing in a dedicated lab.

Android native ICE: [API 35 x86_64 emulator direct UDP acceptance passed](https://github.com/jamienewton2269/Connection-Commander/actions/runs/52506463090), with ARM64/ARM32 cross-builds. This is a standalone native fixture, not an integrated Android temporary tunnel. See [runtime acceptance](acceptance-android-native-ice.md).
