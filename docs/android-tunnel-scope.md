# Android temporary direct-tunnel scope (experimental foundation)

The Android viewer's first eligible temporary tunnel is IPv4/TCP only, with
one selected peer and one authorised service port. `AndroidTunnelScope`
implements the exact reciprocal version-one contract used by the directory.
`AndroidTunnelPacketGate` is a bounded, fail-closed plaintext packet gate
for eventual integration before encryption and after authenticated decryption.
It rejects non-IPv4/TCP, malformed lengths, fragments, address/port mismatches,
unsolicited inbound traffic and untracked tuples; only an outbound viewer
SYN opens a tuple. The Android TCP stack retains sequence/checksum validation.
The guard deliberately refuses excess tuples instead of evicting scope state;
reset and whole-lease teardown clear state. This is not a complete TCP
firewall or a VPN service; it is currently unit-tested code only.

Before enabling a tunnel: require verified HTTPS lookup of the exact selected
host and advertised port; authenticated reciprocal contract and public keys;
direct ICE only with no TURN; OS consent; route/address overlap refusal;
a dedicated per-app `VpnService` route for the peer /32 only; successful
underlay binding and protected transport sockets; WireGuard encryption and
an integration path that actually passes every plaintext packet through the
gate. Never give an unfiltered raw TUN descriptor directly to a backend.
Never displace an unrelated active VPN; never add a default route, DNS override,
IP forwarding or service listener. Fail closed on revocation, network change,
expiry, transport loss, malformed peer scope, or unsupported capability.

The current APK does not start a VpnService, request its permission or alter
routing. Direct viewer handoff stays unchanged. The next gate is a native
encrypted transport implementation and actual emulator/device packets
(including denied traffic and cleanup), not simply successful compilation.

The separate Android native ICE CI job cross-compiles the same pinned libjuice
revision for arm64-v8a, armeabi-v7a and x86_64 (API 26 minimum), checks architecture
and 64-bit ELF load alignment, and archives the source/license/digests. No
library is added to the APK yet. Successful compilation does not establish
JNI, actual Android UDP connectivity, WireGuard or packet-gate integration.

[Android gate APK/unit test build](https://github.com/jamienewton2269/Connection-Commander/actions/runs/52502986123) passed. [Native ICE cross-build](https://github.com/jamienewton2269/Connection-Commander/actions/runs/52503523421) passed for all three ABI targets, ELF checks and SHA-256 manifest. The native artifact has not been exercised on a phone/emulator or embedded in the APK. The older pinned NDK is for the experimental build; reassess supported toolchain before production release.

[Native Android emulator runtime](https://github.com/jamienewton2269/Connection-Commander/actions/runs/52506463090) now passed real local endpoint-only UDP exchange using the Android library. See [runtime acceptance](acceptance-android-native-ice.md). The packet gate remains separately unit tested and has not yet been wired into a VPN or encryption engine.
