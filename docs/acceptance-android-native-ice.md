# Android native ICE runtime acceptance

The standalone lab fixture compiles against each previously pinned Android
libjuice ABI. A disposable x86_64 API 35 emulator downloads the checksummed
cross-build artifact and runs the test executable against its native library.

Two locally generated agents must gather and select a direct UDP host/peer
reflexive path, exchange exact synthetic 1200-byte datagrams in both directions
and destroy both agents. No external STUN/TURN, directory, VPN, Android app
permission or real application credentials are involved. Device shell execution
is restricted to the CI emulator; the temporary files are cleaned up.

This is an actual native runtime test only when the emulator job passes, not
an application JNI integration test. It does not prove NAT traversal between
separate Android devices, real encryption, service scope enforcement, ARM64
runtime compatibility, or a working Android tunnel. Those are separate gates.

Host sanity check: the same fixture compiled with strict warnings and passed on Node C, using pinned endpoint-only libjuice; all 208 Python regressions passed. [Android cross-build and emulator workflow](https://github.com/jamienewton2269/Connection-Commander/actions/runs/52506463090) has a successful cross-build; the Android runtime result is separate.

**Verified run, 29 December 2026:** [API 35 x86_64 emulator acceptance](https://github.com/jamienewton2269/Connection-Commander/actions/runs/52506463090) passed. The job verified the cross-built artifact manifest, loaded the Android native library, selected direct UDP candidates, exchanged exact 1200-byte synthetic datagrams in both directions and destroyed both agents. ARM64 and ARM32 remain cross-build only. This does not establish a JNI application integration or encrypted Android tunnel.
