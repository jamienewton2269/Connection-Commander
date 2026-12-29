# Android native application ICE integration (experimental)

The Kotlin wrapper and JNI adapter use the same exact pinned upstream native
component, with a private per-agent handle and a bounded callback queue. The
JNI library is statically linked and cross-built for the three Android ABIs;
there is no global native owner or Java callback from a native worker thread.
Only initial ICE credentials and numeric direct UDP candidate types are
accepted; TURN and ICE-TCP are not configured. The wrapper requires a selected
direct UDP pair before sending, limits datagrams to 1200 bytes, and closes
idempotently. Native queue overflow fails closed. The runtime test uses
in-memory credentials and synthetic bytes; no real users or application data.

CI stages JNI binaries into a disposable debug APK only and runs AndroidX
instrumentation on the same emulator as the standalone fixture. Regular APK
builds do not bundle this experimental library. No UI invocation, signalling
server integration, STUN configuration, device authorization, VPN permission,
WireGuard encryption, protected transport sockets or routing changes are
enabled. These are separate required milestones before actual mobile use.

The 2 instrumentation tests cover direct negotiation, exact bidirectional UDP,
closed-handle rejection, send-before-connect rejection, and invalid/relay
candidates. Runtime results must be observed rather than inferred from build.

The isolated emulator fixtures explicitly bind to one local IPv4 (the app
uses its active non-VPN network). This avoids nondeterministic selection
between virtual radios and avoids Android wildcard interface enumeration.
Both fixtures report independently; either failure fails CI. This fixture
is not evidence of NAT traversal, IPv6 or production network selection.
