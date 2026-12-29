# Android authenticated ICE path probe (experimental)

The native Android ICE application runtime and standalone fixtures passed on API 35 x86_64 at bc8f6288. This stage adds the authenticated HTTPS signalling client for the existing /v1/ice contract and a bounded one-shot direct-path probe. It accepts only description, candidate and done messages. It never transmits application bytes, creates a VPN or returns a live socket. The peer closes on every exit. The caller must explicitly authorize the peer and maintain a current authorization/network predicate; UI activation is not included.

Directory requests use the existing device identity and bearer token over HTTPS with platform certificate validation, no redirects, bounded messages and timeouts. No new credentials, no relay endpoint, no server modification. The probe checks both gathering completions and a completed selected direct pair. Unit tests exercise message ordering, timeout, cancellation, unexpected payload, rejection and clean ownership. Cross-platform live directory interoperability, encrypted tunnel integration and physical mobile CGNAT acceptance remain separate gates.

The first two-agent probe timed out at the nomination gate. The adapter now
selects libjuice's initial controlling/controlled roles through deterministic
ordering: the session initiator gathers before remote SDP, the responder only
after receiving SDP. Both completion and direct-pair validation remain required.

The next emulator test still timed out in CONNECTING. The native role order
was independently reproduced on Linux with both peers reaching COMPLETED.
Diagnostic output now reports only state, message kinds and counts (never
SDP, addresses or credentials), collects both worker failures and fails
immediately when an endpoint declares gathering complete with no direct candidate.

A disposable Linux reproduction showed that closing the first COMPLETED
peer could strand the other in CONNECTING. The probe now exchanges a null-only
`probe_ready` marker after local completion and waits for both endpoints
before closing. The directory permits the marker only after both sides have
published a description, a direct candidate and gathering completion, and
never within a WireGuard/tunnel-scope session. Python negotiation supports
this as an explicit probe-only mode; existing tunnel sessions are unchanged.
This requires a coordinated directory upgrade before live deployment.

The isolated HTTPS acceptance fixture uses the actual directory API and a
new short-lived CA/server certificate generated in CI. The certificate is
trusted only by the instrumentation process for positive tests; production
TLS settings and Android system trust are unchanged. Test assertions cover
untrusted certificates, wrong hostnames, bad credentials, cross-owner
isolation, premature readiness and native direct negotiation via HTTPS.
