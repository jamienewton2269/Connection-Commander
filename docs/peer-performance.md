# Bounded peer performance diagnostics (experimental)

A separately authorized UDP-only temporary WireGuard scope on port 49002
carries synthetic diagnostics only. The existing ICE/WireGuard lease and
scoped firewall are reused. Both endpoints must explicitly use the isolated
performance mode and select each other. No public diagnostic listener,
background test, extra route, application payload or relay is added.

The viewer sends eight bounded echo requests and two 128-datagram directional
trains, each paced at 2 ms per packet (roughly 4 Mbps offered maximum,
excluding scheduling and overhead). Reports count unique received datagrams
within a bounded observation interval. Metrics include directional loss,
offered payload rate, delivered payload goodput, RTT and mean absolute
variation between consecutive successful RTT samples. These are not a
saturated link-speed measurement or one-way jitter. Duplicate requests can
repeat only a small control report, never a second train. The session is
nonce-scoped to the authenticated private peer address and fixed service port.

Run the same disposable CGNAT lab with the additional --metrics option.
For isolated physical Linux/Windows tests, opt in with --performance on
both peers using tools/test_peer_tunnel.py and the existing approved scope
setup requirements. The desktop diagnostics panel does not yet initiate
privileged peer tunnels; these metrics are an explicit lab/CLI capability
until safe UI commissioning, approval, history and cross-platform tests.
