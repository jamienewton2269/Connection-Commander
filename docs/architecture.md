# Active architecture — direct-only connection directory

Connection Commander is an application-independent HTTPS directory and connection
signalling service. The client reports presence and service endpoints, then the
viewer discovers the peer and attempts a direct connection. Prefer a viable LAN,
IPv6 or IPv4 path, then authenticated direct ICE negotiation and an optional
temporary endpoint-to-endpoint WireGuard path. A connection that cannot find a
viable direct route fails cleanly. There is no server-side application/WireGuard
relay, DERP or mandatory VPN.

The server address is supplied by the operator. Enrollment uses single-use
invitations, verified TLS and per-device credentials. Private keys remain on
endpoints. Native viewers authenticate their own sessions independently.

The Linux packet lab has demonstrated authenticated ICE candidate and public key
exchange, WireGuard handshakes over the same selected ICE socket and TCP across
compatible simulated single and double NAT. Restrictive NAT correctly failed.
Production platform adapters must configure narrow service-specific access,
handle path loss and teardown and avoid permanent routes.

See [platform support](platform-support.md) for desktop, mobile, Apple and BSD
requirements, [packet lab](acceptance-cgnat-wireguard.md) for evidence, and the
[direct-only mandate](direct-only-mandate.md) for architectural constraints.

Earlier relay and Headscale proposals remain historical experiments, not active
production dependencies.
