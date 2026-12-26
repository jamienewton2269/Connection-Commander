# Connection Commander

Self-hosted, application-independent direct endpoint directory. The server handles
only authenticated device reporting and lookup; it never relays application or
WireGuard traffic. Client software is portable and requires a user-supplied
compatible HTTPS broker origin. There is no mandatory VPN.

Status: native direct-only directory, endpoint reporting, direct reachability and
native SSH/RDP or manual Remote Utilities handoff are implemented. Automatic
public NAT traversal and temporary direct peer WireGuard negotiation remain
outstanding. The legacy RU laboratory and VPN prototypes are retained separately,
not the active direct-only client architecture.

See [direct-only mandate](docs/direct-only-mandate.md) and
[commissioning](docs/direct-commissioning.md). No project license selected yet.
Raw captures, credentials and private infrastructure details are excluded.
