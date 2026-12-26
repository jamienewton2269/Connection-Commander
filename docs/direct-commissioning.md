# Direct-only commissioning (development)

Run from repository root with Python 3. No VPN dependency. Keep configuration files outside the repository with restrictive OS permissions. The server accepts only loopback HTTP; deploy behind an authenticated HTTPS origin with a valid TLS certificate. Do not expose the loopback listener publicly.

Commands:

    python -m commander.direct_cli serve --config /private/server.json
    python -m commander.direct_cli agent --config /private/agent.json
    python -m commander.direct_cli connect --config /private/agent.json remote-device ru --local-network 192.168.1.0/24

Server JSON keys: database (private SQLite path), port (optional, default 8081), credentials (mapping of device ID to [owner/group, SHA256 digest of high-entropy per-device token]). Client JSON keys: server (HTTPS origin), identity, token, name, services (mapping of ru/rdp/ssh to TCP port). Provision credentials out of band; never commit actual tokens or configurations. Use independent random tokens of at least 32 bytes. Device IDs must be unique. No automatic enrollment yet.

RU returns a direct address and port for manual Viewer entry. SSH and Windows RDP launch native applications. The application must authenticate its remote peer. No relay or forwarding is provided. Public NAT discovery is not implemented. Existing VPN-oriented services must be retired separately after impact assessment.
