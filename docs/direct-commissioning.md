# Direct-only commissioning (development)

Run from repository root with Python 3. No VPN dependency. Keep configuration files outside the repository with restrictive OS permissions. The server accepts only loopback HTTP; deploy behind an authenticated HTTPS origin with a valid TLS certificate. Do not expose the loopback listener publicly.

Commands:

    python -m commander.direct_cli serve --config /private/server.json
    python -m commander.direct_cli agent --config /private/agent.json
    python -m commander.direct_cli connect --config /private/agent.json remote-device ru --local-network 192.168.1.0/24

Server JSON keys: database (private SQLite path), port (optional, default 8081), credentials (mapping of device ID to [owner/group, SHA256 digest of high-entropy per-device token]). Client JSON keys: server (HTTPS origin), identity, token, name, services (mapping of ru/rdp/ssh/vnc to TCP port). Provision credentials out of band; never commit actual tokens or configurations. Use independent random tokens of at least 32 bytes. Device IDs must be unique. The two-part enrollment procedure below retains the device token locally; the administrator receives only a high-entropy token digest.

RU returns a direct address and port for manual Viewer entry. SSH and Windows RDP launch native applications. The application must authenticate its remote peer. No relay or forwarding is provided. Direct ICE and optional endpoint-local WireGuard have passed an isolated Linux packet lab, but production NAT traversal is not commissioned. See [platform acceptance](platform-support.md) and [packet lab](acceptance-cgnat-wireguard.md). Existing VPN-oriented services must be retired separately after impact assessment.


## Reproducible enrollment and direct acceptance

On a Windows endpoint, run the PowerShell bootstrap from the repository as the
account that will operate the agent. Supply your own HTTPS broker URL; this is
not an infrastructure address built into the executable:

```powershell
.\deploy\Prepare-CommanderDevice.ps1 -Server 'https://broker.example.org' -Identity 'device-b' -Name 'Device B' -Services 'ru:5650'
```

The script creates a dedicated private ACL-protected configuration and prints
only the device identity and SHA-256 digest. Do not copy the configuration or
share the device token. If only a controlling endpoint, omit `-Services`.
For packaged Windows CLI users, supply `-Executable` with the actual downloaded
executable's path. The Linux equivalent (private parent directory governed by
the local account) is:

    python -m commander.direct_cli prepare --config ~/.config/connection-commander/agent.json --server https://broker.example.org --identity device-b --name "Device B" --service ru:5650

On the administrator-controlled Linux directory server, register only the digest
with an explicit private group. Restart the identified directory service after
a successful change to load its config (do not restart unrelated services):

    python -m commander.direct_cli enroll --config /private/server.json --identity device-b --group authorized-group --digest <SHA256>

The server operation is idempotent for the same identity, group, and digest,
preserves configuration ownership and mode, and refuses to silently replace
another device's credential. The endpoint token must remain on the endpoint.

Verify the authenticated report once before starting the background agent:

    python -m commander.direct_cli report-once --config /private/agent.json
    python -m commander.direct_cli agent --config /private/agent.json

On the viewing computer, use its separate enrolled credential and target ID:

    python -m commander.direct_cli connect --config /private/viewer.json device-b ru

The CLI automatically derives directly attached physical-interface subnet
prefixes on Windows and Linux where supported, or accepts an explicit
`--local-network` override. Unknown/expired targets report unreachable;
reachable local IPv6, local IPv4, then global IPv6/IPv4 are tried. A TCP probe
is reachability evidence only, not Remote Utilities authentication. Continue
to use the stock Remote Utilities Viewer and Host authentication. No production
application session, NAT-traversal or temporary WireGuard test is claimed here.

The Windows CI build packages the direct CLI, not the historical VPN dashboard.
The old VPN management modules remain in source as historical checkpoints.
