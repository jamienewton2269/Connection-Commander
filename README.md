# Connection Commander

A self-hosted, application-independent directory for locating remote devices and
helping existing remote-control applications connect directly.

## Scope

- Devices report presence, addresses and supported services to a small HTTPS
  directory.
- Viewers look up devices belonging to their organization and choose a direct
  network path, preferring a reachable local or IPv6 endpoint.
- RDP, Remote Utilities and SSH connections retain their own authentication.
- The directory carries discovery and signalling data. It does not relay
  remote-control traffic.
- A separately configured peer-to-peer tunnel may help when normal direct
  routes are unavailable. The directory itself is not a VPN server.

## Current implementation

The Python directory and direct client commands, desktop builds, persistent
single-use device invitations and Android lookup client are implemented.
Android 0.2.0 adds QR or manual invitation enrollment and encrypted credential
storage. Its initial connection workflow displays discovered endpoints and
services for use with native remote-control applications. The Android app
does not yet automatically launch every supported native viewer.

Build the standard Android debug APK with `gradle -p android :app:assembleDebug`.
Use `gradle -p android :app:assemblePilot` for a separate pilot installation
that preserves an existing installation and its data. Both variants are
built and verified by GitHub Actions. Debug certificates are for testing;
a stable release signing identity is required for production upgrades.

## Deploying

Choose your own HTTPS directory origin, for example
`https://directory.example.org`. The client accepts an operator-supplied
server URL or an invitation QR. The HTTP API binds to loopback behind a TLS
reverse proxy. Existing static device credentials can coexist with enrolled
devices.

See [device enrollment](docs/enrollment.md), [architecture](docs/architecture.md)
and [roadmap](docs/roadmap.md). Historical laboratory relay and broker experiments
remain for reference. Raw captures, private credentials and infrastructure
configuration do not belong in this repository.

No project license has been selected yet.
