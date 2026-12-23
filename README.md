# Connection Commander

Self-hosted, application-independent remote node directory and automated WireGuard connection broker.

Status: v2.0 design; legacy laboratory relay exists, but the new broker is not yet implemented or deployed.

Production target: Fasthosts VM, `commander.jnsystems.xyz` (Cloudflare DNS-only; records and origin addresses pending). Development: isolated Debian LXC.

Initial acceptance: unmodified Remote Utilities Host and Viewer communicating by direct IP over a private overlay, without the Windows RU Server. Existing authentication and licensing remain intact.

See [architecture](docs/architecture.md) and [roadmap](docs/roadmap.md). No project license selected yet. Raw captures, credentials and private infrastructure details are excluded.
