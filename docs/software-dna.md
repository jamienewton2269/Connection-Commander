# Software DNA — Connection Commander adapter (pilot)

Each authorised server should hold a verified, versioned recovery seed. The
generic JNS Software DNA framework is being developed separately. This adapter
reuses the existing dependency-free Commander zipapp and does not implement a
second generic provisioning platform.

## Offline recovery seed

The seed has exactly five files: ConnectionCommander.pyz (reviewed Python
source and runnable archive), recover.py (this app-specific adapter),
RECOVERY.md, manifest.json and manifest.sig. The manifest fixes schema,
release, inventory, sizes and SHA-256 hashes. A release operator signs it with
an Ed25519 key outside the seed, preferably kept offline. The receiver must use
a pretrusted verifier and independently provisioned release verification key.
The expected release must be operator-supplied, not inferred from an untrusted
seed. Never run a downloaded recover.py before verifying it using a trusted
copy. This supports a deliberate rollback to an explicitly selected signed
release; it is not a complete automated anti-rollback system.

From a reviewed checkout, using a trusted existing Ed25519 signing key:

    python3 -m tools.dna_recovery build /private/seed --signing-key /offline/release.pem --release RELEASE_ID

On a compatible Linux host with Python 3.12+ and OpenSSL 3 already installed,
using a trusted copy of the adapter and a separately provisioned public key:

    python3 /trusted/recover.py restore /private/seed /private/new-server --trust-key /trusted/release.pub --release RELEASE_ID

Restore requires a fresh destination under a private operator-controlled
parent; no root, network, package manager or Git needed. The new installation
retains the entire seed in dna/ so the next seed can be copied from it without
re-signing. The archive's built-in schema setup creates its own database when
first started. A fresh private/server.json contains only an empty credential
map, database path and loopback port. It never copies a previous server's
configuration, identity, TLS private key, credentials, directory data or
invitations. Run using the existing CLI:

    python3 /private/new-server/dna/ConnectionCommander.pyz serve --config /private/new-server/private/server.json

Provision TLS and reverse proxy according to direct-commissioning.md before
external access. Device enrollment is explicit through the existing CLI.
This seed reproduces a standalone application, not an entire operating
system, Python/OpenSSL, a TLS reverse proxy or native ICE drivers. It does not
automatically commission a new cluster member. Existing static HA pilot
configuration remains separately managed; authenticated member enrollment and
authorised directory-state synchronization are future integration gates.
No automatic privileged deployment or self-spawning onto unknown machines.

## Required future generic DNA integration

Use the shared DNA project for signed release inventory, platform runtime
packages, version/rollback policy, deployment authority, health checks,
repair and audit. Retain the last known-good release beside the active one.
Do not implement a second PKI or distribute release private keys. Use unique
server identities and authenticated admission. A one-server installation must
work without a cluster, consensus service, mandatory DNS address or Internet
repository. Loss of redundancy must be reported, not disable ordinary
authorised direct connectivity. Administrative revocation and session
consistency across partitions require separate acceptance.
