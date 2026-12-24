# Infrastructure connectivity management

Requirement added following management access recovery difficulties. Connection Commander should support reliable administrative connectivity as well as ordinary remote applications.

- Maintain a private inventory of nodes, stable overlay addresses, management endpoints, authorized identities and last verified access. Never publish live inventory or credentials.
- Separate transport reachability, host identity verification, authentication and application health in diagnostics.
- Provide an authorized SSH jump workflow and native client launch; do not assume connectivity implies authentication.
- Evaluate short-lived SSH certificates with an independently protected CA, scoped principals and explicit revocation. Keep private keys local; do not distribute shared private keys.
- Provision and verify replacement access before retiring old access. Preserve independent provider-console recovery.
- Support authorized, short-lived public-key enrollment over authenticated private transport, with fingerprint verification, audit trail, expiry and cleanup.
- Offer scheduled non-destructive access checks and actionable failure reports; avoid repeated authentication attempts and lockouts.
- Keep management and customer overlays isolated. No public SSH requirement. Never weaken existing access policy automatically.
- Test initial enrollment, rotation, recovery, revocation, offline nodes and failed changes with rollback.

Status: requirements only; implementation and acceptance pending.
