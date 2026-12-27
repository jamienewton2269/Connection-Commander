# Minimal production enrollment

Approved 2026-12-27.

Connection Commander authenticates directory membership and signalling only. SSH, RDP, Remote Utilities and other applications retain their own authentication, authorization and encryption. No relay, mandatory VPN, shared organization password, enterprise IAM or separate CA.

An administrator issues a cryptographically random single-use invitation (at least 128 bits entropy), valid for five minutes, scoped to an organization and intended device identity. QR and manual invitation entry represent the same invitation. The client verifies the configured HTTPS origin before redemption. Store invitation digests, never log invitation values. Redeem atomically and issue an independent random device token; persist only its digest on the server. Store the token using platform secure storage. Support individual device revocation. Apply bounded request sizes and basic rate limiting for availability; no shared-password lockout scheme.

Acceptance: expired, reused, revoked and cross-organization invitations fail; concurrent redemption yields at most one success; credentials persist across server restart; revoked devices cannot use directory or signalling; Android enrollment and lookup work without manual permanent token entry. QR scanning is a convenience over the same protocol, not a second authentication system.

Implementation and deployment remain outstanding. Aurora installation and launch already passed; production enrollment has not.
