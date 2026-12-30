# ICE signalling revocation — 30 December 2026

The direct-only directory now rechecks **both** enrolled identities and
their shared group before creating a signalling session and before an
existing session is returned, polled or updated. Revocation or loss of
group authorization invalidates the affected in-memory signalling record
on its next authorized access; incoming invitations referencing such a
peer are removed and their accumulated messages are no longer available.
Unrelated sessions remain usable. The existing 90-second expiry and
capacity limits still apply.

This closes a gap where the revoked device was correctly denied HTTP
access and its presence removed, but the surviving participant could
still read the stale signalling record until its TTL expired.

No protocol fields, client identity files, broker URLs, application
transport, routes or relay services change. The broker still handles
only authenticated directory and ICE control-plane messages. Sessions
already established between endpoints are **not** remotely disconnected
by this change: existing WireGuard scopes remain subject to their local
owner and expiry; native applications retain independent authentication.
An explicit active-session revocation mechanism and physical endpoint
acceptance remain release gates. Do not claim full runtime revocation
based on this test.

Local verification on the 29 December main baseline: 218 Python tests
passed before the change; 222 passed afterward. Four added unit tests
cover source/target revocation, record invalidation and unrelated-session
isolation. The expanded real loopback HTTP test enrolls two devices,
exchanges signalling, revokes one using the persistent enrollment store,
and verifies both credential denial and surviving-peer rejection,
including lookup/list, incoming, poll, publish and creation. The
existing HTTPS and hardware-based acceptance workflows are separate.
No production deployment or service restart was performed.
