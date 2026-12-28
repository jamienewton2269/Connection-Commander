# Deploy the direct-only Connection Commander directory

The active architecture is the Python directory and signalling API. Follow
[Direct-only commissioning](../docs/direct-commissioning.md) for configuration,
enrollment and native application tests. This is a single loopback HTTP service
behind an existing valid HTTPS reverse proxy, not a VPN or relay.

**Never install Headscale, DERP, TURN, a payload relay, or a permanent VPN on
the directory server for this project.** `policy.hujson` is retained only as
historical material for the abandoned VPN prototype. It is not an active
configuration file. Transport, when available, is direct between authenticated
endpoints; incompatible NAT should fail cleanly.

## Read-only verification of an existing installation

Supply your own broker hostname and HTTPS origin. The JNS-hosted server is an
optional deployment, not a required dependency.

```sh
sh deploy/preflight.sh broker.example.org
sh deploy/check-broker.sh https://broker.example.org
```

The second command confirms normal TLS certificate verification and the active
`/v1/list` route refusing an unauthenticated request. It does not use a token,
check or deploy a relay, or establish an application connection. An old endpoint
returning 404, a proxy returning an unrelated 401, or an invalid certificate
must not be marked healthy by this check.

## Commissioning gates

1. Review the existing server, listener, reverse proxy and DNS. Preserve other
   services; do not install a duplicate test service on an existing broker.
2. Keep the SQLite store and server config private, back up before changing them,
   and bind the directory only to loopback. Use a trusted HTTPS certificate.
3. Provision explicitly approved devices within separate owner/group boundaries.
   Use single-use enrollment invitations where supported, or the legacy digest
   enrollment procedure. Do not share device tokens, raw keys or configs.
4. Verify authenticated directory presence, stale/offline state, wrong-group
   rejection, direct native viewer launch and actual remote service login.
5. For optional temporary direct tunnels, require real packet acceptance,
   narrow route/service restrictions and verified cleanup; leave experimental
   platform adapters disabled until those conditions are met.
6. Retain current working infrastructure until a candidate has passed the
   acceptance gates. Rollback must restore only the changed, identified
   directory service and its private configuration; never delete unrelated
   services or modify production network policy.

See [platform support and acceptance](../docs/platform-support.md) for the
current platform-specific limitations.
