# Explicit tunnel scope contract (v1)

Before opening any tunnel interface, each endpoint must explicitly authorize the same service port and protocol, reciprocal private addresses and opposite roles. The viewer is the authenticated session creator. The host is the selected authenticated target. The directory carries the bounded immutable `tunnel_scope` message for each endpoint; it rejects contradictory claims. Both endpoint implementations independently compare the peer contract with their locally authorized scope. A missing, invalid, conflicting or unsupported contract aborts setup before an adapter is activated. Existing direct connection discovery and plain ICE negotiation remain unchanged; older servers that do not support the scope message refuse the new temporary tunnel path safely. No traffic relay, network configuration, automatic elevation or automatic acceptance is introduced.

Example (illustrative private addresses, never hardcoded by clients):

```json
{"version":1,"local":"10.222.0.1","peer":"10.222.0.2","service_port":3389,"role":"viewer","protocol":"tcp"}
```

The matching host swaps local and peer and sets role to host. This contract is a precondition, not an authentication replacement: application credentials and local authorization remain necessary. The directory is trusted for device authentication and control-plane signalling; no payload traffic passes through it. Update an existing approved directory and clients together only after version acceptance; no separate server needed.

2026-12-29: 195 Python regressions, authenticated HTTP scope validation including mismatches, real IPv6 direct underlay plus real IPv4 single/double-NAT encrypted TCP, denied port and teardown passed on disposable Linux namespaces.
