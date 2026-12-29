# Explicit temporary service tunnel workflow (experimental)

The existing direct dashboard remains the default and does not elevate or automatically start a tunnel. For authorized Windows/Linux lab endpoints with trusted native components and a compatible HTTPS directory supporting the v1 scope contract, the new source CLI supports explicit selection of one enrolled peer, already advertised RDP/RU/SSH/VNC TCP service, unused private IPv4 address pair and a bounded lifetime. No relay, permanent VPN, forwarding, DNS changes, or extra service on the directory host.

Start the host-side owner from an explicitly authorized network-administration context, using its own enrolled configuration and selected viewer identity. It verifies the local configured service port and live selected peer. When it prints READY to accept a fresh request, start the corresponding viewer-side owner, with reciprocal addresses and the same service and port. The peer scope must match before adapter activation. The viewer owner pumps the encrypted path while checking that a TCP socket bound to the temporary local address can actually reach the selected service. Both print a structured ready record; Ctrl+C or bounded expiration removes the adapter and scoped guard. Keep each owner running for the session. No application is launched with elevation, and no remote credentials are supplied.

For help with explicit local paths and options:

```sh
python -m commander.service_session --help
python -m commander.direct_cli open-tunnel-viewer --help
```

In a **normal, non-elevated desktop shell** use the viewer's ready record and directory configuration to launch the native app. Illustrative command (change the addresses, identity, port, config to the authorized session):

```sh
python -m commander.direct_cli open-tunnel-viewer --config /path/to/agent.json host-test ssh --local 10.222.0.1 --remote 10.222.0.2 --port 22
```

The normal-user command independently checks current advertised service and a source-bound TCP connection before starting the existing application-specific launch profile. It will refuse elevated execution, missing route, offline host or changed advertised service. The client handles authentication, including SSH host key verification; an existing service bound only to a physical interface may be unreachable on the temporary address. This is not a proxy or an automatic firewall bypass. The explicit command is a manual lab handoff, not yet the automatic icon workflow or a proof of real native viewer login.

2026-12-29: 198 Python regression tests; direct native IPv6 underlay lab with real authenticated service lookup, reciprocal scope, encrypted TCP exchange, denied service and teardown passed. Actual GUI/stock client authentication and cross-device physical acceptance still required. At that stage, the existing production directory had not been upgraded; no additional service was installed. A subsequent owner deployment verified the v1 scope contract in the existing directory using disposable isolated identities; matched scopes succeeded, mismatched scopes were refused, test identities were revoked, and existing registrations were preserved. The directory remains signalling-only.

## Real OpenSSH end-to-end acceptance

29 Dec 2026: real stock OpenSSH client authenticated by an ephemeral Ed25519 key against a real OpenSSH server through two actual service-session owner processes over IPv6 direct ICE and native kernel WireGuard. The directory used a generated isolated TLS certificate with strict validation and authenticated entries. Both owners verified advertised SSH service, reciprocal scope and teardown. The server allowed only a dedicated synthetic lab account and a fixed non-sensitive response; no production accounts, credentials or services touched. The viewer ready record now distinguishes selected directory identity (`target`) from temporary peer IP (`peer`). Ordinary viewer GUI launch and physical off-site endpoints remain separate gates.

Reproduce only on a disposable Linux development host with OpenSSH, OpenSSL, nftables, iproute2, WireGuard, pinned libjuice and assigned subordinate user/group IDs. The test requires distinct private network and mount namespaces and refuses host/root mapping. Synthetic account files are mounted only in that disposable mount namespace and removed on exit. Never run as host root or in a shared mount namespace.

```sh
export PATH=/usr/sbin:/usr/bin:/bin
COMMANDER_LAB_PARENT_MNTNS="$(readlink /proc/self/ns/mnt)" \\
COMMANDER_LAB_PARENT_NETNS="$(readlink /proc/self/ns/net)" PYTHONPATH=. \\
  unshare --map-root-user --map-auto --propagation private -mn \\
  python3 -m tools.test_ssh_service_lab /path/to/libjuice.so
```

The Windows experimental service-session owner now uses a separate spawned native owner, as Linux does. The owner alone holds WireGuardNT adapter, keys and dynamic WFP guard. A killed caller closes the private IPC connection; the surviving owner tears down the adapter before releasing its guard. If native removal repeatedly fails, the Windows owner retains the guard and keeps retrying instead of deliberately exiting and discarding dynamic filtering. The caller reports unconfirmed cleanup. A simultaneous owner/caller termination or OS failure is not guaranteed safe; production service supervision and independent crash recovery remain acceptance requirements. The disposable native Windows workflow tests abrupt caller termination against a real native interface; only its successful result is evidence of that failure mode. Linux regression and full OpenSSH lab were re-run after factoring the common supervisor.
