# Windows ↔ Linux native tunnel acceptance

This is an explicit isolated endpoint test, not a production deployment.
The Windows native component has compiled against the pinned upstream ABI.
Actual Windows packet filtering and driver routing are still acceptance gates.

## Inputs

- Two disposable, authorized, enrolled devices in the same approved directory
  scope, with separate local configurations and explicit peer identities.
- Existing HTTPS directory supporting /v1/ice endpoints. No new Fasthost service
  or relay. A separately approved STUN-only service is optional; if none is
  configured only direct host candidates can be tested.
- A trusted local pinned libjuice shared library appropriate to each platform.
  The portable native ICE workflow now publishes the tested endpoint-only
  library, its source archive/license, build manifest and SHA256SUMS per OS.
  Use artifacts only from a successful matching architecture and revision;
  verify the manifest/checksums, and keep them in the disposable test workspace.
- Windows: existing authorized administrator context, official architecture-
  matched WireGuardNT 1.1 DLL, independently verified SHA256, trusted wg.exe
  key utility, and the experimental native helper from the Windows CI artifact.
  The test never downloads or elevates a driver. Creating a WireGuardNT adapter can provision its kernel driver, so only run on an approved disposable machine.
- Linux: local network administration capability, iproute2, nftables and wg.
  The supervised Linux peer holds its adapter in a separate local owner process
  and attempts scoped cleanup on caller exit; this does not cover simultaneous
  owner termination.
- Agree on two unused private IPv4 addresses that do not overlap local routes
  on either machine. The example addresses are not production defaults.

## Prepare the Windows SDK

The official release is [WireGuardNT 1.1](https://download.wireguard.com/wireguard-nt/).
Use `tools/prepare_windows_sdk.ps1` to stage only the official architecture-
matched DLL, without installing or loading it. The observed official archive
and DLL hashes are pinned, and the staging script requires a valid Windows
Authenticode signature. The archive hashes are observations of the official
HTTPS download, not an independently published vendor checksum.

```powershell
powershell -NoProfile -File .\tools\prepare_windows_sdk.ps1 -OutputDirectory C:\lab\wireguard-sdk -Architecture amd64
```

## Run

Run from the repository root with Python; replace every path and identity
with your actual authorized test values. Start the host, wait for READY, then
start the viewer. Reverse the roles and repeat.

Linux host example (existing elevated isolated-shell context):

```sh
python3 -m tools.test_peer_tunnel --acknowledge-isolated-lab \
  --config /path/to/host.json --peer viewer-test --role host \
  --local 10.222.0.2 --remote 10.222.0.1 --library /path/to/libjuice.so
```

Windows viewer example (one PowerShell line, existing authorized elevated shell):

```powershell
python -m tools.test_peer_tunnel --acknowledge-isolated-lab --config C:\lab\viewer.json --peer host-test --role viewer --local 10.222.0.1 --remote 10.222.0.2 --library C:\lab\juice.dll --wireguard-dll C:\lab\wireguard.dll --wireguard-sha256 VERIFIED_SHA256 --wg-exe C:\lab\wg.exe --helper-dll C:\lab\commander_guard.dll
```

For compatible NAT testing add `--stun STUN_HOST --stun-port PORT` at both
ends. Do not expose any new permanent service. The tunnel uses local UDP
ports (default 51820; override if already in use) and no default route.

## Pass criteria

Both processes must print a successful JSON result with approved_tcp,
unapproved_tcp_denied, direct_encrypted_datagrams and teardown all true.
The host's second TCP listener remains active while the viewer attempts the
denied port. A refused connection alone is not accepted as packet filtering.
The underlying Linux CGNAT lab runs the identical challenge and denial
protocol and additionally checks nftables counters and kernel handshakes.
Windows must also demonstrate actual firewall enforcement and no residual
adapter or route; perform before/after inspection in the isolated environment.
No production upgrade until both role directions and failure cleanup pass.

If a restrictive NAT prevents a direct path, fail closed without creating a
tunnel. No payload relay fallback. Existing application authentication
remains independent of Connection Commander.

## Recorded acceptance — 2026-12-28

- Source `807d13c`: all 183 regression tests passed on Node C. The shared
  challenge/denial protocol exchanged actual TCP over kernel WireGuard and
  direct ICE across three modelled NAT boundaries; the denied port counter
  incremented and both namespaces verified temporary adapter/table removal.
- Source `d8fb867`: Windows desktop CI passed (run 52383741199), including
  header-based WireGuardNT 1.1 ABI checks and official archive/DLL hash and
  Authenticode verification.
- Source `19bd41d`: [Windows disposable native adapter acceptance](https://github.com/jamienewton2269/Connection-Commander/actions/runs/52383967689)
  passed. The actual native adapter, WFP scope and IP Helper /32 route were
  activated, and adapter removal was confirmed before guard release. The
  fixture uses public test-vector keys and a dead loopback peer, no
  application traffic. It does not prove native packet filtering or a
  Windows-to-Linux cryptographic exchange.

Physical Windows testing remains pending. The existing authenticated SSH
route to a physical Windows endpoint was unavailable, so no live endpoint
or Fasthost configuration was changed. Use the explicit two-endpoint lab
procedure above when a disposable Windows endpoint is available.

## Disposable Windows encrypted packet fixture

The native-lab workflow can additionally build a pinned official wireguard-go
userspace TCP peer using Go 1.23.12. The peer is a test fixture, not a new
service: its UDP socket binds exclusively to 127.0.0.1, uses the public
RFC7748 test vectors, starts both TCP listeners in the userspace network
stack and exits when the driver fixture closes stdin (60-second watchdog).
The Windows fixture activates one native adapter for each scope, performs a
real cryptographic challenge against the allowed port, rejects a connection
to the other live port, then repeats with the scope swapped. It verifies
adapter removal before releasing WFP. This is stronger than a dead peer
lifecycle test but is not independent Windows-to-Linux endpoint acceptance.
Do not run on production Windows machines. Only a successful hosted lab run
is evidence of packet filtering; a compiled fixture is not acceptance.

2026-12-29: [disposable Windows viewer packet acceptance](https://github.com/jamienewton2269/Connection-Commander/actions/runs/52426581230) passed both allowed/denied port swaps and native adapter/guard removal. The host-role companion fixture adds a temporary narrowly scoped OS firewall allow rule for the two lab listeners; it must still prove the native WFP guard denies the disallowed port, then remove that rule and the adapter. A successful separate host-role run is required; this fixture is not an off-site endpoint test.
