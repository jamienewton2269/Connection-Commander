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
- Windows: existing authorized administrator context, official architecture-
  matched WireGuardNT 1.1 DLL, independently verified SHA256, trusted wg.exe
  key utility, and the experimental native helper from the Windows CI artifact.
  The test never downloads or elevates a driver. Creating a WireGuardNT adapter can provision its kernel driver, so only run on an approved disposable machine.
- Linux: local network administration capability, iproute2, nftables and wg.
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
