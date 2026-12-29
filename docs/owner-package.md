# Connection Commander experimental native owner packages

The existing direct desktop and portable CLI remain separate and do not
install drivers, elevate or automatically open temporary tunnels. The owner
package is a bounded explicit service-session tool for authorized lab
endpoints. It does not contain a broker address, credentials, SDK installer
or automatic setup of other services.

Download the matching successful CI artifact and verify SHA256SUMS.
Windows: ConnectionCommanderOwner.exe and its companion guard DLL are
provided; the exe is a development build, not code signed. Run
`ConnectionCommanderOwner.exe --check-runtime` without elevation to verify
the frozen worker spawn. Use the existing trusted official wg.exe key
utility, the pinned architecture-matched libjuice artifact, and official
WireGuardNT SDK staged using prepare_windows_sdk.ps1. That script verifies
the archive digest, DLL digest and Authenticode; it does not install or
load the SDK. Do not create an adapter on a live machine without authorization.

Linux: ConnectionCommanderOwner.pyz runs with Python 3.12+ and the pinned
libjuice, iproute2, nftables and WireGuard. Verify the isolated runtime
with `python3 -I ConnectionCommanderOwner.pyz --check-runtime`. No
external Python package installation is needed. Both owner packages
support `--help`; consult explicit-service-tunnel.md for the authorized
host/viewer sequence and normal-user application handoff. Run the actual
owner only with explicitly approved local network administration access.
The application itself must authenticate and run separately as a normal user.

These are test candidates, not a claim of physical cross-platform beta
acceptance. The Linux archive has passed actual stock OpenSSH authentication
over two packaged owner processes, verified HTTPS directory, direct IPv6
ICE and native WireGuard; both adapters and guards were removed afterward.
