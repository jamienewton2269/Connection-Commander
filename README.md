# Connection Commander

Self-hosted, application-independent direct endpoint directory. The server handles
only authenticated device reporting and lookup; it never relays application or
WireGuard traffic. Client software is portable and requires a user-supplied
compatible HTTPS broker origin. There is no mandatory VPN.

Status: native direct-only directory, endpoint reporting, direct reachability and
native SSH/RDP/VNC or Remote Utilities handoff are implemented. Direct ICE and
WireGuard-over-ICE have passed the isolated Linux packet-level double-NAT lab;
production per-platform tunnel lifecycle and external-network acceptance remain
outstanding. The legacy RU laboratory and VPN prototypes are retained separately,
not the active direct-only client architecture.

See [direct-only mandate](docs/direct-only-mandate.md),
[platform support](docs/platform-support.md), [packet lab](docs/acceptance-cgnat-wireguard.md)
and [commissioning](docs/direct-commissioning.md). No project license selected yet.
Raw captures, credentials and private infrastructure details are excluded.

## Local device dashboard

Use your own enrolled endpoint configuration, not the server configuration:

```
python -m commander.direct_cli dashboard --config private/agent.json
python -m commander.direct_cli list --config private/agent.json
```

The Windows standalone Dashboard executable defaults to
`%LOCALAPPDATA%\ConnectionCommander\private\agent.json`; override with `--config`.
Presence refreshes every 30 seconds (90-second online threshold), showing the
last successful heartbeat in UTC. An unavailable directory marks cached rows
Unknown, not Offline. The list is scoped to the existing authenticated device
group; no public dashboard is opened. Offline rows retain the last advertised
technology icons, disabled until the host reports again. The local agent
advertises only configured services (ru, rdp, ssh, vnc), not arbitrary ports;
a device heartbeat does not establish application availability. Clicking a
technology always rechecks the current record and direct TCP reachability.

Windows uses Remote Desktop Connection, OpenSSH, Remote Utilities Viewer and a
compatible VNC viewer (TigerVNC, TightVNC or UltraVNC). Linux, macOS and BSD have native launch profiles for FreeRDP,
OpenSSH in an argv-capable local terminal and VNC; actual client availability
varies by OS and installation. Missing local clients are reported. Native
clients retain their own authentication and transport security policies. RU
uses the [vendor's documented create/full-control launch options](https://www.remoteutilities.com/support/docs/viewer-parameters/)
with an endpoint-specific address book name; no passwords are supplied.
VNC uses the [explicit-port syntax](https://tigervnc.org/doc/vncviewer.html).
Use the VNC viewer's secure transport settings, not unencrypted VNC on an
untrusted network. No application relay or VPN is introduced.

## Local per-device SSH profiles

For a device that needs its own SSH login or key, configure an OpenSSH Host alias
in the user's local SSH configuration (User, IdentityFile, HostKeyAlias and
verified known-host entry as appropriate). In the same private directory as
agent.json, create ssh-aliases.json mapping the enrolled device identifier to
that alias. An example format is:

```json
{"phone-device-id": "my-phone-ssh"}
```

The alias is local only; the directory does not receive or provide it. The GUI
always resolves the current numeric address and advertised port, checks direct
reachability, and passes these explicitly to OpenSSH. Saved profile credentials
are not sent to Fasthosts. Proxy use is disabled for alias launches, host-key
verification is strict, and the optional global username entry is ignored for a
saved device-specific profile. “Started client” means the process launched,
not that authentication or the remote desktop succeeded.

## Android pilot and enrollment

Android 0.2.0 supports QR or manual invitations and encrypted credential
storage. The separate pilot APK preserves previous installations. Build with
`gradle -p android :app:assemblePilot`; use stable release signing for updates.
The lightweight Java directory/host client is also available under
`android/src`. See [enrollment administration](docs/enrollment.md).
Android native viewer interoperability and off-site direct paths require
physical acceptance; a directory entry does not prove reachability.

## Apple platform library

The `apple/` Swift package shares the HTTPS directory, enrollment, Keychain
and SwiftUI discovery screen across macOS, iPhone and iPad. Build and test it
on macOS with `swift test --package-path apple`. A signed app target, physical
acceptance and Network Extension integration remain release gates.
