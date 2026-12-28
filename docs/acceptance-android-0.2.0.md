# Android 0.2.0 pilot acceptance

Date: 2026-12-28. Pilot build source: `4aeaf0ad00f8e29f9be5dbbc8995dfa72d626fce`.

## Verified on physical Android hardware

- The pilot APK is installed alongside the original app; the existing installation is preserved.
- A single-use administrator-issued invitation was redeemed against the deployed HTTPS directory using the manual invitation field.
- The directory created an active device identity in the intended organization.
- Authenticated lookup returned the online Windows device and its addresses.
- The pilot process was stopped and relaunched. Saved credentials were restored without re-entry, and an authenticated lookup of the online Android SSH host succeeded.
- The directory reported an SSH service on that host. A TCP probe from the Android viewer to that advertised service returned the native OpenSSH banner; the route used the local Wi-Fi interface directly. This was a transport check, not an authenticated SSH session or a native viewer launch.

## Remaining acceptance work

- Scan a physical QR invitation on a fresh enrollment without removing the existing pilot credential.
- Integrate and test native client launching, with explicit application selection and endpoint handling.
- Test remote networks independently of the existing site VPN. Direct reachability depends on the endpoint network and NAT/firewall configuration.

The live directory is used for signalling and discovery only. No remote-control data is relayed through it. Private host addresses, identity tokens, and invitations are intentionally omitted.
