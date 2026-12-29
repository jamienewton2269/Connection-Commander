# Connection Commander for Android

A small, dependency-free native Android app (Android 8+). It uses the existing
private HTTPS directory API and device credentials, without WebView, remote
desktop engines, GPS, root, accessibility permission, VPN, or inbound command
execution. Setup generates a random device token encrypted by Android Keystore;
only the device ID and SHA-256 digest are displayed for legacy administrator enrollment.
New deployments may use 'Join with one-time invitation' to receive a unique
server-issued device token, encrypted locally with Android Keystore. The
invitation is never retained.
Use a user-supplied compatible HTTPS origin or the optional JNS preset. Changing
server generates a separate identity; revoke the old server entry separately.

* Viewer: refreshes enrolled group device presence every 30 seconds while
  visible, displays last seen, and disables offline/unknown service buttons.
  Tapping an advertised technology retrieves its fresh endpoint and checks
  direct TCP reachability. Same prefix and global IP candidates only; no relay.
* SSH: Android URI handler, or opens Termux and copies the SSH command for the
  operator to paste. It does not request broad Termux RUN_COMMAND privileges.
* VNC/RDP: supported local URI handler, otherwise open a supported installed
  client and copy the endpoint; configure authentication in that client.
* Remote Utilities: opens the official Android Viewer and copies the direct
  endpoint for entry. No documented Android target-launch URI is assumed.
* TeamViewer: opens installed vendor app independently; direct LAN to a PC
  requires TeamViewer LAN support. TeamViewer Android Host direct IP is not
  supported, and vendor-ID sessions may use vendor infrastructure. Commander
  never proxies or relays them.
* Host: explicitly enable foreground presence after enrollment, with a persistent
  notification and Stop action. Configure allowed ports such as ssh:8022 or
  vnc:5900; only an actual local listener bound to a reportable address is
  reported. The app never creates the listener or grants access. The phone
  advertises its actual IP(s), not GPS, and other enrolled devices use existing
  external SSH or VNC host tools. The notification stays visible while active;
  host mode is not restarted automatically after process termination or reboot.
  Doze/OEM power management may delay heartbeats; offline threshold 90 seconds.

The separate Gradle alpha under app/ preserves the Aurora test package
(xyz.jnsystems.commander). The small directory/host APK uses
org.jnsystems.commander; the packages are not interchangeable upgrades.

Build with an installed JDK 17 and Android SDK platform 35/build-tools 35.0.0.
Use a dedicated signing keystore and private password file; keep the signing key
for upgrades. On Windows, run `build.ps1 -Keystore ... -PasswordFile ...`
with the same private key. On Linux, set COMMANDER_KEYSTORE and
COMMANDER_KEYPASS_FILE, then `bash build.sh`. The build verifies APK signatures
and direct-route numeric/URL checks. Never include a private signing key,
enrollment token, or device config in source or an APK.

### Gradle Aurora pilot: direct-network gate

The Gradle pilot only probes the app's active, non-VPN Wi-Fi, Ethernet or cellular
default network. Private addresses must match that Wi-Fi/Ethernet network's
prefix; cellular does not infer a private LAN. It does not select a background
network, bypass a VPN or change network settings. A network change between
probe and viewer handoff requires a fresh connection attempt. The viewer may
have its own per-app VPN/routing policy, so a successful TCP probe is not proof
of the viewer's subsequent path or authentication. Existing VPNs are never
modified. Temporary direct-tunnel support remains a separate acceptance gate.
