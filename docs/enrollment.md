# Device enrollment

The directory administrator issues a single-use invitation valid for five minutes.
Each device receives its own random credential after redeeming the invitation
over HTTPS. The Android app stores the credential using Android Keystore if
the user chooses to remember it. Existing manually configured credentials
continue to work.

## Local administrator

Use the same configuration file and database as the directory service. Run as
the service's operating-system user so SQLite files retain the correct ownership.

```sh
python3 -m commander.enrollment_cli --config server.json issue example-org phone --server https://directory.example.org
```

For a QR instead, add `--qr`. The optional Python `qrcode` package must be
installed in the administrator's environment. Display the invitation privately
and scan it promptly. Do not send invitations to logs or shared repositories.

In the Android app, scan the QR or enter the HTTPS URL and invitation manually,
then tap Enroll and confirm the server. Enter a remote device identity to look
up its addresses and services. The app does not require an account password
for each lookup. Remote control applications still authenticate independently.

To revoke a dynamically enrolled identity:

```sh
python3 -m commander.enrollment_cli --config server.json revoke phone
```

A revoked identity cannot be reused automatically. Issue a new identity for
replacement devices. Existing static devices are managed through server
configuration. Forgetting credentials in the app only removes the local copy.

The directory is a signalling and address-discovery service. No remote desktop
payload passes through it. A discovered address may require a direct route or
a separately configured peer-to-peer tunnel.

### Private CA bundles (portable Python clients)

Publicly trusted HTTPS directory certificates use the system trust store by
default. For an explicitly administered private directory, set the process
environment variable `COMMANDER_CA_FILE` to the local trusted PEM CA bundle
before running the CLI, agent or native owner. This replaces the default CA
bundle for that process only, including on LibreSSL; it never disables
certificate or hostname verification. The file must be provided through a
trusted administrative channel, not downloaded from an unverified directory.
Do not use it to bypass an invalid certificate. Unset it to restore the system
trust store. Android and Apple use their own platform trust settings.
