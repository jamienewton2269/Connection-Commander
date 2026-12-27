# Connection Commander integrated test environment

The directory/signalling service coordinates endpoints; it never transports
application data. Native applications remain responsible for authenticating and
authorizing their own sessions. No relay, mandatory VPN, or hard-coded broker is
required. Keep production configuration, credentials and device identity separate
from the isolated acceptance environment.

## Reproduce the complete local acceptance

On Linux with Python 3.12+ and OpenSSL, run from the repository root:

    python -m unittest discover -s tests -v
    PYTHONPATH=. python tools/test-test-environment.py

The acceptance script creates a temporary certificate, SQLite directory, three
independent enrolled identities and a legacy credential. It uses actual verified
HTTPS, the CLI join/report/list routes, a separate directly reachable TCP
endpoint, signalling, process restart, group isolation and revocation. No
production credentials or services are touched. On a sandbox lacking a bindable
non-loopback address, `--allow-no-direct` explicitly skips only the direct TCP
trial; it is not the full acceptance result. CI must pass without that flag.

For the optional native direct UDP module, run `bash tools/verify-libjuice.sh`.
A local TCP or ICE result is not evidence of off-site NAT traversal.

## Staging on an existing Linux directory host

Choose an isolated directory, database, port (e.g. 18081), service account, and
separate HTTPS origin behind a TLS proxy. Never publish the loopback backend or
enrollment DB. Use a mode-0700 private directory and mode-0600 config such as:

    {"database":"/path/to/test/directory.sqlite","port":18081,"credentials":{}}

Run `python -m commander.direct_cli serve --config /path/to/test/server.json`.
Existing production static credentials continue to work; do not overwrite them
when staging the invitation-enabled directory. Do not use the production
database for the test environment.

## Device enrollment and test workflow

Administrator, local server console only:

    python -m commander.direct_cli invite --config /path/to/test/server.json --group test --identity demo-phone

The returned random code is secret and expires after five minutes; deliver it
privately to that device. It may be pasted into Android's "Join with one-time
invitation" interface or entered at the Windows/Linux CLI prompt. QR is an optional
presentation of that same code; native scanning is not included in this build.
Do not publish invitation URLs or codes or put them in logs.

Client, from a private directory (Windows user/SYSTEM-only ACL or Unix 0700):

    python -m commander.direct_cli join --config /path/to/private/agent.json --server https://test-directory.example --name Demo
    python -m commander.direct_cli report-once --config /path/to/private/agent.json
    python -m commander.direct_cli list --config /path/to/private/agent.json

Supply `--service ssh:8022` only for an actual authorized SSH listener. The
dashboard opens the corresponding installed native viewer. A reachable port is
not proof that native authentication or desktop control succeeds.

Administrator revocation (invitation-enrolled identities only):

    python -m commander.direct_cli revoke --config /path/to/test/server.json --identity demo-phone

The device token is invalid immediately and its reported endpoints are removed.
A revoked identity is not reused. Legacy static entries retain the existing
administrator-managed credential lifecycle. Test with a separate group before
touching live identities.

## Live acceptance gates

- The public HTTPS directory rejects anonymous listing; inspect current
  service/version and back up its database before installing any candidate.
- Stage a separate instance and test an invitation, report, list, native launch
  and revocation, with the production service left running.
- Test Windows SAGE and VEYRA-BMW plus both Android development devices when
  accessible. Verify actual authenticated native sessions; don't infer GUI
  acceptance from port tests.
- Test movement between LAN and mobile data with a known authorized peer.
  If no direct route exists, report unreachable; never introduce a relay.
- Separate optional A71 home WireGuard pilot: verify local handshake, authorized
  WAN ingress and restricted routes. No change to existing home VPN required.
