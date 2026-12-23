# Archived laboratory relay

Independent loopback-only Python asyncio relay, not stock Remote Utilities compatible. Uses explicit mTLS enrollment and expiring pairing tickets. Retained for engineering history, not production deployment. Run `python3 test_ru_framing.py` and `python3 test_relay.py` in this directory with Python and OpenSSL installed. Historical results are included; verify source with `sha256sum -c SHA256SUMS`. The v2.0 WireGuard broker is a separate development target.
