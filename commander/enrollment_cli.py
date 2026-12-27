"""Local invitation administration. Run only on the directory server."""
import argparse
import json
import re
from pathlib import Path
from urllib.parse import urlsplit
from commander.enrollment import Enrollment

def payload(origin, invitation):
    u = urlsplit(origin)
    if (u.scheme != "https" or not u.hostname or u.username is not None
            or u.password is not None or u.query or u.fragment or u.path not in ("", "/")
            or not re.fullmatch(r"[A-Za-z0-9_-]{43}", invitation)
            or (u.port is not None and not 1 <= u.port <= 65535)):
        raise ValueError("invalid HTTPS origin or invitation")
    return json.dumps({"version": 1, "server": origin.rstrip("/"), "invitation": invitation},
                      separators=(",", ":"))

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    sub = parser.add_subparsers(dest="mode", required=True)
    issue = sub.add_parser("issue")
    issue.add_argument("owner")
    issue.add_argument("identity")
    issue.add_argument("--server", required=True)
    issue.add_argument("--qr", action="store_true", help="Display QR locally (requires python qrcode package)")
    revoke = sub.add_parser("revoke")
    revoke.add_argument("identity")
    args = parser.parse_args()
    config = json.loads(args.config.read_text(encoding="utf-8"))
    if args.identity in config["credentials"]:
        parser.error("identity belongs to a statically configured device")
    store = Enrollment(config["database"])
    if args.mode == "revoke":
        store.revoke(args.identity)
        return 0
    # Validate before issuing a live invitation.
    payload(args.server, "A" * 43)
    if args.qr:
        try:
            import qrcode
        except ImportError:
            parser.error("QR display requires the optional qrcode package")
    invite = store.issue(args.owner, args.identity)
    if args.qr:
        qr = qrcode.QRCode(border=4)
        qr.add_data(payload(args.server, invite))
        qr.print_ascii(invert=True)
    else:
        print(invite)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
