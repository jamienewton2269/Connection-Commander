#!/bin/sh
# Credential-free, read-only check of the active direct-only directory.
set -eu
if [ "$#" -ne 1 ]; then
    echo "Usage: sh deploy/check-broker.sh https://broker.example.org" >&2
    exit 2
fi
origin=$(python3 - "$1" <<'PY'
import sys
from urllib.parse import urlsplit
value = sys.argv[1]
try:
    parsed = urlsplit(value)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
            or parsed.password is not None or parsed.path not in ("", "/")
            or parsed.query or parsed.fragment or any(x.isspace() for x in value)
            or parsed.port == 0):
        raise ValueError()
except ValueError:
    sys.exit("Expected a bare HTTPS broker origin")
print(value.rstrip("/"))
PY
)
body=$(mktemp)
trap 'rm -f "$body"' EXIT HUP INT TERM
status=$(curl --proto '=https' --silent --show-error --max-time 15 \
    --output "$body" --write-out '%{http_code}' \
    --header 'Content-Type: application/json' --data '{}' "$origin/v1/list")
if [ "$status" != "401" ]; then
    echo "FAIL expected authentication-required HTTP 401, received $status" >&2
    exit 1
fi
python3 - "$body" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as f:
    if json.load(f) != {"error": "unauthorized"}:
        sys.exit("FAIL unexpected directory response")
PY
echo "PASS verified HTTPS and unauthenticated directory request rejected"
echo "NOT TESTED: authenticated presence, peer connectivity, NAT traversal, native viewer login"
