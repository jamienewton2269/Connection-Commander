#!/usr/bin/env bash
# Read-only public endpoint checks; no credentials required.
set -euo pipefail
host="${1:-commander.jnsystems.xyz}"
base="https://$host"
health=$(curl --fail --silent --show-error --max-time 15 "$base/health")
python3 -c 'import json,sys; assert json.loads(sys.argv[1]).get("status")=="pass"' "$health"
echo "PASS HTTPS health"
code=$(curl --silent --show-error --max-time 15 -o /dev/null -w '%{http_code}' "$base/derp/probe")
test "$code" = 200
echo "PASS DERP HTTP probe (not relay data)"
echo "NOT TESTED: enrollment, STUN, direct transport, encrypted relay data"
