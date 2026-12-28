#!/bin/sh
# Read-only checks; no packages, firewall or services are changed.
set -eu
host=${1:-}
case "$host" in ''|*[!a-zA-Z0-9.-]*) echo "Invalid hostname" >&2; exit 2;; esac
printf '\n== OS ==\n'
cat /etc/os-release
printf '\n== Capacity ==\n'
df -h /
free -m
printf '\n== DNS ==\n'
getent ahostsv4 "$host" || echo "No IPv4 resolution"
getent ahostsv6 "$host" || echo "No IPv6 resolution"
printf '\n== Listeners ==\n'
ss -lntu
printf '\n== Existing software ==\n'
for tool in nginx caddy python3 curl headscale tailscale wg; do
  command -v "$tool" || true
done
printf '\n== HTTPS ==\n'
if command -v curl >/dev/null; then
  sh "$(dirname "$0")/check-broker.sh" "https://$host" || echo "Directory HTTPS not verified"
fi
