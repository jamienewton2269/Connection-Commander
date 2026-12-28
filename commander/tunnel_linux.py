"""Linux native WireGuard backend for one explicitly authorized peer/service.

Requires local network administration permission. No elevation, persistent
configuration, forwarding, default routes, DNS changes or firewall flushes.
Use a supervised owner process; SIGKILL/crash recovery is not yet implemented.
"""
import ipaddress
import json
import secrets
import subprocess

from commander.ice_policy import validate_wireguard_public_key
from commander.tunnel import TunnelScope

IP, WG, NFT = "/usr/sbin/ip", "/usr/bin/wg", "/usr/sbin/nft"


def command(argv, data=None):
    result = subprocess.run(argv, input=data, capture_output=True, text=True, timeout=10)
    if result.returncode:
        # Never include stdin or tool diagnostics potentially containing keys.
        raise RuntimeError(f"{argv[0]} operation failed ({result.returncode})")
    return result.stdout.strip()


class LinuxTunnel:
    def __init__(self, listen_port, *, runner=command):
        if type(listen_port) is not int or not 1 <= listen_port <= 65535:
            raise ValueError("Invalid WireGuard port")
        self.listen_port, self.run = listen_port, runner
        self.name = "cc" + secrets.token_hex(5)
        self.created = self.filtered = False
        self._private = None

    def prepare(self, scope):
        if (not isinstance(scope, TunnelScope) or ":" in scope.local
                or self._private is not None or self.created):
            raise ValueError("Invalid or reused tunnel")
        self._private = validate_wireguard_public_key(self.run([WG, "genkey"]))
        return validate_wireguard_public_key(self.run([WG, "pubkey"], self._private + "\n"))

    def _check_routes(self, scope):
        family = "-4" if ":" not in scope.local else "-6"
        routes = json.loads(self.run([IP, "-j", family, "route", "show", "table", "all"]))
        for record in routes:
            destination = record.get("dst", "default")
            if destination == "default":
                continue
            network = ipaddress.ip_network(destination, strict=False)
            if any(ipaddress.ip_address(a) in network for a in (scope.local, scope.peer)):
                raise RuntimeError("Tunnel address overlaps an existing route")

    def _rules(self, scope):
        addr = "ip6" if ":" in scope.local else "ip"
        proto, port, name = scope.protocol, scope.service_port, self.name
        pair_in = f"{addr} saddr {scope.peer} {addr} daddr {scope.local}"
        pair_out = f"{addr} saddr {scope.local} {addr} daddr {scope.peer}"
        if scope.role == "host":
            allow_in = f"{pair_in} {proto} dport {port} ct state new,established"
            allow_out = f"{pair_out} {proto} sport {port} ct state established"
        else:
            allow_in = f"{pair_in} {proto} sport {port} ct state established"
            allow_out = f"{pair_out} {proto} dport {port} ct state new,established"
        return f"""
table inet {name} {{
 chain input {{
  type filter hook input priority filter; policy accept;
  iifname "{name}" {allow_in} accept
  iifname "{name}" counter drop
 }}
 chain output {{
  type filter hook output priority filter; policy accept;
  oifname "{name}" {allow_out} accept
  oifname "{name}" counter drop
 }}
 chain forward {{
  type filter hook forward priority filter; policy accept;
  iifname "{name}" counter drop
  oifname "{name}" counter drop
 }}
}}
"""

    def activate(self, scope, peer_public_key, endpoint):
        if self._private is None or self.created:
            raise RuntimeError("Tunnel not prepared")
        peer_public_key = validate_wireguard_public_key(peer_public_key)
        if (not isinstance(scope, TunnelScope) or not isinstance(endpoint, tuple)
                or len(endpoint) != 2 or endpoint[0] != "127.0.0.1"
                or type(endpoint[1]) is not int or not 1 <= endpoint[1] <= 65535
                or endpoint[1] == self.listen_port):
            raise ValueError("Invalid endpoint")
        self._check_routes(scope)
        try:
            self.run([IP, "link", "add", self.name, "type", "wireguard"])
            self.created = True
            # Atomic per-session rule table; unrelated traffic is unchanged.
            self.run([NFT, "-f", "-"], self._rules(scope))
            self.filtered = True
            self.run([WG, "set", self.name, "listen-port", str(self.listen_port),
                      "private-key", "/dev/stdin", "peer", peer_public_key,
                      "allowed-ips", scope.peer_route, "endpoint",
                      f"127.0.0.1:{endpoint[1]}", "persistent-keepalive", "15"],
                     self._private + "\n")
            self._private = None
            self.run([IP, "addr", "add", scope.local_route, "dev", self.name])
            self.run([IP, "link", "set", self.name, "mtu", "1100", "up"])
            self.run([IP, "route", "add", scope.peer_route, "dev", self.name,
                      "src", scope.local])
        except BaseException:
            self.close()
            raise

    def close(self):
        self._private = None
        # Delete the interface first (removes its routes). If deletion fails,
        # leave the fail-closed filter intact and report cleanup failure.
        if self.created:
            self.run([IP, "link", "delete", self.name])
            self.created = False
        if self.filtered:
            self.run([NFT, "delete", "table", "inet", self.name])
            self.filtered = False
