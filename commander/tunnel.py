"""Endpoint-local temporary peer tunnel lifecycle; no server payload path."""
from contextlib import ExitStack
from dataclasses import dataclass
import ipaddress
import time

from commander.ice_policy import validate_wireguard_public_key
from commander.ice_session import negotiate
from commander.ice_wireguard import WireGuardIceBridge

PRIVATE = tuple(ipaddress.ip_network(n) for n in
                ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"))


@dataclass(frozen=True)
class TunnelScope:
    local: str
    peer: str
    service_port: int
    role: str
    protocol: str = "tcp"

    def __post_init__(self):
        local, peer = (ipaddress.ip_address(a) for a in (self.local, self.peer))
        if local.version != peer.version or local == peer or any(
            not any(a in net for net in PRIVATE if a.version == net.version)
            or getattr(a, "scope_id", None) for a in (local, peer)
        ):
            raise ValueError("Distinct private tunnel endpoint addresses required")
        if type(self.service_port) is not int or not 1 <= self.service_port <= 65535:
            raise ValueError("Invalid service port")
        if self.role not in ("viewer", "host") or self.protocol not in ("tcp", "udp"):
            raise ValueError("Invalid service scope")
        object.__setattr__(self, "local", str(local))
        object.__setattr__(self, "peer", str(peer))

    @property
    def local_route(self):
        return f"{self.local}/{ipaddress.ip_address(self.local).max_prefixlen}"

    @property
    def peer_route(self):
        return f"{self.peer}/{ipaddress.ip_address(self.peer).max_prefixlen}"


class TunnelLease:
    """Own one backend and bridge, and stop on failure or bounded expiry.

    Caller must authorize the selected peer/session, service and addresses.
    Backend generates private keys locally and enforces the service scope.
    No platform network changes occur before successful direct ICE negotiation.
    Pump on the ICE owner thread. The caller still owns the ICE agent.
    """
    def __init__(self, backend, agent, scope, *, lifetime=3600, clock=time.monotonic):
        if not isinstance(scope, TunnelScope) or type(lifetime) is not int or not 1 <= lifetime <= 86400:
            raise ValueError("Invalid tunnel lease")
        self.backend, self.agent, self.scope = backend, agent, scope
        self.lifetime, self.clock = lifetime, clock
        self.stack = ExitStack()
        self.bridge = self.path = self.deadline = None
        self.used = False
        self._backend_cleanup_pending = False

    def start(self, config, session, *, timeout=25, transport=None, bind_port=0):
        if self.used:
            raise RuntimeError("Lease is single use")
        self.used = True
        try:
            # Unlike ExitStack callbacks, a failed backend cleanup must
            # remain pending so the owner can retry without dropping guards.
            self._backend_cleanup_pending = True
            public = validate_wireguard_public_key(self.backend.prepare(self.scope))
            options = {} if transport is None else {"transport": transport}
            path = negotiate(self.agent, config, session, timeout=timeout,
                             wireguard_public_key=public, **options)
            if path.get("mode") != "direct_udp":
                raise RuntimeError("No direct route")
            peer = validate_wireguard_public_key(path.get("peer_wireguard_key"))
            if peer == public:
                raise ValueError("Peer key matches local key")
            self.bridge = self.stack.enter_context(WireGuardIceBridge(
                self.agent, self.backend.listen_port, bind_port=bind_port))
            self.backend.activate(self.scope, peer, self.bridge.endpoint)
            self.path = path
            self.deadline = self.clock() + self.lifetime
            return path
        except BaseException:
            self.close()
            raise

    def pump(self, timeout=.02):
        if self.deadline is None:
            raise RuntimeError("Tunnel is not active")
        try:
            remaining = self.deadline - self.clock()
            if remaining <= 0:
                raise TimeoutError("Tunnel lease expired")
            self.bridge.pump(min(timeout, remaining))
        except BaseException:
            self.close()
            raise

    def close(self):
        self.deadline = None
        try:
            self.stack.close()
        finally:
            if self._backend_cleanup_pending:
                self.backend.close()
                self._backend_cleanup_pending = False

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()
