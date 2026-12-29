"""Canonical, bounded session scope contract. No network changes."""
from dataclasses import dataclass
import ipaddress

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


    def message(self):
        return {"version": 1, "local": self.local, "peer": self.peer,
                "service_port": self.service_port, "role": self.role, "protocol": self.protocol}

    def reciprocal(self):
        return TunnelScope(self.peer, self.local, self.service_port,
                           "host" if self.role == "viewer" else "viewer", self.protocol)

    @classmethod
    def from_message(cls, value):
        if (type(value) is not dict or set(value) !=
                {"version", "local", "peer", "service_port", "role", "protocol"}
                or type(value["version"]) is not int or value["version"] != 1
                or type(value["local"]) is not str or type(value["peer"]) is not str
                or len(value["local"]) > 45 or len(value["peer"]) > 45):
            raise ValueError("Invalid tunnel scope contract")
        return cls(value["local"], value["peer"], value["service_port"],
                   value["role"], value["protocol"])
