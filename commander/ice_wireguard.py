"""Endpoint-local transport for WireGuard ciphertext on a selected direct ICE path.

The caller owns the ICE agent, WireGuard interface, peer authentication and
routing policy. This adapter never creates a relay, changes routes, or handles
WireGuard private keys. Call pump from the same thread that owns the ICE agent.
"""
import queue
import select
import socket

MAX_DATAGRAM = 1200


def wireguard_datagram(data):
    """Check WireGuard's public message framing, without inspecting plaintext."""
    if not isinstance(data, bytes) or not 4 <= len(data) <= MAX_DATAGRAM:
        return False
    kind = int.from_bytes(data[:4], "little")
    return ((kind == 1 and len(data) == 148)
            or (kind == 2 and len(data) == 92)
            or (kind == 3 and len(data) == 64)
            or (kind == 4 and len(data) >= 32))


class WireGuardIceBridge:
    def __init__(self, agent, wireguard_port, *, bind_port=0):
        for port, minimum in ((wireguard_port, 1), (bind_port, 0)):
            if type(port) is not int or not minimum <= port <= 65535:
                raise ValueError("Invalid local UDP port")
        if bind_port == wireguard_port:
            raise ValueError("WireGuard and bridge require distinct ports")
        if agent.path().get("mode") != "direct_udp":
            raise ValueError("A selected direct ICE path is required")
        self.agent = agent
        self.transmitted = self.received = self.discarded = 0
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            # A connected loopback-only socket accepts data exclusively from
            # the configured local WireGuard UDP endpoint.
            self.sock.bind(("127.0.0.1", bind_port))
            self.sock.connect(("127.0.0.1", wireguard_port))
            self.sock.setblocking(False)
        except BaseException:
            self.sock.close()
            raise

    @property
    def endpoint(self):
        return self.sock.getsockname()

    def pump(self, timeout=.02, budget=32):
        """Forward bounded datagrams both ways, with no fallback transport."""
        if not 0 <= timeout <= 1 or type(budget) is not int or not 1 <= budget <= 256:
            raise ValueError("Invalid pump limits")
        if self.agent.overflow:
            raise RuntimeError("ICE event queue overflow")
        if self.agent.path().get("mode") != "direct_udp":
            raise RuntimeError("Direct ICE route lost")
        for _ in range(budget):
            try:
                kind, value = self.agent.events.get_nowait()
            except queue.Empty:
                break
            if kind == "state" and value == 5:
                raise RuntimeError("Direct ICE route lost")
            if kind != "data":
                continue
            if not wireguard_datagram(value):
                self.discarded += 1
                continue
            try:
                self.sock.send(value)
            except (BlockingIOError, ConnectionRefusedError):
                self.discarded += 1
                continue
            self.received += 1
        if select.select([self.sock], [], [], timeout)[0]:
            for _ in range(budget):
                try:
                    wire = self.sock.recv(MAX_DATAGRAM + 1)
                except (BlockingIOError, ConnectionRefusedError):
                    break
                if not wireguard_datagram(wire):
                    self.discarded += 1
                    continue
                self.agent.send(wire)
                self.transmitted += 1

    def close(self):
        self.sock.close()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()
