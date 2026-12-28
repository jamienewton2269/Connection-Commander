import queue
import socket
import unittest
from commander.ice_wireguard import WireGuardIceBridge, wireguard_datagram
from commander.ice_agent import Agent


def message(kind, size):
    return kind.to_bytes(4, "little") + bytes(size - 4)


class FakeIce:
    def __init__(self):
        self.events = queue.Queue()
        self.overflow = False
        self.sent = []
        self.mode = "direct_udp"

    def path(self):
        return {"mode": self.mode}

    def send(self, data):
        self.sent.append(data)


class IceWireGuardTests(unittest.TestCase):
    def test_framing(self):
        for kind, size in ((1, 148), (2, 92), (3, 64), (4, 32), (4, 1200)):
            self.assertTrue(wireguard_datagram(message(kind, size)))
        for kind, size in ((1, 147), (2, 93), (4, 31), (4, 1216), (5, 148)):
            self.assertFalse(wireguard_datagram(message(kind, size)))

    def test_bidirectional_loopback_datagrams(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as wg:
            wg.bind(("127.0.0.1", 0))
            wg.settimeout(1)
            ice = FakeIce()
            with WireGuardIceBridge(ice, wg.getsockname()[1]) as bridge:
                assert bridge.endpoint[0] == "127.0.0.1"
                a, b = message(1, 148), message(2, 92)
                wg.sendto(a, bridge.endpoint)
                ice.events.put(("data", b))
                bridge.pump(.1)
                self.assertEqual(ice.sent, [a])
                self.assertEqual(wg.recv(2048), b)
                self.assertEqual((bridge.transmitted, bridge.received), (1, 1))

    def test_reject_bad_datagram_and_lost_path(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as wg:
            wg.bind(("127.0.0.1", 0))
            ice = FakeIce()
            with WireGuardIceBridge(ice, wg.getsockname()[1]) as bridge:
                wg.sendto(b"invalid", bridge.endpoint)
                ice.events.put(("data", b"invalid"))
                bridge.pump(.1)
                self.assertEqual(bridge.discarded, 2)
                self.assertFalse(ice.sent)
                ice.mode = "relay"
                with self.assertRaises(RuntimeError):
                    bridge.pump(0)

    def test_no_relay_or_invalid_ports(self):
        ice = FakeIce()
        ice.mode = "relay"
        with self.assertRaises(ValueError):
            WireGuardIceBridge(ice, 51820)
        for port in (-1, 65536, True):
            with self.assertRaises(ValueError):
                Agent("not-loaded", local_port=port)
