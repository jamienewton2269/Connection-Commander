"""Deterministic NAT mapping/filtering model for direct-only acceptance.

This models UDP address/port translation and filtering, not real router
firmware, libjuice timing, packet loss, or WireGuard handshakes. All addresses
are private, shared-address-space, or documentation addresses.
"""
import unittest


class Nat:
    def __init__(self, address, *, dependent_mapping=False, strict_filter=True):
        self.address = address
        self.dependent_mapping = dependent_mapping
        self.strict_filter = strict_filter
        self.mappings = {}
        self.reverse = {}

    def outbound(self, source, destination):
        key = (source, destination if self.dependent_mapping else None)
        if key not in self.mappings:
            public = (self.address, 40000 + len(self.mappings))
            self.mappings[key] = public
            self.reverse[public] = (source, set())
        external = self.mappings[key]
        self.reverse[external][1].add(destination)
        return external

    def inbound(self, source, destination):
        entry = self.reverse.get(destination)
        if entry is None:
            return None
        internal, allowed = entry
        if self.strict_filter and source not in allowed:
            return None
        return internal


class Endpoint:
    def __init__(self, local, *layers, udp=True):
        self.local, self.layers, self.udp = local, layers, udp

    def outbound(self, destination):
        if not self.udp:
            return None
        source = self.local
        for nat in self.layers:
            source = nat.outbound(source, destination)
        return source

    def accepts(self, source, destination):
        if not self.udp:
            return False
        for nat in reversed(self.layers):
            destination = nat.inbound(source, destination)
            if destination is None:
                return False
        return destination == self.local


STUN = ("203.0.113.10", 3478)


def discover(endpoint):
    # STUN observes the source on the outermost NAT, and replies to it.
    public = endpoint.outbound(STUN)
    return public if public and endpoint.accepts(STUN, public) else None


def probe(sender, receiver, target):
    if target is None:
        return None
    source = sender.outbound(target)
    return source if source and receiver.accepts(source, target) else None


def direct_connect(a, b):
    """Exchange observed candidates via HTTPS, then test UDP both ways.

    A received source can supply a peer-reflexive candidate. Repeating
    checks allows the first outbound probe to open a restrictive filter.
    """
    a_candidate, b_candidate = discover(a), discover(b)
    if not a_candidate or not b_candidate:
        return False
    for _ in range(3):
        actual_a = probe(a, b, b_candidate)
        if actual_a and probe(b, a, actual_a):
            return True
        actual_b = probe(b, a, a_candidate)
        if actual_b and probe(a, b, actual_b):
            return True
    return False


def home_a(**options):
    return Endpoint(("192.168.1.2", 5000), Nat("192.0.2.1", **options))


def carrier_b(**options):
    return Endpoint(("192.168.2.2", 5000), Nat("100.64.0.2"),
                    Nat("198.51.100.1", **options))


class CarrierNatSimulationTests(unittest.TestCase):
    def test_single_nat_to_double_nat(self):
        self.assertTrue(direct_connect(home_a(), carrier_b()))

    def test_both_behind_compatible_carrier_nat(self):
        a = Endpoint(("192.168.1.2", 5000), Nat("100.64.0.3"),
                     Nat("192.0.2.1"))
        self.assertTrue(direct_connect(a, carrier_b()))

    def test_both_destination_dependent_mapping_and_filtering(self):
        a = home_a(dependent_mapping=True)
        b = carrier_b(dependent_mapping=True)
        self.assertFalse(direct_connect(a, b))

    def test_callback_to_public_endpoint(self):
        a = Endpoint(("192.0.2.1", 5000))
        b = carrier_b(dependent_mapping=True)
        self.assertTrue(direct_connect(a, b))

    def test_peer_reflexive_address_when_other_filter_is_permissive(self):
        a = home_a(strict_filter=False)
        b = carrier_b(dependent_mapping=True)
        self.assertTrue(direct_connect(a, b))

    def test_udp_blocked(self):
        a = Endpoint(("192.168.1.2", 5000), Nat("192.0.2.1"), udp=False)
        self.assertFalse(direct_connect(a, carrier_b()))

    def test_bootstrap_signalling_does_not_change_restrictive_nat(self):
        a = home_a(dependent_mapping=True)
        b = carrier_b(dependent_mapping=True)
        # Additional outbound traffic to a public rendezvous reveals only
        # its own mapping; it cannot open a filter for the other peer.
        bootstrap = ("203.0.113.10", 443)
        for endpoint in (a, b):
            observed = endpoint.outbound(bootstrap)
            self.assertTrue(endpoint.accepts(bootstrap, observed))
        self.assertFalse(direct_connect(a, b))


if __name__ == "__main__":
    unittest.main()
