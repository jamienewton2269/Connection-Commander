import unittest
from commander.ice_policy import parse_candidate, selected_pair

class IcePolicyTests(unittest.TestCase):
    def test_direct(self):
        for kind in ("host","srflx","prflx"):
            for ip in ("192.168.1.2","2001:db8::2"):
                self.assertEqual(parse_candidate(f"a=candidate:1 1 UDP 123 {ip} 5000 typ {kind}")["kind"],kind)
    def test_reject(self):
        for ip,kind,transport,port in [("192.168.1.2","relay","UDP",5000),("192.168.1.2","host","TCP",5000),("127.0.0.1","host","UDP",5000),("::ffff:127.0.0.1","host","UDP",5000),("ff02::1","host","UDP",5000),("example.com","host","UDP",5000),("192.168.1.2","host","UDP",0)]:
            with self.assertRaises(ValueError):
                parse_candidate(f"a=candidate:1 1 {transport} 123 {ip} {port} typ {kind}")
    def test_pair(self):
        a="a=candidate:1 1 UDP 123 192.168.1.2 5000 typ host"
        self.assertEqual(selected_pair(a,a)["mode"],"direct_udp")
        with self.assertRaises(ValueError):
            selected_pair(a,a.replace("typ host","typ relay"))
    def test_injection(self):
        with self.assertRaises(ValueError):
            parse_candidate("a=candidate:1 1 UDP 123 192.168.1.2 5000 typ host\n")
