import unittest
from unittest.mock import Mock
from commander.local_networks import detect, unix_interface_prefixes

MAC = """en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
    ether 00:11:22:33:44:55
    inet 192.168.5.2 netmask 0xffffff00 broadcast 192.168.5.255
    inet6 fd01::2 prefixlen 64
    status: active
en1: flags=8863<UP,BROADCAST,RUNNING> mtu 1500
    ether 00:11:22:33:44:56
    inet 192.168.7.2 netmask 0xffffff00
    status: inactive
utun0: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1280
    inet 10.100.0.2 netmask 0xffffff00
"""
BSD = """em0: flags=8863<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500
    ether 00:11:22:33:44:55
    inet 10.2.1.4 netmask 0xffff0000 broadcast 10.2.255.255
    inet6 fd02::4 prefixlen 64
    status: active
wg0: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1420
    inet 10.9.0.1 netmask 0xffffff00
"""
class PortableNetworkTests(unittest.TestCase):
    def test_mac_physical_prefixes(self):
        self.assertEqual(unix_interface_prefixes(MAC,"darwin"),["192.168.5.0/24","fd01::/64"])
    def test_bsd_physical_prefixes(self):
        self.assertEqual(unix_interface_prefixes(BSD,"freebsd14"),["10.2.0.0/16","fd02::/64"])
    def test_detect_uses_native_interface_command(self):
        runner=Mock()
        runner.return_value.stdout=BSD
        self.assertEqual(detect("freebsd14",runner),["10.2.0.0/16","fd02::/64"])
        self.assertEqual(runner.call_args.args[0],["/sbin/ifconfig","-a"])
    def test_excludes_unknown_interfaces(self):
        self.assertEqual(unix_interface_prefixes(BSD.replace("em0:","tun0:"),"openbsd7"),[])

    def test_netbsd_address_label(self):
        fixture=BSD.replace("em0:","vioif0:").replace("ether ","address: ")
        self.assertEqual(unix_interface_prefixes(fixture,"netbsd11"),["10.2.0.0/16","fd02::/64"])
        self.assertEqual(unix_interface_prefixes(fixture,"openbsd7"),[])
        self.assertEqual(unix_interface_prefixes(fixture.replace("vioif0:","wg0:"),"netbsd11"),[])
        self.assertEqual(unix_interface_prefixes(fixture.replace("00:11:22:33:44:55","10.2.1.4"),"netbsd11"),[])
