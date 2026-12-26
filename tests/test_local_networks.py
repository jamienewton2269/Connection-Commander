import subprocess
import unittest
from unittest.mock import Mock
from commander.local_networks import detect, prefixes


class LocalNetworkTests(unittest.TestCase):
    def test_prefix(self):
        self.assertEqual(prefixes([("192.168.2.3",24),("fd23::1",64),("fd23::2",64),("127.0.0.1",8),("fe80::1",64),("10.5.7.9",32),("10.0.0.1",0)]),["192.168.2.0/24","fd23::/64"])

    def test_empty_on_failure(self):
        self.assertEqual(detect("win32",Mock(side_effect=subprocess.TimeoutExpired("powershell",8))),[])

    def test_windows_physical_prefixes(self):
        runner=Mock(return_value=Mock(stdout='[{"IPAddress":"10.2.3.4","PrefixLength":16},{"IPAddress":"fd01::2","PrefixLength":64}]'))
        self.assertEqual(detect("win32",runner),["10.2.0.0/16","fd01::/64"])
        self.assertIn("Get-NetAdapter -Physical",runner.call_args.args[0][-1])
