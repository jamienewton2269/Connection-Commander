import unittest
from unittest.mock import patch
from commander.launch import command,launch

class LaunchTests(unittest.TestCase):
    def test_ssh(self):
        self.assertEqual(command("ssh","100.64.0.1",22,"admin"),["ssh","-p","22","-l","admin","100.64.0.1"])
    def test_rdp_ipv6(self):
        self.assertEqual(command("rdp","fd7a::1",3389,platform="win32"),["mstsc.exe","/v:[fd7a::1]:3389"])
    def test_bad_username(self):
        with self.assertRaises(ValueError): command("ssh","100.64.0.1",22,"-oProxyCommand")
    def test_bad_address(self):
        with self.assertRaises(ValueError): command("ssh","host;echo",22)
    def test_bad_port(self):
        with self.assertRaises(ValueError): command("ssh","100.64.0.1",0)
    def test_unsupported(self):
        with self.assertRaises(ValueError): command("ru","100.64.0.1",5650)
    @patch("commander.launch.subprocess.Popen")
    def test_no_shell(self,popen):
        launch("ssh","100.64.0.1",22)
        popen.assert_called_once_with(["ssh","-p","22","100.64.0.1"],shell=False)
