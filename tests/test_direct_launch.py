import unittest
from unittest.mock import patch
from commander.direct_launch import connect

class DirectLaunchTests(unittest.TestCase):
    @patch("commander.direct_launch.resolve")
    @patch("commander.direct_launch.launch")
    def test_ssh(self,launch,resolve):
        resolve.return_value={"reachable":True,"mode":"direct","address":"192.168.1.2","port":22}
        launch.return_value.pid=123
        self.assertEqual(connect("https://example.com","a","token","b","ssh",username="admin")["pid"],123)
        launch.assert_called_once_with("ssh","192.168.1.2",22,"admin")
    @patch("commander.direct_launch.resolve")
    @patch("commander.direct_launch.launch")
    def test_ru(self,launch,resolve):
        resolve.return_value={"reachable":True,"mode":"direct","address":"192.168.1.2","port":5650}
        self.assertEqual(connect("https://example.com","a","token","b","ru")["handoff"],"manual_direct_viewer")
        launch.assert_not_called()
    @patch("commander.direct_launch.resolve")
    @patch("commander.direct_launch.launch")
    def test_unreachable(self,launch,resolve):
        resolve.return_value={"reachable":False}
        self.assertFalse(connect("https://example.com","a","token","b","rdp")["reachable"])
        launch.assert_not_called()
    @patch("commander.direct_launch.resolve")
    @patch("commander.direct_launch.launch")
    def test_relay_prohibited(self,launch,resolve):
        resolve.return_value={"reachable":True,"mode":"relay"}
        with self.assertRaises(RuntimeError): connect("https://example.com","a","token","b","rdp")
        launch.assert_not_called()
