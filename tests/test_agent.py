import unittest
from unittest.mock import Mock,patch
from commander.agent import addresses,run,request

class AgentTests(unittest.TestCase):
    @patch("commander.agent.route_addresses",return_value=["192.168.1.3"])
    @patch("commander.agent.socket.getaddrinfo")
    def test_addresses(self,info,route):
        info.return_value=[(0,0,0,"",(x,0)) for x in ["127.0.0.1","192.168.1.2","2001:db8::1","fe80::1","192.168.1.2"]]
        self.assertEqual(addresses(),["2001:db8::1","192.168.1.2","192.168.1.3"])
    @patch("commander.agent.request")
    def test_change(self,send):
        send.return_value={"ok":True}
        stop=Mock();stop.is_set.return_value=False;stop.wait.side_effect=[False,True]
        run("https://example.com","a","token","PC",{"ru":5650},stop,Mock(),discover=Mock(side_effect=[["192.168.1.2"],["192.168.1.3"]]))
        self.assertEqual(send.call_args_list[1].args[4]["addresses"],["192.168.1.3"])
    @patch("commander.agent.request")
    def test_recovery(self,send):
        send.side_effect=[OSError("secret"),{"ok":True}]
        stop=Mock();stop.is_set.return_value=False;stop.wait.side_effect=[False,True]
        notify=Mock()
        run("https://example.com","a","token","PC",{},stop,notify,discover=lambda:[])
        self.assertEqual(notify.call_args_list[0].args[0],{"ok":False,"error":"OSError"})
        self.assertEqual(notify.call_args_list[1].args[0],{"ok":True})
    def test_insecure(self):
        with self.assertRaises(ValueError): request("http://example.com","a","token","/v1/report",{})
