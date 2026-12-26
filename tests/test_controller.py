import unittest
from unittest.mock import patch
from commander.inventory import connect,upsert,service
from commander.controller import connect_service,refresh

class ControllerTests(unittest.TestCase):
    def setUp(self):
        self.db=connect(":memory:")
        upsert(self.db,"a","alpha","100.64.0.1","fd7a::1")
        service(self.db,"a","ssh",22)
    def tearDown(self):
        self.db.close()
    @patch("commander.controller.launch")
    @patch("commander.controller.probe")
    def test_connect(self,p,l):
        p.return_value={"reachable":True,"address":"100.64.0.1"}
        l.return_value.pid=123
        self.assertEqual(connect_service(self.db,"a","ssh")["pid"],123)
        l.assert_called_once_with("ssh","100.64.0.1",22,None)
    @patch("commander.controller.launch")
    @patch("commander.controller.probe")
    def test_failure(self,p,l):
        p.return_value={"reachable":False}
        self.assertFalse(connect_service(self.db,"a","ssh")["reachable"])
        l.assert_not_called()
    def test_unknown(self):
        with self.assertRaises(ValueError): connect_service(self.db,"missing","ssh")
    @patch("commander.controller.collect")
    def test_refresh(self,c):
        c.return_value={"Self":{"ID":"b","HostName":"beta","TailscaleIPs":["100.64.0.2"]}}
        self.assertEqual(refresh(self.db)["imported"],1)
