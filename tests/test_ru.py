import unittest
from unittest.mock import patch
from commander.inventory import connect,upsert,service
from commander.ru import prepare

class RUTests(unittest.TestCase):
    def setUp(self):
        self.db=connect(":memory:")
        upsert(self.db,"a","alpha","100.64.0.1","fd7a:115c:a1e0::1")
        service(self.db,"a","ru",5650)
    def tearDown(self): self.db.close()
    @patch("commander.ru.probe")
    def test_handoff(self,p):
        p.return_value={"reachable":True,"address":"100.64.0.1"}
        self.assertEqual(prepare(self.db,"a")["port"],5650)
        p.assert_called_once_with(["fd7a:115c:a1e0::1","100.64.0.1"],5650)
    @patch("commander.ru.probe")
    def test_public_rejected(self,p):
        upsert(self.db,"a","alpha","8.8.8.8",None)
        with self.assertRaises(ValueError): prepare(self.db,"a")
        p.assert_not_called()
    @patch("commander.ru.probe")
    def test_unreachable(self,p):
        p.return_value={"reachable":False}
        self.assertFalse(prepare(self.db,"a")["reachable"])
    def test_missing(self):
        with self.assertRaises(ValueError): prepare(self.db,"missing")
