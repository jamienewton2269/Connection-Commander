import unittest
from commander.directory import open_directory,report,lookup

class DirectoryTests(unittest.TestCase):
    def setUp(self):
        self.db=open_directory(":memory:")
        report(self.db,"owner","device","PC",["192.168.1.2"],{"ru":5650},now=100)
    def tearDown(self): self.db.close()
    def test_lookup(self):
        self.assertEqual(lookup(self.db,"owner","device",now=101)["addresses"],["192.168.1.2"])
    def test_change(self):
        report(self.db,"owner","device","PC",["2001:db8::2"],{"ru":5650},now=110)
        self.assertEqual(lookup(self.db,"owner","device",now=111)["addresses"],["2001:db8::2"])
    def test_expired(self):
        self.assertEqual(lookup(self.db,"owner","device",now=191)["addresses"],[])
    def test_private(self):
        self.assertIsNone(lookup(self.db,"other","device",now=101))
    def test_takeover(self):
        with self.assertRaises(PermissionError): report(self.db,"other","device","PC",[],{},now=101)
    def test_invalid_port(self):
        with self.assertRaises(ValueError): report(self.db,"owner","device","PC",[],{"ru":0})
