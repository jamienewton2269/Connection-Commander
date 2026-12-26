import sqlite3
import tempfile
import unittest
from pathlib import Path
from commander.inventory import connect, upsert, service, inventory

class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.path=Path(self.tmp.name)/"inventory.sqlite"
        self.db=connect(self.path)
    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()
    def test_identity_survives_address_change(self):
        upsert(self.db,"node-1","test","100.64.0.1")
        service(self.db,"node-1","RU",5650)
        upsert(self.db,"node-1","renamed","100.64.0.2","fd7a:115c:a1e0::1")
        rows=inventory(self.db)
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0]["ipv4"],"100.64.0.2")
        self.assertEqual(rows[0]["services"],[{"name":"RU","port":5650}])
    def test_invalid_address(self):
        with self.assertRaises(ValueError):
            upsert(self.db,"a","a","::1")
    def test_invalid_port(self):
        upsert(self.db,"a","a")
        with self.assertRaises(sqlite3.IntegrityError):
            service(self.db,"a","RU",65536)
    def test_unknown_node(self):
        with self.assertRaises(sqlite3.IntegrityError):
            service(self.db,"missing","RU",5650)
    def test_persistence(self):
        upsert(self.db,"a","a")
        other=connect(self.path)
        try:
            self.assertEqual(inventory(other)[0]["identity"],"a")
        finally:
            other.close()
    def test_empty_identity(self):
        with self.assertRaises(ValueError):
            upsert(self.db," ","a")

if __name__=="__main__":
    unittest.main()
