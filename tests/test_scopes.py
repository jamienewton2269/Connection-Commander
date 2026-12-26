import unittest
import tempfile
from commander.scopes import origin,storage,active_storage
from commander.inventory import connect,upsert,inventory

class ScopeTests(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(origin("https://EXAMPLE.com:443/"),"https://example.com")
    def test_distinct(self):
        self.assertNotEqual(storage("/tmp","https://a.example.com"),storage("/tmp","https://b.example.com"))
    def test_alias(self):
        self.assertEqual(storage("/tmp","https://EXAMPLE.com:443"),storage("/tmp","https://example.com/"))
    def test_unknown(self):
        with self.assertRaises(RuntimeError): active_storage("/tmp","https://example.com",None)
    def test_mismatch(self):
        with self.assertRaises(RuntimeError): active_storage("/tmp","https://example.com","https://other.example.com")
    def test_inventory_isolation(self):
        with tempfile.TemporaryDirectory() as root:
            a=connect(storage(root,"https://a.example.com")["inventory"])
            b=connect(storage(root,"https://b.example.com")["inventory"])
            try:
                upsert(a,"same","Device A","100.64.0.1")
                upsert(b,"same","Device B","100.64.0.1")
                self.assertEqual(inventory(a)[0]["name"],"Device A")
                self.assertEqual(inventory(b)[0]["name"],"Device B")
            finally:
                a.close()
                b.close()
