import unittest
import tempfile
from pathlib import Path
from commander.profiles import validate,load,save

class ProfileTests(unittest.TestCase):
    def test_https(self):
        self.assertEqual(validate("Lab","https://example.com/")["server"],"https://example.com")
    def test_invalid(self):
        for url in ("http://example.com","https://u:p@example.com","https://example.com/path","https://example.com?q=x","https://example.com:0"):
            with self.subTest(url=url), self.assertRaises(ValueError): validate("Lab",url)
    def test_persistence(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"profiles.json"
            self.assertEqual(load(p),[])
            profiles=[validate("Lab","https://example.com"),validate("Home","https://home.example.com")]
            save(p,profiles)
            self.assertEqual(load(p),profiles)
    def test_duplicates(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError):
                save(Path(d)/"profiles.json",[validate("Lab","https://example.com"),validate("lab","https://other.example.com")])
