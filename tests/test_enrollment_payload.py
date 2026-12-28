import json
import unittest
from commander.enrollment_cli import payload

class EnrollmentPayloadTests(unittest.TestCase):
    def test_payload(self):
        code = "A" * 43
        self.assertEqual(json.loads(payload("https://directory.example.org/", code)),
                         {"version": 1, "server": "https://directory.example.org", "invitation": code})

    def test_reject_invalid_origin_and_code(self):
        for origin in ("http://example.org", "https://user@example.org",
                       "https://example.org/path", "https://example.org?x=y",
                       "https://example.org#x", "https://example.org:0"):
            with self.subTest(origin=origin), self.assertRaises(ValueError):
                payload(origin, "A" * 43)
        with self.assertRaises(ValueError):
            payload("https://example.org", "short")
