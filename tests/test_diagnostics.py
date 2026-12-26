import json
import tempfile
import unittest
from pathlib import Path
from commander.diagnostics import Diagnostics

class DiagnosticTests(unittest.TestCase):
    def test_refresh_events(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"events.jsonl"
            log=Diagnostics(p)
            try:
                log.refresh_event({"ok":True,"result":{"imported":2,"secret":"not logged"}})
                log.refresh_event({"ok":False,"error":"arbitrary sensitive text"})
            finally:
                log.close()
            rows=[json.loads(s) for s in p.read_text().splitlines()]
            self.assertEqual(rows[0]["count"],2)
            self.assertEqual(rows[1]["error"],"Other")
            self.assertNotIn("secret",p.read_text())
    def test_rotation(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"events.jsonl"
            log=Diagnostics(p,max_bytes=200,backups=2)
            try:
                for _ in range(30): log.record("startup")
            finally:
                log.close()
            self.assertTrue(Path(str(p)+".1").exists())
            self.assertLessEqual(len(list(Path(d).iterdir())),3)
    def test_invalid_event(self):
        with tempfile.TemporaryDirectory() as d:
            log=Diagnostics(Path(d)/"events")
            try:
                with self.assertRaises(ValueError): log.record("arbitrary")
            finally:
                log.close()
