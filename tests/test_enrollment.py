import json
import os
from pathlib import Path
import stat
import tempfile
import unittest

from commander.enrollment import prepare_config, enroll_digest, digest


class EnrollmentTests(unittest.TestCase):
    @unittest.skipIf(os.name == "nt", "Windows ACL bootstrap is tested separately")
    def test_client_keeps_secret_and_replays_digest(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "agent.json"
            args = p, "https://broker.example.org", "device-a", "Device A", {"ru": 5650}
            a = prepare_config(*args)
            b = prepare_config(*args)
            self.assertEqual(a, b)
            actual = json.loads(p.read_text())
            self.assertEqual(a["token_sha256"], digest(actual["token"]))
            self.assertNotIn(actual["token"], json.dumps(a))
            self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o600)
            with self.assertRaises(ValueError):
                prepare_config(p, "https://other.example.org", "device-a", "Device A", {"ru": 5650})
            self.assertEqual(actual, json.loads(p.read_text()))

    @unittest.skipIf(os.name == "nt", "POSIX server")
    def test_group_enrollment_idempotence_isolation(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "server.json"
            p.write_text(json.dumps({"database":"/tmp/db","port":8081,"credentials":{"existing":["other","1"*64]}}))
            os.chmod(p,0o600)
            self.assertTrue(enroll_digest(p,"a","group","2"*64)["changed"])
            self.assertFalse(enroll_digest(p,"a","group","2"*64)["changed"])
            for identity, group, token in (("a","new","2"*64),("a","group","3"*64),("b","group","2"*64),("../path","group","4"*64)):
                with self.assertRaises(ValueError):
                    enroll_digest(p,identity,group,token)
            d=json.loads(p.read_text())
            self.assertEqual(d["credentials"],{"existing":["other","1"*64],"a":["group","2"*64]})
            self.assertEqual(stat.S_IMODE(p.stat().st_mode),0o600)

    @unittest.skipIf(os.name == "nt", "POSIX server")
    def test_reject_insecure_server_config(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/"server.json"
            p.write_text('{"credentials":{}}')
            os.chmod(p,0o644)
            with self.assertRaises(PermissionError):
                enroll_digest(p,"a","group","2"*64)
