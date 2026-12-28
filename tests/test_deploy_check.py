"""Regression coverage for the credential-free direct-only broker probe."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "deploy" / "check-broker.sh"

@unittest.skipUnless(os.name == "posix" and shutil.which("sh"), "POSIX shell required")
class DirectBrokerProbeTests(unittest.TestCase):
    def check(self, origin, status="401", response=None):
        if response is None:
            response = {"error": "unauthorized"}
        with tempfile.TemporaryDirectory() as temp:
            fake = Path(temp) / "curl"
            fake.write_text(f"#!{sys.executable}\n" + """
import json, os, sys
from pathlib import Path
args = sys.argv[1:]
assert args[-1] == "https://broker.example.org/v1/list", args
assert args[args.index("--proto")+1] == "=https"
assert args[args.index("--data")+1] == "{}"
assert "--insecure" not in args and "-k" not in args
assert "--location" not in args and "-L" not in args
assert not any("Authorization" in x for x in args)
Path(args[args.index("--output")+1]).write_text(os.environ["TEST_BODY"])
print(os.environ["TEST_STATUS"], end="")
""", encoding="utf-8")
            fake.chmod(0o700)
            env = dict(os.environ, PATH=temp + os.pathsep + os.environ["PATH"],
                       TEST_STATUS=status, TEST_BODY=json.dumps(response))
            args = ["sh", str(SCRIPT)] + ([] if origin is None else [origin])
            return subprocess.run(args, env=env, capture_output=True, text=True, timeout=10)

    def test_current_direct_directory(self):
        result = self.check("https://broker.example.org/")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("PASS verified HTTPS", result.stdout)

    def test_wrong_routes_and_authentication(self):
        for status, response in (("200", {}), ("404", {"error": "not found"}),
                                 ("401", {"error": "proxy login"}), ("302", {})):
            with self.subTest(status=status, response=response):
                self.assertNotEqual(self.check("https://broker.example.org", status, response).returncode, 0)

    def test_invalid_origin_rejected(self):
        for origin in (None, "http://broker.example.org", "https://broker.example.org/path",
                       "https://user:password@broker.example.org", "https://broker.example.org?x=1",
                       "https://broker.example.org:0", "https://"):
            with self.subTest(origin=origin):
                result = self.check(origin)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("AssertionError", result.stderr)

if __name__ == "__main__":
    unittest.main()
