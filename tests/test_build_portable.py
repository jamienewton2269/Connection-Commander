import subprocess
import sys
import tempfile
from pathlib import Path
import unittest
import zipfile
from tools.build_portable import build, MODULES, OWNER_MODULES

class PortableBuildTests(unittest.TestCase):
    def test_reproducible_and_isolated_help(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            first, second = root / "first.pyz", root / "second.pyz"
            self.assertEqual(build(first), build(second))
            self.assertEqual(first.read_bytes(), second.read_bytes())
            with zipfile.ZipFile(first) as archive:
                expected = {"__main__.py", "commander/__init__.py"}
                expected.update("commander/" + m + ".py" for m in MODULES)
                self.assertEqual(set(archive.namelist()), expected)
            result = subprocess.run([sys.executable, "-I", str(first), "--help"],
                                    cwd=root, capture_output=True, text=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("dashboard", result.stdout)
            self.assertIn("report-once", result.stdout)

    def test_owner_is_separate_reproducible_and_spawns_worker(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            first,second=root/"owner.pyz",root/"second.pyz"
            self.assertEqual(build(first,True),build(second,True))
            with zipfile.ZipFile(first) as archive:
                self.assertEqual(set(archive.namelist()),
                    {"__main__.py","commander/__init__.py"} |
                    {"commander/"+m+".py" for m in MODULES+OWNER_MODULES})
            result=subprocess.run([sys.executable,"-I",str(first),"--check-runtime"],
                                  cwd=root,capture_output=True,text=True,timeout=30)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertIn('"owner_spawn": true',result.stdout)

    def test_refuses_overwrite(self):
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / "existing.pyz"
            output.write_bytes(b"keep")
            with self.assertRaises(FileExistsError):
                build(output)
            self.assertEqual(output.read_bytes(), b"keep")
