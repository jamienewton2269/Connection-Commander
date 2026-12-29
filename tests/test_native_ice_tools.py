import unittest
import hashlib
import json
from pathlib import Path
import tempfile
from unittest.mock import patch, MagicMock
from tools.verify_native_ice import find_bind_address, stage_library, installed_library, PIN


class NativeIceToolsTests(unittest.TestCase):
    @patch("commander.agent.addresses", return_value=["192.0.2.1", "192.0.2.2"])
    @patch("commander.agent.route_addresses", return_value=["2001:db8::1"])
    @patch("tools.verify_native_ice.socket.socket")
    def test_stale_address_is_skipped(self, factory, routes, addresses):
        first, second = MagicMock(), MagicMock()
        first.__enter__.return_value.bind.side_effect = OSError("not local")
        factory.side_effect = [first, second]
        self.assertEqual(find_bind_address(), "192.0.2.2")
        second.__enter__.return_value.bind.assert_called_once_with(("192.0.2.2", 0))

    @patch("commander.agent.addresses", return_value=["192.0.2.1"])
    @patch("commander.agent.route_addresses", return_value=[])
    @patch("tools.verify_native_ice.socket.socket")
    def test_no_bindable_interface_fails(self, factory, routes, addresses):
        factory.return_value.__enter__.return_value.bind.side_effect = OSError("not local")
        with self.assertRaises(RuntimeError):
            find_bind_address()

    @patch("tools.verify_native_ice.run")
    def test_stage_artifact_includes_source_and_hashes(self, run):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            library = root / "juice.dll"
            library.write_bytes(b"fixture")
            source = root / "source"
            source.mkdir()
            (source / "LICENSE").write_text("fixture license", encoding="utf-8")
            out = root / "out"
            def archive(args, **kwargs):
                self.assertEqual(args[-1], PIN)
                target = next(a.split("=", 1)[1] for a in args if a.startswith("--output="))
                Path(target).write_bytes(b"source fixture")
            run.side_effect = archive
            stage_library(library, source, out)
            manifest = json.loads((out / "BUILD.json").read_text())
            self.assertEqual(manifest["revision"], PIN)
            self.assertTrue(manifest["endpoint_only"])
            expected = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                        for p in out.iterdir() if p.name != "SHA256SUMS"}
            checks = {name: digest for digest, name in
                      (line.split("  ", 1) for line in (out / "SHA256SUMS").read_text().splitlines())}
            self.assertEqual(expected, checks)
            self.assertEqual(set(checks), {"juice.dll", "LICENSE", "BUILD.json", "libjuice-source.tar.gz"})
            with self.assertRaises(FileExistsError):
                stage_library(library, source, out)

    def test_openbsd_versioned_library(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            library=root/"libjuice.so.1.7.6"
            library.write_bytes(b"fixture")
            self.assertEqual(installed_library(root,"openbsd7"),library.resolve())
            with self.assertRaises(RuntimeError):
                installed_library(root,"linux")
            (root/"libjuice.so.2.0").write_bytes(b"other")
            with self.assertRaises(RuntimeError):
                installed_library(root,"openbsd7")

    def test_conventional_library_keeps_name(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            library=root/"libjuice.so"
            library.write_bytes(b"fixture")
            self.assertEqual(installed_library(root,"freebsd14"),library)
