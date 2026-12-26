import unittest
from unittest.mock import patch
from commander.dependencies import discover

class DependencyTests(unittest.TestCase):
    @patch("commander.dependencies.shutil.which",return_value=None)
    def test_missing(self,which):
        self.assertIsNone(discover(platform="nt",environ={})["client"])
    @patch("commander.dependencies.shutil.which",side_effect=lambda name: "/bin/"+name)
    def test_path(self,which):
        self.assertEqual(discover(platform="posix")["client"],"/bin/tailscale")
    @patch("commander.dependencies.Path.is_file",return_value=True)
    @patch("commander.dependencies.shutil.which",return_value=None)
    def test_windows_install(self,which,is_file):
        self.assertTrue(discover(platform="nt",environ={"ProgramFiles":"C:/Program Files"})["client"].endswith("tailscale.exe"))
