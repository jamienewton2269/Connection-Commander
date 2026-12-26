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

    @patch("commander.dependencies.os.name","nt")
    @patch("commander.dependencies.shutil.which",return_value="winget.exe")
    def test_installer(self,which):
        from commander.dependencies import installer_command
        self.assertEqual(installer_command(),["winget.exe","install","--id","Tailscale.Tailscale","--exact","--source","winget","--accept-source-agreements"])
    @patch("commander.dependencies.os.name","posix")
    def test_installer_unsupported(self):
        from commander.dependencies import installer_command
        with self.assertRaises(RuntimeError): installer_command()
