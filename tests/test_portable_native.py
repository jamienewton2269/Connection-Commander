import unittest
from unittest.mock import patch
from commander.native import native_command, terminal_command, desktop_unix

class PortableNativeTests(unittest.TestCase):
    @patch("commander.native.find_client", side_effect=lambda names,*args:names[0])
    def test_desktop_unix_profiles(self, find):
        for platform in ("darwin","freebsd14","openbsd7","netbsd10","dragonfly6","linux"):
            with self.subTest(platform=platform), patch("commander.native.sys.platform", platform):
                self.assertTrue(desktop_unix(platform))
                ssh = native_command("ssh","2001:db8::2",2222,"user")
                expected = ["wezterm","start","--"] if platform=="darwin" else ["x-terminal-emulator","-e"]
                self.assertEqual(ssh, expected+["ssh","-p","2222","-l","user","2001:db8::2"])
                rdp = native_command("rdp","2001:db8::2",3390)
                self.assertEqual(rdp, ["sdl-freerdp3" if platform=="darwin" else "xfreerdp3","/v:[2001:db8::2]:3390"])
                self.assertEqual(native_command("vnc","2001:db8::2",5901),["vncviewer","[2001:db8::2]::5901"])
                with self.assertRaises(FileNotFoundError):
                    native_command("ru","192.0.2.1",5650)

    @patch("commander.native.find_client")
    def test_terminal_fallback_without_shell(self, find):
        def locate(names,*args):
            if names[0]=="xterm":
                return "/usr/local/bin/xterm"
            raise FileNotFoundError()
        find.side_effect=locate
        self.assertEqual(terminal_command(["ssh","-p","22","192.0.2.4"],"freebsd"),
                         ["/usr/local/bin/xterm","-e","ssh","-p","22","192.0.2.4"])

    @patch("commander.native.find_client",side_effect=FileNotFoundError())
    def test_missing_terminal(self, find):
        with self.assertRaises(FileNotFoundError):
            terminal_command(["ssh","192.0.2.4"],"darwin")
