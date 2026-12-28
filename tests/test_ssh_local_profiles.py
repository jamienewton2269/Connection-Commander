import tempfile,unittest,json
from pathlib import Path
from unittest.mock import patch
from commander.ssh_profiles import load_aliases,validate_alias
from commander.native import native_command
from commander.direct_launch import connect_native

class SshLocalProfileTests(unittest.TestCase):
    def test_local_map(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"agent.json"
            self.assertEqual(load_aliases(path),{})
            path.with_name("ssh-aliases.json").write_text(json.dumps({"phone":"jns-phone"}))
            self.assertEqual(load_aliases(path),{"phone":"jns-phone"})
            path.with_name("ssh-aliases.json").write_text(json.dumps({"phone":"-oProxyCommand"}))
            with self.assertRaises(ValueError):load_aliases(path)
    @patch("commander.native.find_client",return_value="ssh.exe")
    @patch("commander.native.sys.platform","win32")
    def test_alias_preserves_fresh_endpoint_and_rejects_proxy(self,find):
        cmd=native_command("ssh","10.2.3.4",8022,"wrong-global-name",ssh_alias="jns-phone")
        self.assertEqual(cmd,["ssh.exe","-p","8022","-o","HostName=10.2.3.4","-o","ProxyCommand=none","-o","ProxyJump=none","-o","StrictHostKeyChecking=yes","jns-phone"])
        self.assertIn("HostName=10.2.3.5",native_command("ssh","10.2.3.5",8022,ssh_alias="jns-phone"))
        with self.assertRaises(ValueError):native_command("ssh","10.2.3.4",8022,ssh_alias="-oProxyCommand")
    @patch("commander.native.launch_native")
    @patch("commander.direct_launch.resolve")
    def test_alias_launch_only_after_direct_probe(self,resolve,launch):
        resolve.return_value={"reachable":True,"mode":"direct","address":"10.2.3.4","port":8022}
        launch.return_value.pid=123
        connect_native("https://example.com","x","token","phone","ssh",ssh_alias="jns-phone")
        launch.assert_called_once_with("ssh","10.2.3.4",8022,None,"jns-phone")
        launch.reset_mock()
        resolve.return_value={"reachable":False}
        connect_native("https://example.com","x","token","phone","ssh",ssh_alias="jns-phone")
        launch.assert_not_called()
