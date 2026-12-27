import hashlib
import unittest
from unittest.mock import patch
from commander.directory import open_directory,report,list_devices
from commander.presence import fetch_devices
from commander.direct_dashboard import row_model
from commander.direct_launch import connect_native
from commander.native import native_command,launch_native
import test_directory_api

class PresenceTests(unittest.TestCase):
    def test_pages_are_private_and_last_seen_preserved(self):
        db=open_directory(":memory:")
        try:
            for i in range(18):
                report(db,"g",f"pc{i:02d}",f"PC {i}",["192.168.1.2"],{"vnc":5900,"ru":5650},now=100+i)
            report(db,"else","other","PRIVATE",[],{"ssh":22},now=100)
            first=list_devices(db,"g",now=205)
            self.assertEqual(len(first["devices"]),16)
            self.assertEqual(first["devices"][0]["online"],False)
            self.assertEqual(first["devices"][0]["last_seen"],100)
            self.assertEqual(first["devices"][0]["services"],{"vnc":5900,"ru":5650})
            self.assertNotIn("addresses",first["devices"][0])
            rest=list_devices(db,"g",first["next"],now=205)
            self.assertEqual([x["identity"] for x in rest["devices"]],["pc16","pc17"])
            self.assertTrue(rest["devices"][0]["online"])
            self.assertIsNone(rest["next"])
        finally: db.close()
    def test_bad_cursor(self):
        db=open_directory(":memory:")
        try:
            with self.assertRaises(ValueError):list_devices(db,"g","bad cursor")
        finally:db.close()
    @patch("commander.presence.request")
    def test_list_and_row(self,req):
        a={"identity":"a","name":"PC A","online":False,"last_seen":100,"services":{"vnc":5900,"rdp":3389}}
        b=dict(a,identity="b",online=True)
        req.side_effect=[{"devices":[a],"next":"a"},{"devices":[b],"next":None}]
        self.assertEqual(fetch_devices("https://example.com","id","token"),[a,b])
        self.assertEqual(req.call_args_list[1].args[4],{"after":"a"})
        self.assertEqual(row_model(a)["icons"],[("rdp",False),("vnc",False)])
        self.assertEqual(row_model(b)["icons"],[("rdp",True),("vnc",True)])
        self.assertEqual(row_model(b,False)["state"],"Unknown")
        self.assertFalse(any(on for _,on in row_model(b,False)["icons"]))
    @patch("commander.presence.request")
    def test_bad_page_cursor(self,req):
        req.return_value={"devices":[],"next":"a"}
        with self.assertRaises(ValueError):fetch_devices("https://example.com","id","token")

class LiveApiPresenceTests(test_directory_api.ApiTests):
    def test_list_owner_auth(self):
        self.assertEqual(self.request("/v1/report",{"name":"PC","addresses":["192.168.1.2"],"services":{"vnc":5900}})[0],200)
        self.assertEqual(self.request("/v1/list",{},"b","b-token")[1]["devices"][0]["services"],{"vnc":5900})
        self.assertEqual(self.request("/v1/list",{},"c","c-token")[1]["devices"],[])
        self.assertEqual(self.request("/v1/list",{},token="bad")[0],401)
        self.assertEqual(self.request("/v1/list",{"after":"?"})[0],400)

class NativeTests(unittest.TestCase):
    @patch("commander.native.find_client",side_effect=lambda names,*args:names[0])
    @patch("commander.native.sys.platform","win32")
    def test_windows_commands(self,find):
        self.assertEqual(native_command("rdp","fd00::1",3390),["mstsc.exe","/v:[fd00::1]:3390"])
        self.assertEqual(native_command("ssh","10.0.0.2",22,"jamie"),["ssh.exe","-p","22","-l","jamie","10.0.0.2"])
        ru=native_command("ru","10.0.0.2",5650)
        self.assertEqual(ru[0:2],["rutview.exe","-create"])
        self.assertEqual(ru[3:],["-host:10.0.0.2","-port:5650","-fullcontrol"])
        self.assertNotEqual(ru[2],native_command("ru","10.0.0.3",5650)[2])
        self.assertEqual(native_command("vnc","10.0.0.2",5900),["vncviewer.exe","10.0.0.2::5900"])
        self.assertEqual(native_command("vnc","fd00::1",5900),["vncviewer.exe","[fd00::1]::5900"])
        with self.assertRaises(ValueError):native_command("ru","host;alert",5650)
    @patch("commander.native.launch_native")
    @patch("commander.direct_launch.resolve")
    def test_direct_only_native(self,resolve,launch):
        resolve.return_value={"reachable":True,"mode":"direct","address":"192.168.1.2","port":5650}
        launch.return_value.pid=12
        self.assertEqual(connect_native("https://example.com","a","token","b","ru")["pid"],12)
        launch.assert_called_once_with("ru","192.168.1.2",5650,None)
        launch.reset_mock()
        resolve.return_value={"reachable":False,"reason":"offline_or_unknown"}
        self.assertFalse(connect_native("https://example.com","a","token","b","ru")["reachable"])
        launch.assert_not_called()
        resolve.return_value={"reachable":True,"mode":"relay"}
        with self.assertRaises(RuntimeError):connect_native("https://example.com","a","token","b","vnc")
        launch.assert_not_called()
    @patch("commander.native.native_command",return_value=["local-viewer","direct"])
    @patch("commander.native.subprocess.Popen")
    def test_no_shell(self,popen,args):
        launch_native("ru","10.0.0.2",5650)
        popen.assert_called_once_with(["local-viewer","direct"],shell=False)
