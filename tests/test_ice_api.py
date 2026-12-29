import hashlib,json,tempfile,threading,unittest,urllib.request,urllib.error
from commander.directory_api import server
from commander.tunnel_scope import TunnelScope

class IceApiTests(unittest.TestCase):
    def test_http(self):
        with tempfile.TemporaryDirectory() as d:
            credentials={i:(o,hashlib.sha256(i.encode()).hexdigest()) for i,o in [("a","one"),("b","one"),("c","two")]}
            s=server(d+"/db",credentials,0)
            t=threading.Thread(target=s.serve_forever,daemon=True); t.start()
            def call(i,path,data,token=None):
                req=urllib.request.Request("http://127.0.0.1:"+str(s.server_port)+"/v1/ice/"+path,data=json.dumps(data).encode(),headers={"X-Device-ID":i,"Authorization":"Bearer "+(token or i),"Content-Type":"application/json"})
                try:
                    with urllib.request.urlopen(req,timeout=3) as r: return r.status,json.load(r)
                except urllib.error.HTTPError as e:
                    with e: return e.code,json.load(e)
            try:
                self.assertEqual(call("a","create",{"target":"b"},"wrong")[0],401)
                self.assertEqual(call("a","create",{"target":"c"})[0],403)
                status,result=call("a","create",{"target":"b"})
                self.assertEqual(status,200); k=result["session"]
                self.assertEqual(call("b","incoming",{})[1]["sessions"][0]["session"],k)
                self.assertEqual(call("c","poll",{"session":k})[0],403)
                self.assertEqual(call("a","publish",{"session":k,"kind":"done","value":None})[0],200)
                self.assertEqual(call("b","poll",{"session":k})[1]["messages"],[{"kind":"done","value":None}])
                self.assertEqual(call("a","publish",{"session":k,"kind":"data","value":"payload"})[0],400)
                self.assertEqual(call("a","publish",{"session":k,"kind":"probe_ready","value":None})[0],400)
                scope=TunnelScope("10.222.0.1","10.222.0.2",3389,"viewer")
                self.assertEqual(call("a","publish",{"session":k,"kind":"tunnel_scope","value":scope.message()})[0],200)
                self.assertEqual(call("b","publish",{"session":k,"kind":"tunnel_scope","value":dict(scope.reciprocal().message(),service_port=22)})[0],400)
                self.assertEqual(call("b","publish",{"session":k,"kind":"tunnel_scope","value":scope.reciprocal().message()})[0],200)
                self.assertEqual(call("a","poll",{"session":k})[1]["messages"],[{"kind":"tunnel_scope","value":scope.reciprocal().message()}])
            finally:
                s.shutdown(); s.server_close(); t.join()
