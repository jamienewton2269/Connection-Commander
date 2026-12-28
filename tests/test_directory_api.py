import unittest,tempfile,threading,hashlib,json,http.client
from pathlib import Path
from commander.directory_api import server

class ApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        digest=lambda x:hashlib.sha256(x.encode()).hexdigest()
        self.s=server(Path(self.tmp.name)/"db",{"a":("group",digest("a-token")),"b":("group",digest("b-token")),"c":("other",digest("c-token"))},0)
        self.t=threading.Thread(target=self.s.serve_forever,daemon=True)
        self.t.start()
    def tearDown(self):
        self.s.shutdown();self.s.server_close();self.t.join();self.tmp.cleanup()
    def request(self,path,data,device="a",token="a-token"):
        c=http.client.HTTPConnection("127.0.0.1",self.s.server_port,timeout=3)
        try:
            c.request("POST",path,json.dumps(data),{"X-Device-ID":device,"Authorization":"Bearer "+token})
            r=c.getresponse()
            return r.status,json.loads(r.read())
        finally:c.close()
    def test_report_lookup(self):
        self.assertEqual(self.request("/v1/report",{"name":"PC","addresses":["192.168.1.2"],"services":{"ru":5650}})[0],200)
        self.assertEqual(self.request("/v1/lookup",{"identity":"a"},"b","b-token")[1]["addresses"],["192.168.1.2"])
        self.assertEqual(self.request("/v1/lookup",{"identity":"a"},"c","c-token")[0],404)
    def test_auth(self):
        self.assertEqual(self.request("/v1/lookup",{"identity":"a"},token="wrong")[0],401)
    def test_bad_request(self):
        self.assertEqual(self.request("/v1/report",{})[0],400)

    def test_auth_rejection_drains_bounded_body(self):
        # Windows may reset a connection when the server closes with unread
        # POST data. Verify actual HTTP rejection survives a nontrivial body.
        for _ in range(8):
            status,result=self.request('/v1/lookup',{'identity':'a','padding':'x'*8192},token='wrong')
            self.assertEqual(status,401)
            self.assertEqual(result,{'error':'unauthorized'})
        self.assertEqual(self.request('/unknown',{'padding':'x'*8192})[0],404)
