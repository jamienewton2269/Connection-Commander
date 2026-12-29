import hashlib
import json
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from contextlib import closing
from pathlib import Path
from commander.directory import open_directory, report, lookup
from commander.directory_api import server
from commander.ha import BrokerPool, PresenceCluster, PATH
from commander.invitations import Enrollment

A="https://a.example"
B="https://b.example"
KEY="12"*32
TOKEN="test-only"
CREDS={"host":["group",hashlib.sha256(TOKEN.encode()).hexdigest()],"viewer":["group",hashlib.sha256(b"viewer").hexdigest()],"other":["other",hashlib.sha256(b"other").hexdigest()]}

class ClusterTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.a=PresenceCluster(str(Path(self.tmp.name)/"a.db"),CREDS,{"id":"a","peers":{"b":{"origin":B,"key":KEY}}})
        self.b=PresenceCluster(str(Path(self.tmp.name)/"b.db"),CREDS,{"id":"b","peers":{"a":{"origin":A,"key":KEY}}})

    def post(self, url, path, data, headers):
        req=urllib.request.Request(url+path,data=json.dumps(data).encode(),headers=headers,method="POST")
        with urllib.request.urlopen(req,timeout=2) as resp:
            return json.load(resp)

    def start(self, cluster):
        http=server(cluster.path,CREDS,0,cluster)
        t=threading.Thread(target=http.serve_forever,daemon=True)
        t.start()
        self.addCleanup(http.server_close)
        self.addCleanup(t.join,3)
        self.addCleanup(http.shutdown)
        return http,"http://127.0.0.1:"+str(http.server_port)

    def test_replication_and_actual_broker_outage(self):
        ha,ua=self.start(self.a)
        hb,ub=self.start(self.b)
        self.post(ua,"/v1/report",{"name":"Host","addresses":["10.1.2.3"],"services":{"ssh":22}},{"X-Device-ID":"host","Authorization":"Bearer "+TOKEN})
        self.b.sync_peer("a",lambda ident,after:self.post(ua,PATH,{"after":after},{"X-Cluster-ID":"b","Authorization":"Cluster "+self.b.proof(bytes.fromhex(KEY),"b","a")}))
        ha.shutdown()
        ha.server_close()
        pool=BrokerPool(A,[B])
        def transport(url,identity,token,path,data,timeout):
            return self.post(ua if url==A else ub,path,data,{"X-Device-ID":identity,"Authorization":"Bearer "+token})
        row=pool.call(transport,"viewer","viewer","/v1/lookup",{"identity":"host"},2)
        self.assertEqual(row["addresses"],["10.1.2.3"])
        self.assertEqual(pool.preferred,B)
        with self.assertRaises(urllib.error.HTTPError) as error:
            self.post(ub,"/v1/lookup",{"identity":"host"},{"X-Device-ID":"other","Authorization":"Bearer other"})
        self.assertEqual(error.exception.code,404)
        error.exception.close()
        with self.assertRaises(urllib.error.HTTPError) as denied:
            self.post(ub,PATH,{"after":""},{"X-Cluster-ID":"unknown","Authorization":"Cluster "+"0"*64})
        self.assertEqual(denied.exception.code,403)
        denied.exception.close()

    def test_expiry_and_old_replica_cannot_override(self):
        now=time.time()
        with closing(open_directory(self.a.path)) as db:
            report(db,"group","host","Host",["10.0.0.1"],{"ssh":22},now=now-20)
        page=self.a.page("",now)["records"]
        self.b.merge(page,now)
        with closing(open_directory(self.b.path)) as db:
            report(db,"group","host","New",["10.0.0.2"],{"ssh":22},now=now-10)
        self.b.merge(page,now)
        with closing(open_directory(self.b.path)) as db:
            self.assertEqual(lookup(db,"group","host",now)["addresses"],["10.0.0.2"])
            self.assertIsNone(lookup(db,"other","host",now))
            self.assertFalse(lookup(db,"group","host",now+81)["online"])
        self.b.merge(page,now+100)
        self.assertEqual(self.b.page("",now+100)["records"],[])

    def test_wrong_peer_policy_and_dynamic_membership(self):
        self.assertFalse(self.a.authorized("unknown","0"*64))
        self.assertFalse(self.a.authorized("b",self.b.proof(bytes.fromhex(KEY),"a","b")))
        changed=dict(CREDS,host=["group","56"*32])
        other=PresenceCluster(str(Path(self.tmp.name)/"c.db"),changed,{"id":"b","peers":{"a":{"origin":A,"key":KEY}}})
        self.assertFalse(self.a.authorized("b",other.proof(bytes.fromhex(KEY),"b","a")))
        with self.assertRaises(ValueError):
            PresenceCluster(self.a.path,changed,{"id":"a","peers":{"b":{"origin":B,"key":KEY}}})
        path=str(Path(self.tmp.name)/"d.db")
        Enrollment(path).issue("group","mobile")
        with self.assertRaises(ValueError):
            PresenceCluster(path,CREDS,{"id":"b","peers":{"a":{"origin":A,"key":KEY}}})

    def test_fail_closed_on_denial_and_fanout(self):
        pool=BrokerPool(A,[B])
        calls=[]
        def deny(url,*args):
            calls.append(url)
            raise urllib.error.HTTPError(url,401,"denied",{},None)
        with self.assertRaises(urllib.error.HTTPError):
            pool.call(deny,"viewer","viewer","/v1/list",{},2)
        self.assertEqual(calls,[A])
        def send(url,*args):
            if url==A: raise ConnectionError("down")
            return {"ok":True}
        self.assertEqual(pool.call(send,"host",TOKEN,"/v1/report",{},2)["brokers_available"],1)
        with self.assertRaises(ValueError):
            pool.call(send,"host",TOKEN,"/v1/ice/create",{},2)
