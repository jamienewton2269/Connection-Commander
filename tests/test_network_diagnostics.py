import unittest
from commander.network_diagnostics import diagnose_service, summarize

class NetworkDiagnosticTests(unittest.TestCase):
    def record(self,*args,**kwargs):
        return {"identity":"b","online":True,"addresses":["10.1.2.3","192.0.2.1"],"services":{"rdp":3389}}
    def test_selected_path_samples_and_statistics(self):
        calls=[]
        def connector(addresses,port,timeout):
            calls.append((addresses,port,timeout))
            if len(calls)==3:return {"reachable":False}
            return {"reachable":True,"tcp_connect_ms":float(len(calls))}
        result=diagnose_service("https://example.test","a","test","b","rdp",
            ["10.1.2.0/24"],requester=self.record,connector=connector)
        self.assertEqual(len(calls),5)
        self.assertTrue(all(c==(["10.1.2.3"],3389,2) for c in calls))
        self.assertEqual(result["summary"],{"attempted":5,"succeeded":4,"success_percent":80.0,
            "min_ms":1.0,"median_ms":3.0,"max_ms":5.0,"spread_ms":4.0})
        self.assertEqual(result["family"],"IPv4")
    def test_unreachable_bounded(self):
        calls=[]
        def record(*a,**k):
            return {"identity":"b","online":True,"addresses":["10.1.2."+str(i) for i in range(3,12)],"services":{"ssh":22}}
        def connector(addresses,port,timeout):
            calls.append(addresses);return {"reachable":False}
        r=diagnose_service("https://example.test","a","test","b","ssh",["10.1.2.0/24"],
            requester=record,connector=connector)
        self.assertEqual(r["reason"],"no_direct_route");self.assertEqual(len(calls),4)
        self.assertNotIn("summary",r)
    def test_cancel_and_scope(self):
        with self.assertRaises(InterruptedError):
            diagnose_service("https://example.test","a","test","b","rdp",cancel=lambda:True)
        for target,service in (("a","rdp"),("b","other")):
            with self.assertRaises(ValueError):diagnose_service("https://example.test","a","test",target,service)
    def test_offline_and_unknown_service(self):
        def forbidden(*a,**k):self.fail("Unexpected probe")
        for record,reason in (({"identity":"b","online":False},"offline_or_unknown"),
                              ({"identity":"b","online":True,"services":{}},"service_unavailable")):
            r=diagnose_service("https://example.test","a","test","b","rdp",
                requester=lambda *a,**k:record,connector=forbidden)
            self.assertEqual(r["reason"],reason)
    def test_no_measurements(self):
        self.assertEqual(summarize([{"reachable":False}])["success_percent"],0)
        self.assertIsNone(summarize([{"reachable":False}])["median_ms"])
