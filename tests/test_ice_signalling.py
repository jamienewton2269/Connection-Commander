import unittest
from commander.ice_signalling import Signalling

class SignallingTests(unittest.TestCase):
    def setUp(self):
        self.now=0
        self.s=Signalling(lambda:self.now)
        self.key=self.s.create("owner","a","b",lambda o,t:t=="b")
    def test_exchange(self):
        self.s.publish("owner","a",self.key,"description","a=ice-ufrag:test\na=ice-pwd:test")
        self.s.publish("owner","a",self.key,"done",None)
        self.assertEqual(len(self.s.poll("owner","b",self.key)),2)
        self.assertEqual(self.s.poll("owner","a",self.key),[])
        self.assertEqual(self.s.poll("owner","b",self.key,1),[{"kind":"done","value":None}])
        self.assertEqual(self.s.incoming("owner","b"),[{"session":self.key,"peer":"a"}])
    def test_isolation(self):
        for owner,device in [("other","a"),("owner","c")]:
            with self.assertRaises(PermissionError): self.s.poll(owner,device,self.key)
        with self.assertRaises(PermissionError): self.s.create("owner","a","c",lambda o,t:False)
    def test_expiry(self):
        self.now=90
        with self.assertRaises(PermissionError): self.s.poll("owner","b",self.key)
        self.assertEqual(self.s.incoming("owner","b"),[])
    def test_reject(self):
        for kind,value in [("data","payload"),("candidate","a=candidate:1 1 UDP 123 192.168.1.2 5000 typ relay"),("description","a=candidate:1 1 UDP 123 192.168.1.2 5000 typ relay")]:
            with self.assertRaises(ValueError): self.s.publish("owner","a",self.key,kind,value)
    def test_capacity(self):
        for i in range(40): self.s.publish("owner","a",self.key,"done",None)
        with self.assertRaises(RuntimeError): self.s.publish("owner","a",self.key,"done",None)

    def test_probe_readiness(self):
        def publish(device,kind,value=None):
            self.s.publish("owner",device,self.key,kind,value)
        with self.assertRaises(ValueError): publish("a","probe_ready")
        with self.assertRaises(ValueError): publish("a","probe_ready","payload")
        for device in ("a","b"):
            publish(device,"description","a=ice-ufrag:test\na=ice-pwd:test")
            publish(device,"candidate","a=candidate:1 1 UDP 123 192.168.1.2 5000 typ host")
            publish(device,"done")
        publish("a","probe_ready")
        publish("a","probe_ready")
        publish("b","probe_ready")
        self.assertEqual(self.s.poll("owner","b",self.key,3),[{"kind":"probe_ready","value":None}])
        with self.assertRaises(ValueError):
            publish("a","tunnel_scope",{"version":1,"local":"10.222.0.1","peer":"10.222.0.2","service_port":22,"role":"viewer","protocol":"tcp"})
        with self.assertRaises(ValueError): publish("a","done")
        with self.assertRaises(PermissionError): publish("c","probe_ready")
