import base64
import queue
import unittest
from unittest.mock import Mock
from commander.tunnel_scope import TunnelScope
from commander.ice_signalling import Signalling
from commander.ice_session import negotiate
from commander.tunnel import TunnelLease

A = base64.b64encode(b"a"*32).decode()
B = base64.b64encode(b"b"*32).decode()
S = TunnelScope("10.222.0.1","10.222.0.2",3389,"viewer")

class ScopeContractTests(unittest.TestCase):
    def test_version_and_schema(self):
        self.assertEqual(TunnelScope.from_message(S.message()),S)
        self.assertEqual(S.reciprocal().reciprocal(),S)
        for bad in (dict(S.message(), version=True), dict(S.message(), version=2),
                    dict(S.message(), local=123), dict(S.message(), service_port=True),
                    dict(S.message(), data="unexpected"), {"role":"viewer"}):
            with self.assertRaises(ValueError):
                TunnelScope.from_message(bad)
    def test_matched_immutable_scope(self):
        s=Signalling()
        k=s.create("o","a","b",lambda *_:True)
        s.publish("o","a",k,"tunnel_scope",S.message())
        s.publish("o","a",k,"tunnel_scope",S.message())
        m=s.poll("o","b",k)
        self.assertEqual(m,[{"kind":"tunnel_scope","value":S.message()}])
        m[0]["value"]["service_port"]=5
        self.assertEqual(s.poll("o","b",k)[0]["value"],S.message())
        for bad in (dict(S.reciprocal().message(), service_port=22),
                    dict(S.reciprocal().message(), protocol="udp"),
                    S.message(),dict(S.reciprocal().message(),peer="10.222.0.3")):
            with self.assertRaises(ValueError):
                s.publish("o","b",k,"tunnel_scope",bad)
        s.publish("o","b",k,"tunnel_scope",S.reciprocal().message())
        with self.assertRaises(ValueError):
            s.publish("o","a",k,"tunnel_scope",dict(S.message(),service_port=22))
        with self.assertRaises(PermissionError):
            s.poll("other","a",k)

    def fixture(self, remote_scope):
        agent=Mock()
        agent.overflow=False
        agent.events=queue.Queue()
        agent.events.put(("done",None))
        agent.description.return_value="a=ice-ufrag:test"
        agent.lib.juice_get_state.return_value=4
        agent.path.return_value={"mode":"direct_udp"}
        messages=[{"kind":"wireguard_key","value":B},{"kind":"done","value":None}]
        if remote_scope is not None:
            messages.append({"kind":"tunnel_scope","value":remote_scope})
        def transport(server,identity,token,path,data,timeout=3):
            if path.endswith("/poll"):
                return {"messages":messages[data["offset"]:]}
            return {"ok":True}
        return agent,transport
    def test_matching_peer_required(self):
        config={"server":"test","identity":"a","token":"a"}
        agent,transport=self.fixture(S.reciprocal().message())
        path=negotiate(agent,config,"s",transport=transport,
                       wireguard_public_key=A,tunnel_scope=S)
        self.assertEqual(path["peer_wireguard_key"],B)
        for bad in (dict(S.reciprocal().message(),service_port=22),None):
            agent,transport=self.fixture(bad)
            backend=Mock()
            backend.prepare.return_value=A
            with self.assertRaises((TimeoutError,ValueError)):
                TunnelLease(backend,agent,S).start(config,"s",timeout=.03,transport=transport)
            backend.activate.assert_not_called()
            backend.close.assert_called_once()
