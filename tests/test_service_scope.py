import socket
import time
import unittest
from unittest.mock import Mock,patch
from commander.service_scope import authorize_service,open_viewer,scoped_probe
from commander.service_session import wait_for_service
from commander.tunnel_scope import TunnelScope

S=TunnelScope("10.222.0.1","10.222.0.2",3389,"viewer")
C={"server":"https://example.invalid","identity":"a","token":"a","services":{"rdp":3389}}
R={"identity":"b","online":True,"services":{"rdp":3389}}

class ServiceTests(unittest.TestCase):
    def test_authorize_both_roles(self):
        tr=Mock(return_value=R)
        self.assertEqual(authorize_service(C,"b",S,"rdp",tr),S)
        self.assertEqual(authorize_service(C,"b",S.reciprocal(),"rdp",tr),S.reciprocal())
        for record in (dict(R,online=False),dict(R,identity="c"),dict(R,services={"rdp":22})):
            with self.assertRaises(PermissionError):
                authorize_service(C,"b",S,"rdp",Mock(return_value=record))
        with self.assertRaises(PermissionError):
            authorize_service(dict(C,services={}),"b",S.reciprocal(),"rdp",tr)
        with self.assertRaises(ValueError):
            authorize_service(C,"a",S,"rdp",tr)

    def test_viewer_requires_normal_user_and_bound_connected_route(self):
        tr=Mock(return_value=R); launch=Mock(); probe=Mock(return_value=True)
        with self.assertRaises(PermissionError):
            open_viewer(C,"b",S,"rdp",transport=tr,probe=probe,launch=launch,is_elevated=lambda:True)
        launch.assert_not_called()
        probe.return_value=False
        with self.assertRaises(RuntimeError):
            open_viewer(C,"b",S,"rdp",transport=tr,probe=probe,launch=launch,is_elevated=lambda:False)
        launch.assert_not_called()
        probe.return_value=True
        open_viewer(C,"b",S,"rdp",transport=tr,probe=probe,launch=launch,is_elevated=lambda:False)
        launch.assert_called_once_with("rdp",S.peer,3389,None,None)
        with patch("commander.service_scope.socket.create_connection") as c:
            self.assertTrue(scoped_probe(S))
            c.assert_called_once_with((S.peer,3389),timeout=2,source_address=(S.local,0))

    def test_probe_wait_pumps_transport_and_fails_closed(self):
        lease=Mock()
        lease.pump.side_effect=lambda interval:time.sleep(.005)
        probe=Mock(return_value=True)
        wait_for_service(lease,S,timeout=.2,probe=probe)
        lease.pump.assert_called()
        with self.assertRaises(TimeoutError):
            wait_for_service(lease,S,timeout=.04,probe=Mock(side_effect=OSError))
