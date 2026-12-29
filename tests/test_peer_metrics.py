import socket
import threading
import time
import unittest
from commander.peer_metrics import (COUNT,DATAGRAM,PAYLOAD,UP,HELLO,encode,decode,delivery,echo_stats,host,viewer)

class PeerMetricsTests(unittest.TestCase):
    def test_framing(self):
        nonce=b'x'*16
        self.assertEqual(len(encode(nonce,UP,COUNT-1,PAYLOAD)),DATAGRAM)
        self.assertEqual(decode(encode(nonce,HELLO)),(nonce,HELLO,0,b''))
        self.assertIsNone(decode(encode(nonce,UP,COUNT,PAYLOAD)))
        self.assertIsNone(decode(encode(nonce,HELLO,payload=b'x')))
        self.assertIsNone(decode(b'a'*1001))
    def test_statistics(self):
        data=delivery(64,1)
        self.assertEqual(data["loss_percent"],50)
        self.assertEqual(data["delivered_mbps"],round(data["offered_mbps"]/2,3))
        result=echo_stats([1,3,None,5,6])
        self.assertEqual(result["round_trip_loss_percent"],20)
        self.assertEqual(result["rtt_variation_ms"],1.5)
    def test_real_scoped_protocol_loopback(self):
        # Actual UDP data, but no encrypted-tunnel claim in this unit fixture.
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as a,socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as b:
            a.bind(("127.0.0.1",0));b.bind(("127.0.0.1",0))
            deadline=time.monotonic()+8
            output=[]
            def worker():
                try:output.append(host(b,"127.0.0.1",deadline,lambda:False))
                except Exception as e:output.append(e)
            thread=threading.Thread(target=worker,daemon=True);thread.start()
            result=viewer(a,b.getsockname(),deadline,lambda:False)
            thread.join(3)
            self.assertFalse(thread.is_alive())
            self.assertEqual(result["upload"]["received"],COUNT)
            self.assertEqual(result["download"]["received"],COUNT)
            self.assertEqual(result["echo"]["received"],8)
            self.assertTrue(output[0]["host_confirmed"])
    def test_cancel(self):
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
            with self.assertRaises(InterruptedError):
                viewer(sock,("127.0.0.1",9),time.monotonic()+2,lambda:True)
