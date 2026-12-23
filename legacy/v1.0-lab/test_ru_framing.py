import struct,unittest
from ru_framing import parse_frame,FrameReader,ParseError,MAX_BODY
def frame(data=b"ZGVtbw=="):
    body=b'<rman_message version="70840"><code>1</code><int_param>1</int_param><data>'+data+b'</data></rman_message>'
    return struct.pack("<II",len(body),0)+body
class Tests(unittest.TestCase):
    def test_parse(self):
        f=parse_frame(frame());self.assertEqual((f.version,f.code,f.parameter,f.opaque),(70840,1,1,b"demo"))
        self.assertNotIn("demo",repr(f))
    def test_fragmentation(self):
        r=FrameReader();b=frame()
        self.assertEqual(r.feed(b[:3]),[]);self.assertEqual(r.feed(b[3:8]),[])
        self.assertEqual(r.feed(b[8:])[0].opaque,b"demo")
    def test_coalesced(self):self.assertEqual(len(FrameReader().feed(frame()+frame())),2)
    def test_code_only_server_reply(self):
        body=b'<rman_message version="70900"><code>3</code></rman_message>'
        f=parse_frame(struct.pack("<II",len(body),0)+body)
        self.assertEqual((f.version,f.code,f.parameter,f.opaque),(70900,3,None,b""))
    def test_string_param(self):
        body=b'<rman_message version="70900"><code>1</code><string_param>123456789012</string_param><data>ZGVtbw==</data></rman_message>'
        f=parse_frame(struct.pack("<II",len(body),0)+body)
        self.assertEqual((f.version,f.code,f.parameter,f.string_parameter,f.opaque),(70900,1,None,"123456789012",b"demo"))
        self.assertNotIn("123456789012",repr(f))
    def test_string_only_server_message(self):
        body=b'<rman_message version="70900"><code>12</code><string_param>123456789012</string_param></rman_message>'
        f=parse_frame(struct.pack("<II",len(body),0)+body)
        self.assertEqual((f.version,f.code,f.parameter,f.string_parameter,f.opaque),(70900,12,None,"123456789012",b""))
    def test_data_only(self):
        body=b'<rman_message version="70900"><code>1</code><data>ZGVtbw==</data></rman_message>'
        f=parse_frame(struct.pack("<II",len(body),0)+body)
        self.assertEqual((f.code,f.parameter,f.opaque),(1,None,b"demo"))
    def test_invalid(self):
        for b in [b"",frame()[:-1],struct.pack("<II",MAX_BODY+1,0),frame(b"INVALID!!!"),frame().replace(b"<code>1",b"<code>x")]:
            with self.assertRaises(ParseError):parse_frame(b)
    def test_dtd(self):
        raw=b'<!DOCTYPE rman_message [<!ENTITY e "test">]><rman_message version="70840"><code>1</code><int_param>1</int_param><data>&e;</data></rman_message>'
        with self.assertRaises(ParseError):parse_frame(struct.pack("<II",len(raw),0)+raw)
if __name__=="__main__":unittest.main(verbosity=2)

