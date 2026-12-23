"""Passive RU control-frame parser; observed framing only, no auth or replay."""
import base64,binascii,struct,xml.etree.ElementTree as ET
from dataclasses import dataclass,field
MAX_BODY=65536
@dataclass(frozen=True)
class ControlFrame:
    version:int
    code:int
    parameter:int | None
    opaque:bytes=field(repr=False)
    string_parameter:str | None=field(default=None,repr=False)
class ParseError(ValueError): pass
def parse_frame(raw):
    if len(raw)<8: raise ParseError("short header")
    length,reserved=struct.unpack_from("<II",raw)
    if reserved!=0 or not 0<length<=MAX_BODY or len(raw)!=length+8:
        raise ParseError("unsupported frame header")
    body=raw[8:]
    if b"<!DOCTYPE" in body.upper() or b"<!ENTITY" in body.upper():
        raise ParseError("DTD prohibited")
    try:
        root=ET.fromstring(body)
        if root.tag!="rman_message" or set(root.attrib)!={"version"}:
            raise ParseError("unexpected envelope")
        tags=[n.tag for n in root]
        if tags not in (["code","int_param","data"],["code","string_param","data"],["code","string_param"],["code","data"],["code"]):
            raise ParseError("unexpected fields")
        if any(len(n) or n.attrib for n in root):
            raise ParseError("unexpected nested fields")
        fields=[root.attrib["version"],root[0].text or ""]
        if tags==["code","int_param","data"]:fields.append(root[1].text or "")
        if not all(v.isascii() and v.isdecimal() and 0<len(v)<=10 for v in fields):
            raise ParseError("invalid numeric field")
        if tags==["code"]:
            return ControlFrame(int(fields[0]),int(fields[1]),None,b"")
        data=base64.b64decode(root[-1].text or "",validate=True) if tags[-1]=="data" else b""
        if tags in (["code","string_param","data"],["code","string_param"]):
            value=root[1].text or ""
            if len(value)>256 or not value.isprintable():raise ParseError("invalid string parameter")
            return ControlFrame(int(fields[0]),int(fields[1]),None,data,value)
        if tags==["code","data"]:
            return ControlFrame(int(fields[0]),int(fields[1]),None,data)
        return ControlFrame(*(int(v) for v in fields),data)
    except (ET.ParseError,ValueError,binascii.Error) as exc:
        raise ParseError("invalid control frame") from exc
class FrameReader:
    """Strict incremental decoder for isolated control stream, never session data."""
    def __init__(self):self.buf=bytearray()
    def feed(self,chunk):
        if len(chunk)>MAX_BODY+8 or len(self.buf)+len(chunk)>2*(MAX_BODY+8):
            raise ParseError("bounded buffer exceeded")
        self.buf.extend(chunk)
        frames=[]
        while len(self.buf)>=8:
            length,reserved=struct.unpack_from("<II",self.buf)
            if reserved or not 0<length<=MAX_BODY:raise ParseError("unsupported frame header")
            if len(self.buf)<length+8:break
            frames.append(parse_frame(bytes(self.buf[:length+8])))
            del self.buf[:length+8]
        return frames

