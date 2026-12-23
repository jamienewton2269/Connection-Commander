"""Independent laboratory relay: mTLS, explicit enrollment, no RU license emulation.

Uses the observed XML envelope shape with deliberately distinct LAB opcodes/version.
Stock RU protocol version messages are rejected. No vendor authentication or
licence data is interpreted, generated, stored or replayed.
"""
import argparse, asyncio, base64, hashlib, json, re, secrets, ssl, struct, xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from ru_framing import parse_frame, ParseError, MAX_BODY

LAB_VERSION=1
REGISTER, LOOKUP, REQUEST, ATTACH = 101,102,103,104
READY, PAIR, DENIED, ATTACHED, OFFLINE, BUSY = 201,202,203,204,205,206
ID=re.compile(r"^[0-9]{12}$")
TICKET_TTL=8
MAX_HOSTS=50
MAX_PENDING=2
MAX_CONNECTIONS=80
def encode(code,ident=None,opaque=b""):
    r=ET.Element("rman_message",version=str(LAB_VERSION))
    ET.SubElement(r,"code").text=str(code)
    if ident is not None: ET.SubElement(r,"string_param").text=ident
    if opaque or ident is not None: ET.SubElement(r,"data").text=base64.b64encode(opaque).decode()
    b=ET.tostring(r,encoding="UTF-8")
    return struct.pack("<II",len(b),0)+b
async def recv(r,timeout=5):
    async def one():
        h=await r.readexactly(8)
        n,zero=struct.unpack("<II",h)
        if zero or not 0<n<=MAX_BODY:raise ParseError("invalid header")
        return parse_frame(h+await r.readexactly(n))
    return await asyncio.wait_for(one(),timeout)
async def send(w,code,ident=None,opaque=b""):
    w.write(encode(code,ident,opaque)); await asyncio.wait_for(w.drain(),5)
async def close(w):
    w.close()
    try:await asyncio.wait_for(w.wait_closed(),2)
    except (OSError,TimeoutError,ssl.SSLError):pass

@dataclass
class Host:
    owner:str
    writer:object
@dataclass
class Pair:
    ident:str
    owner:str
    ticket:bytes
    attachment:asyncio.Future
    ended:asyncio.Future
class Relay:
    def __init__(self,acl):
        self.acl=acl;self.hosts={};self.pending={};self.active=set();self.reserved=set();self.connections=0
    async def pipe(self,r,w):
        while True:
            b=await r.read(65536)
            if not b:return
            w.write(b);await asyncio.wait_for(w.drain(),15)
    async def forward(self,ar,aw,br,bw):
        tasks=[asyncio.create_task(self.pipe(ar,bw)),asyncio.create_task(self.pipe(br,aw))]
        try:await asyncio.wait(tasks,return_when=asyncio.FIRST_COMPLETED)
        finally:
            for t in tasks:t.cancel()
            await asyncio.gather(*tasks,return_exceptions=True)
    async def client(self,r,w):
        self.connections+=1
        registered=None;pair=None;ticket=None;claimed=None
        try:
            if self.connections>MAX_CONNECTIONS:return
            tls=w.get_extra_info("ssl_object")
            der=tls.getpeercert(binary_form=True) if tls else None
            fingerprint=hashlib.sha256(der).hexdigest() if der else None
            principal=self.acl.get(fingerprint)
            if not principal:await send(w,DENIED);return
            frame=await recv(r)
            ident=frame.string_parameter
            if (frame.version!=LAB_VERSION or frame.parameter is not None or
                not isinstance(ident,str) or not ID.fullmatch(ident) or ident not in principal["ids"]):
                await send(w,DENIED);return
            role=principal["role"]
            if frame.code==REGISTER and role=="host" and not frame.opaque:
                if ident in self.hosts or len(self.hosts)>=MAX_HOSTS:await send(w,BUSY);return
                registered=Host(fingerprint,w);self.hosts[ident]=registered
                await send(w,READY)
                # Registration channel remains open, no data-plane bytes.
                await r.read(1)
            elif frame.code==LOOKUP and role=="viewer" and not frame.opaque:
                await send(w,READY if ident in self.hosts else OFFLINE)
            elif frame.code==REQUEST and role=="viewer" and not frame.opaque:
                host=self.hosts.get(ident)
                if not host:await send(w,OFFLINE);return
                if ident in self.reserved or len(self.reserved)>=MAX_PENDING:await send(w,BUSY);return
                self.reserved.add(ident)
                loop=asyncio.get_running_loop()
                ticket=secrets.token_bytes(32)
                pair=Pair(ident,host.owner,ticket,loop.create_future(),loop.create_future())
                self.pending[ticket]=pair
                await send(host.writer,PAIR,ident,ticket)
                try:
                    hr,hw=await asyncio.wait_for(asyncio.shield(pair.attachment),TICKET_TTL)
                except TimeoutError:await send(w,OFFLINE);return
                if self.hosts.get(ident) is not host:return
                self.active.add(ident)
                await send(w,ATTACHED);await send(hw,ATTACHED)
                await self.forward(r,w,hr,hw)
            elif frame.code==ATTACH and role=="host" and len(frame.opaque)==32:
                candidate=self.pending.get(frame.opaque)
                if (not candidate or candidate.ident!=ident or candidate.owner!=fingerprint or
                    candidate.attachment.done() or ident not in self.hosts or self.hosts[ident].owner!=fingerprint):
                    await send(w,DENIED);return
                claimed=candidate
                self.pending.pop(frame.opaque,None)
                candidate.attachment.set_result((r,w))
                await candidate.ended
            else:await send(w,DENIED)
        except (ValueError,asyncio.IncompleteReadError,ConnectionError,TimeoutError,ssl.SSLError):
            pass
        finally:
            if registered:
                if self.hosts.get(ident) is registered:self.hosts.pop(ident,None)
                for token,p in list(self.pending.items()):
                    if p.ident==ident and p.owner==fingerprint:
                        self.pending.pop(token,None)
                        p.attachment.cancel()
            if pair:
                self.pending.pop(ticket,None);self.active.discard(pair.ident);self.reserved.discard(pair.ident)
                if not pair.ended.done():pair.ended.set_result(None)
                if not pair.attachment.done():pair.attachment.cancel()
            await close(w);self.connections-=1
async def serve(acl,cert,key,ca,address="127.0.0.1",port=0):
    if address not in ("127.0.0.1","::1"):raise ValueError("laboratory release is loopback-only")
    for fp,p in acl.items():
        if not re.fullmatch(r"[0-9a-f]{64}",fp) or set(p)!={"role","ids"} or p["role"] not in ("host","viewer") or not p["ids"] or not all(ID.fullmatch(x) for x in p["ids"]):raise ValueError("invalid enrollment")
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert,key);ctx.load_verify_locations(ca);ctx.verify_mode=ssl.CERT_REQUIRED
    relay=Relay(acl)
    server=await asyncio.start_server(relay.client,address,port,ssl=ctx,ssl_handshake_timeout=5,limit=MAX_BODY+8,backlog=32)
    return relay,server
async def main(args):
    _,server=await serve(json.loads(Path(args.acl).read_text()),args.cert,args.key,args.ca,args.address,args.port)
    async with server:
        print("Native lab relay listening:",server.sockets[0].getsockname(),flush=True)
        await server.serve_forever()
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for attr in ["acl","cert","key","ca"]:p.add_argument("--"+attr,required=True)
    p.add_argument("--address",default="127.0.0.1");p.add_argument("--port",type=int,default=15656)
    asyncio.run(main(p.parse_args()))
