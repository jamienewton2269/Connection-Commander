import asyncio,hashlib,json,os,pathlib,ssl,struct,subprocess,tempfile
from relay import (serve,recv,send,close,encode,REGISTER,LOOKUP,REQUEST,ATTACH,READY,PAIR,DENIED,ATTACHED,OFFLINE,BUSY)

def cmd(*a):
    subprocess.run(["openssl",*a],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)

def make(d):
    cmd("req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=DisposableRelayCA","-keyout",str(d/"ca.key"),"-out",str(d/"ca.pem"),"-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,cRLSign")
    for n in ("server","host","viewer","otherhost","rogue"):
        cmd("req","-new","-newkey","rsa:2048","-nodes","-subj","/CN="+n,"-keyout",str(d/(n+".key")),"-out",str(d/(n+".csr")))
        ext=d/(n+".ext")
        ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage="+("serverAuth\nsubjectAltName=IP:127.0.0.1,IP:::1" if n=="server" else "clientAuth")+"\n")
        cmd("x509","-req","-days","1","-in",str(d/(n+".csr")),"-CA",str(d/"ca.pem"),"-CAkey",str(d/"ca.key"),"-CAcreateserial","-out",str(d/(n+".pem")),"-extfile",str(ext))
def fp(p):return hashlib.sha256(ssl.PEM_cert_to_DER_cert(p.read_text())).hexdigest()
async def run(d,address):
    target="123456789012";other="222222222222"
    acl={fp(d/"host.pem"):{"role":"host","ids":[target]},fp(d/"viewer.pem"):{"role":"viewer","ids":[target]},fp(d/"otherhost.pem"):{"role":"host","ids":[other]}}
    relay,server=await serve(acl,d/"server.pem",d/"server.key",d/"ca.pem",address)
    port=server.sockets[0].getsockname()[1];sockets=[]
    async def connect(role):
        ctx=ssl.create_default_context(cafile=str(d/"ca.pem"))
        if role:ctx.load_cert_chain(d/(role+".pem"),d/(role+".key"))
        r,w=await asyncio.open_connection(address,port,ssl=ctx,server_hostname=address)
        sockets.append(w);return r,w
    async def call(role,op,ident=target,opaque=b"",result=READY):
        r,w=await connect(role);await send(w,op,ident,opaque)
        f=await recv(r);assert f.code==result,(f,result)
        return r,w
    async def check(role,op,ident=target,opaque=b"",result=READY):
        _,w=await call(role,op,ident,opaque,result);await close(w)
    prefix=address+": "
    try:
        await check("viewer",LOOKUP,result=OFFLINE);print(prefix+"PASS offline lookup")
        hr,hw=await call("host",REGISTER);print(prefix+"PASS host registration")
        await check("host",REGISTER,result=BUSY);print(prefix+"PASS duplicate registration denied")
        await check("viewer",LOOKUP);print(prefix+"PASS authorized lookup")
        await check("rogue",REQUEST,result=DENIED);print(prefix+"PASS unapproved certificate denied")
        try:
            rr,ww=await connect(None)
            await send(ww,LOOKUP,target)
            assert not await asyncio.wait_for(rr.read(1),2),"unauthenticated application response"
        except (OSError,ssl.SSLError,asyncio.IncompleteReadError):pass
        print(prefix+"PASS missing certificate rejected")
        await check("viewer",REQUEST,other,result=DENIED)
        await check("viewer",REGISTER,result=DENIED);print(prefix+"PASS role and ID scoping")
        r,w=await connect("viewer")
        raw=encode(REQUEST,target).replace(b'version="1"',b'version="70900"')
        n=struct.pack("<II",len(raw)-8,0)
        w.write(n+raw[8:]);await w.drain()
        assert (await recv(r)).code==DENIED;await close(w);print(prefix+"PASS stock version fails closed")
        vr,vw=await connect("viewer");await send(vw,REQUEST,target)
        expired=await recv(hr);assert expired.code==PAIR
        assert (await recv(vr,timeout=12)).code==OFFLINE
        await close(vw)
        await check("host",ATTACH,target,expired.opaque,result=DENIED)
        print(prefix+"PASS expired pairing ticket rejected")
        vr,vw=await connect("viewer");await send(vw,REQUEST,target)
        notify=await recv(hr);assert notify.code==PAIR and notify.string_parameter==target and len(notify.opaque)==32
        await check("viewer",REQUEST,result=BUSY);print(prefix+"PASS concurrent request excluded")
        await check("otherhost",ATTACH,target,notify.opaque,result=DENIED)
        await check("host",ATTACH,target,b"X"*32,result=DENIED);print(prefix+"PASS pairing ticket role and authenticity enforced")
        dr,dw=await connect("host");await send(dw,ATTACH,target,notify.opaque)
        assert (await recv(dr)).code==ATTACHED and (await recv(vr)).code==ATTACHED
        await check("host",ATTACH,target,notify.opaque,result=DENIED);print(prefix+"PASS separate Host data connection, ticket replay denied")
        payload=os.urandom(524288)
        vw.write(payload);await vw.drain();assert await asyncio.wait_for(dr.readexactly(len(payload)),5)==payload
        dw.write(payload[::-1]);await dw.drain();assert await asyncio.wait_for(vr.readexactly(len(payload)),5)==payload[::-1]
        print(prefix+"PASS opaque 1 MiB bidirectional forwarding")
        await close(vw);await asyncio.wait_for(dr.read(),5);await close(dw)
        await asyncio.sleep(.05);assert not relay.active and not relay.pending and not relay.reserved and target in relay.hosts
        await close(hw);await asyncio.sleep(.05);assert target not in relay.hosts
        await check("viewer",LOOKUP,result=OFFLINE);print(prefix+"PASS session cleanup and offline detection")
        hr,hw=await call("host",REGISTER);await close(hw);await asyncio.sleep(.05)
        assert not relay.hosts and not relay.active and not relay.pending;print(prefix+"PASS re-registration")
    finally:
        for w in sockets:w.close()
        server.close();await server.wait_closed()
        await asyncio.sleep(.1)
with tempfile.TemporaryDirectory() as tmp:
    d=pathlib.Path(tmp);make(d)
    asyncio.run(run(d,"127.0.0.1"))
    asyncio.run(run(d,"::1"))
