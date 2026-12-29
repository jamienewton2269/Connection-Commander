import hashlib,json,sys,tempfile,threading,urllib.request,queue,time
from concurrent.futures import ThreadPoolExecutor
from commander.directory_api import server
from commander.ice_agent import Agent
from commander.ice_session import negotiate

with tempfile.TemporaryDirectory() as d:
    s=server(d+"/db",{i:("test",hashlib.sha256(i.encode()).hexdigest()) for i in ("a","b")},0)
    t=threading.Thread(target=s.serve_forever,daemon=True); t.start()
    def transport(origin,identity,token,path,data,timeout=3):
        req=urllib.request.Request(origin+path,data=json.dumps(data).encode(),headers={"X-Device-ID":identity,"Authorization":"Bearer "+token,"Content-Type":"application/json"})
        with urllib.request.urlopen(req,timeout=timeout) as r: return json.load(r)
    origin="http://127.0.0.1:"+str(s.server_port)
    configs=[{"server":origin,"identity":i,"token":i} for i in ("a","b")]
    try:
        key=transport(origin,"a","a","/v1/ice/create",{"target":"b"})["session"]
        assert transport(origin,"b","b","/v1/ice/incoming",{})["sessions"][0]["session"]==key
        with Agent(sys.argv[1],sys.argv[2]) as a, Agent(sys.argv[1],sys.argv[2]) as b:
            with ThreadPoolExecutor(2) as pool:
                futures=[pool.submit(negotiate,x,c,key,transport=transport,probe_only=True) for x,c in zip((a,b),configs)]
                for f in futures: assert f.result()["mode"]=="direct_udp"
            a.send(b"alpha"); b.send(b"beta")
            for x,expected in ((a,b"beta"),(b,b"alpha")):
                deadline=time.monotonic()+3
                while time.monotonic()<deadline:
                    kind,value=x.events.get(timeout=3)
                    if kind=="data":
                        assert value==expected; break
                else: raise RuntimeError("Missing payload")
        print("PASS: authenticated HTTP signalling, both-ready barrier and direct UDP exchange")
    finally:
        s.shutdown(); s.server_close(); t.join()
