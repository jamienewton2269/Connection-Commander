"""Run in a fresh unprivileged network namespace with only loopback enabled."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from tools.dna_recovery import build, restore

def cli(root,*args):
    return [sys.executable,"-I",str(root/"dna/ConnectionCommander.pyz"),*args,"--config",str(root/"private/server.json")]

def post(port,path,data,headers=None):
    req=urllib.request.Request("http://127.0.0.1:"+str(port)+path,data=json.dumps(data).encode(),headers=headers or {},method="POST")
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req,timeout=2) as response:
        return json.load(response)

def accept(root,identity):
    config=root/"private/server.json"
    data=json.loads(config.read_text())
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        port=sock.getsockname()[1]
    data["port"]=port
    config.write_text(json.dumps(data))
    code=subprocess.check_output(cli(root,"invite","--identity",identity,"--group","test"),text=True).strip()
    proc=subprocess.Popen(cli(root,"serve"),stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
    try:
        deadline=time.monotonic()+8
        while True:
            try:
                with socket.create_connection(("127.0.0.1",port),timeout=.2):break
            except OSError:
                if proc.poll() is not None or time.monotonic()>deadline:
                    raise RuntimeError("Recovered server did not start")
                time.sleep(.1)
        credentials=post(port,"/v1/enroll",{"invitation":code})
        assert credentials["identity"]==identity
        headers={"X-Device-ID":identity,"Authorization":"Bearer "+credentials["token"]}
        assert post(port,"/v1/report",{"name":identity,"addresses":["10.101.0.2"],"services":{"ssh":22}},headers)["ok"]
        assert post(port,"/v1/lookup",{"identity":identity},headers)["online"]
        return credentials
    finally:
        proc.terminate()
        try: proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill();proc.communicate()

def main():
    parent=os.environ.get("COMMANDER_LAB_PARENT_NETNS")
    if not parent or os.readlink("/proc/self/ns/net")==parent or os.getuid()!=0:
        raise RuntimeError("Use a fresh mapped network namespace")
    with open("/proc/self/uid_map") as f: mapping=f.read().split()
    if mapping[0]!="0" or mapping[1]=="0" or mapping[2]!="1":
        raise RuntimeError("Run using an unprivileged user namespace")
    if {name for _,name in socket.if_nameindex()}!={"lo"}:
        raise RuntimeError("Offline namespace must contain only loopback")
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        key=root/"sign.pem";pub=root/"verify.pem"
        subprocess.run(["openssl","genpkey","-algorithm","Ed25519","-out",str(key)],check=True)
        subprocess.run(["openssl","pkey","-in",str(key),"-pubout","-out",str(pub)],check=True)
        seed=build(root/"seed",key,"offline-lab")
        key.unlink()
        second=restore(seed,root/"second",pub,"offline-lab")
        second_credential=accept(second,"second-device")
        # Restore from the second server's retained seed, not the original checkout.
        shutil_seed=second/"dna"
        subprocess.run([sys.executable,"-I",str(shutil_seed/"recover.py"),"restore",str(shutil_seed),str(root/"third"),"--trust-key",str(pub),"--release","offline-lab"],check=True)
        third=root/"third"
        assert not (third/"private/directory.sqlite").exists()
        third_credential=accept(third,"third-device")
        assert second_credential["token"]!=third_credential["token"]
        print("PASS: two successive recovered standalone servers enrolled, reported and discovered endpoints with no external network or signing key")
if __name__=="__main__":
    main()
