"""Disposable OpenSSH lab; private network and mount namespaces only."""
import contextlib,hashlib,json,os,queue,signal,ssl,subprocess as sp,sys,tempfile,threading
from pathlib import Path
from http.server import ThreadingHTTPServer
from commander.directory_api import handler
from commander.agent import request
from tools.test_cgnat_wireguard import IP,NFT,PUBLIC,create_namespace,internet_link,ns,run

def accounts(stack,d):
    files={"/etc/passwd":f"root:x:0:0:root:/root:/bin/sh\nsshd:x:2001:2001:sshd:/run/sshd:/usr/sbin/nologin\nlabssh:x:2000:2000:lab:{d}/home:/bin/sh\n",
           "/etc/group":"root:x:0:\nsshd:x:2001:\nlabssh:x:2000:\n",
           "/etc/shadow":"root:!:20000:0:99999:7:::\nsshd:!:20000:0:99999:7:::\nlabssh:$6$invalid$not-a-valid-password-hash:20000:0:99999:7:::\n"}
    for i,(target,content) in enumerate(files.items()):
        src=d/f"account-{i}";src.write_text(content);src.chmod(0o644 if i<2 else 0o600)
        run("mount","--bind",str(src),target);stack.callback(run,"umount",target)
    p=d/"privsep";p.mkdir(mode=0o755)
    run("mount","--bind",str(p),"/run/sshd");stack.callback(run,"umount","/run/sshd")
    p=d/"home";p.mkdir(mode=0o755);os.chown(p,2000,2000)

def start(stack,pid,cmd,log):
    f=stack.enter_context(open(log,"w+"))
    proc=sp.Popen(["nsenter","-t",str(pid),"-n",*cmd],stdout=sp.PIPE,stderr=f,text=True)
    def cleanup():
        if proc.poll() is None:
            proc.send_signal(signal.SIGINT)
            try:proc.wait(timeout=5)
            except sp.TimeoutExpired:proc.kill();proc.wait()
        f.seek(0)
        tail=f.read()
        if tail:print(tail[-1800:],file=sys.stderr)
    stack.callback(cleanup)
    return proc

def line(proc,predicate,timeout):
    q=queue.Queue()
    def read():
        for s in proc.stdout:
            print(s,end="",flush=True)
            if predicate(s):q.put(s);return
        q.put(None)
    threading.Thread(target=read,daemon=True).start()
    if q.get(timeout=timeout) is None:raise RuntimeError("Lab process exited before expected event")

def isolated():
    if os.getuid()!=0: raise RuntimeError("User namespace required")
    for name,var in (("mnt","COMMANDER_LAB_PARENT_MNTNS"),("net","COMMANDER_LAB_PARENT_NETNS")):
        parent=os.environ.get(var,"")
        if not parent.startswith(name+":[") or not parent.endswith("]") or os.readlink("/proc/self/ns/"+name)==parent:
            raise RuntimeError("Separate private mount and network namespaces required")
    mapping=Path("/proc/self/uid_map").read_text().splitlines()
    if int(mapping[0].split()[1])==0 or len(mapping)<2: raise RuntimeError("Mapped non-root UID and subordinate IDs required")
    if [x["ifname"] for x in json.loads(run(IP,"-j","link","show"))]!=["lo"]:
        raise RuntimeError("Empty lab network namespace required")
    run("mount","--make-rprivate","/")


def lab(library,archive=None):
    isolated()
    run(IP,"link","set","lo","up")
    with tempfile.TemporaryDirectory() as temp,contextlib.ExitStack() as stack:
        d=Path(temp);d.chmod(0o755);accounts(stack,d)
        for name in ("host","client"):
            run("ssh-keygen","-q","-t","ed25519","-N","","-f",str(d/name))
        (d/"authorized_keys").write_text((d/"client.pub").read_text())
        (d/"authorized_keys").chmod(0o644)
        (d/"known_hosts").write_text("[10.222.0.2]:49000 "+(d/"host.pub").read_text())
        cfg=d/"sshd_config"
        cfg.write_text(f"""Port 49000
ListenAddress 10.222.0.2
HostKey {d/"host"}
PidFile {d/"sshd.pid"}
AuthorizedKeysFile {d/"authorized_keys"}
StrictModes no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
UsePAM no
PermitRootLogin no
AllowUsers labssh
AllowTcpForwarding no
AllowAgentForwarding no
X11Forwarding no
PermitTTY no
ForceCommand /bin/echo commander-ssh-ok
""")
        run("/usr/sbin/sshd","-t","-f",str(cfg))
        endpoints=[create_namespace(stack) for _ in range(2)]
        run(IP,"link","add","brlab","type","bridge")
        run(IP,"addr","add",PUBLIC+"/24","dev","brlab")
        run(IP,"link","set","brlab","up")
        addresses=("fd42:cc:1::a","fd42:cc:1::b")
        for i,(pid,addr) in enumerate(zip(endpoints,addresses),1):
            internet_link(pid,"eth0","203.0.113."+str(20+i)+"/24",i)
            ns(pid,IP,"-6","addr","add",addr+"/64","dev","eth0","nodad")
        run("openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
            "-subj","/CN=Commander disposable lab","-addext","subjectAltName=IP:"+PUBLIC,
            "-keyout",str(d/"tls.key"),"-out",str(d/"tls.crt"))
        creds={i:("isolated",hashlib.sha256(i.encode()).hexdigest()) for i in ("a","b")}
        server=ThreadingHTTPServer((PUBLIC,0),handler(str(d/"db"),creds))
        tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.load_cert_chain(d/"tls.crt",d/"tls.key")
        server.socket=tls.wrap_socket(server.socket,server_side=True)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        def close_server():
            server.shutdown();server.server_close();thread.join(timeout=3)
        stack.callback(close_server)
        os.environ["SSL_CERT_FILE"]=str(d/"tls.crt")
        os.environ["NO_PROXY"]=PUBLIC
        os.environ["no_proxy"]=PUBLIC
        origin=f"https://{PUBLIC}:{server.server_port}"
        for identity,addr in zip(("a","b"),addresses):
            request(origin,identity,identity,"/v1/report",{"name":identity,"addresses":[addr],"services":{"ssh":49000}})
            file=d/(identity+".json")
            file.write_text(json.dumps({"server":origin,"identity":identity,"token":identity,"services":{"ssh":49000}}))
            file.chmod(0o600)

        def owner(i):
            identity=("a","b")[i]
            return start(stack,endpoints[i],([sys.executable,"-I",archive] if archive else [sys.executable,"-m","commander.service_session"])+[
                "--acknowledge-experimental-owner","--config",str(d/(identity+".json")),
                "--peer",("b","a")[i],"--role",("viewer","host")[i],
                "--service","ssh","--port","49000","--local",("10.222.0.1","10.222.0.2")[i],
                "--remote",("10.222.0.2","10.222.0.1")[i],"--bind",addresses[i],
                "--library",library,"--lifetime","60"],d/(identity+".log"))
        host=owner(1)
        line(host,lambda s:s.startswith("READY:"),8)
        viewer=owner(0)
        line(host,lambda s:'"event": "ready"' in s and json.loads(s)["target"]=="a",15)
        sshd=start(stack,endpoints[1],["/usr/sbin/sshd","-D","-e","-f",str(cfg)],d/"sshd.log")
        line(viewer,lambda s:'"event": "ready"' in s and json.loads(s)["target"]=="b",15)
        result=ns(endpoints[0],"/usr/bin/ssh","-F","/dev/null","-o","BatchMode=yes",
                  "-o","IdentitiesOnly=yes","-o","StrictHostKeyChecking=yes",
                  "-o","UserKnownHostsFile="+str(d/"known_hosts"),"-o","ConnectTimeout=4",
                  "-i",str(d/"client"),"-b","10.222.0.1","-p","49000","labssh@10.222.0.2")
        assert result=="commander-ssh-ok",result
        print("PASS: actual OpenSSH public-key login over explicit verified HTTPS service tunnel")
        sshd.terminate();sshd.wait(timeout=5)
        for proc,pid in zip((viewer,host),endpoints):
            proc.send_signal(signal.SIGINT)
            line(proc,lambda s:'"teardown": true' in s,8)
            assert proc.wait(timeout=5)==0
            assert all(not i["ifname"].startswith("cc") for i in json.loads(ns(pid,IP,"-j","link","show")))
            assert "table inet cc" not in ns(pid,NFT,"list","tables")
        print("PASS: both explicit owners removed adapters and guards")

if __name__=="__main__":
    if len(sys.argv) not in (2,3):raise SystemExit("usage: python -m tools.test_ssh_service_lab LIBRARY [OWNER_ARCHIVE]")
    lab(str(Path(sys.argv[1]).resolve()),str(Path(sys.argv[2]).resolve(strict=True)) if len(sys.argv)==3 else None)

