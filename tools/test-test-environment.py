"""Isolated acceptance: actual TLS directory, CLI, native TCP, persistence and revocation."""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import urllib.error
from commander.agent import addresses, redeem_invitation, request
from commander.directory_api import server
from commander.direct import resolve
from commander.presence import fetch_devices

def expect_http(fn, status):
    try:
        fn()
    except urllib.error.HTTPError as e:
        assert e.code == status, (e.code, status)
    else:
        raise AssertionError(f"expected {status}")

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--allow-no-direct',action='store_true')
    parser.add_argument('--cli-archive',type=Path)
    args=parser.parse_args()
    cli_prefix=([sys.executable,'-I',str(args.cli_archive.resolve(strict=True))]
                if args.cli_archive else [sys.executable,'-m','commander.direct_cli'])
    ipv4=None
    for a in addresses():
        if ipaddress.ip_address(a).version!=4: continue
        with socket.socket() as test:
            try: test.bind((a,0)); ipv4=a; break
            except OSError: pass
    if not ipv4 and not args.allow_no_direct: raise RuntimeError("No bindable nonloopback interface")
    with tempfile.TemporaryDirectory() as td:
        root=Path(td)
        ca=root/"cert.pem"; key=root/"key.pem"; db=root/"db"
        # Explicit SAN configuration also works with LibreSSL/older OpenSSL.
        cert_config=root/"cert.cnf"
        cert_config.write_text("[req]\n"
                               "distinguished_name=dn\n"
                               "prompt=no\n"
                               "x509_extensions=extensions\n"
                               "[dn]\nCN=localhost\n"
                               "[extensions]\nsubjectAltName=DNS:localhost\n"
                               "basicConstraints=critical,CA:TRUE\n"
                               "keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign\n"
                               "subjectKeyIdentifier=hash\n"
                               "authorityKeyIdentifier=keyid:always\n")
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes",
                        "-keyout",str(key),"-out",str(ca),"-days","1",
                        "-config",str(cert_config)],
                       check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        prior=os.environ.get("COMMANDER_CA_FILE")
        os.environ["COMMANDER_CA_FILE"]=str(ca)
        cfg=root/"server.json"; static_token="test-legacy-only"
        credentials={"legacy":["club",hashlib.sha256(static_token.encode()).hexdigest()]}
        cfg.write_text(json.dumps({"database":str(db),"credentials":credentials}));cfg.chmod(0o600)
        def cli(*args, data=None):
            result=subprocess.run([*cli_prefix,*args],
                                  input=data,text=True,capture_output=True)
            if result.returncode:
                # Fixture identities only; never print stdin or issued tokens.
                raise RuntimeError(f"CLI {args[0]} failed: {result.stderr[-3000:]}")
            return result.stdout.strip()
        def start():
            http=server(db,credentials,0)
            tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.load_cert_chain(ca,key)
            http.socket=tls.wrap_socket(http.socket,server_side=True)
            thread=threading.Thread(target=http.serve_forever,daemon=True);thread.start()
            return http,thread
        def stop(http,thread):
            http.shutdown();http.server_close();thread.join()
        http,thread=start()
        listener=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
        listener.bind((ipv4 or "127.0.0.1",0)); listener.listen(4);listener.settimeout(4)
        port=listener.getsockname()[1]
        try:
            origin=f"https://localhost:{http.server_port}"
            def issue(group, identity):
                return cli("invite","--config",str(cfg),"--group",group,"--identity",identity)
            host_code=issue("club","host"); viewer_code=issue("club","viewer"); other_code=issue("other","outsider")
            joined={}
            for identity,code,name in [("host",host_code,"Host"),("viewer",viewer_code,"Viewer"),("outsider",other_code,"Outsider")]:
                loc=root/identity/"agent.json"
                args=["join","--config",str(loc),"--server",origin,"--name",name]
                if identity=="host": args += ["--service",f"ssh:{port}"]
                result=json.loads(cli(*args,data=code+"\n"));assert result=={"identity":identity,"enrolled":True}
                joined[identity]=json.loads(loc.read_text())
                assert loc.stat().st_mode & 0o077 == 0
            expect_http(lambda:redeem_invitation(origin,host_code),403)
            host,viewer,other=[joined[k] for k in ("host","viewer","outsider")]
            assert json.loads(cli("report-once","--config",str(root/"host"/"agent.json")))["ok"]
            records=json.loads(cli("list","--config",str(root/"viewer"/"agent.json")))
            assert len(records)==1 and records[0]["identity"]=="host" and records[0]["online"]
            assert fetch_devices(origin,"outsider",other["token"])==[]
            assert fetch_devices(origin,"legacy",static_token)[0]["identity"]=="host"
            expect_http(lambda:request(origin,"outsider",other["token"],"/v1/lookup",{"identity":"host"}),404)
            if ipv4:
                path=resolve(origin,"viewer",viewer["token"],"host","ssh",[str(ipaddress.ip_network(ipv4+"/32",strict=False))])
                assert path["reachable"] and path["mode"]=="direct" and path["port"]==port,path
                # Probe handshake and independent application traffic terminate directly on the endpoint.
                conn,_=listener.accept();conn.close()
                with socket.create_connection((path["address"],path["port"]),timeout=3) as client:
                    endpoint,_=listener.accept()
                    with endpoint:
                        client.sendall(b"direct-only");assert endpoint.recv(64)==b"direct-only"
                        endpoint.sendall(b"response");assert client.recv(64)==b"response"
            else: print("SKIP: direct TCP exchange; sandbox has no bindable nonloopback address")
            signal=request(origin,"viewer",viewer["token"],"/v1/ice/create",{"target":"host"})["session"]
            assert request(origin,"host",host["token"],"/v1/ice/incoming",{})["sessions"][0]["session"]==signal
            expect_http(lambda:request(origin,"viewer",viewer["token"],"/v1/ice/publish",{"session":signal,"kind":"data","value":"payload"}),400)
            expect_http(lambda:request(origin,"outsider",other["token"],"/v1/ice/create",{"target":"host"}),403)
            stop(http,thread);http,thread=start();origin=f"https://localhost:{http.server_port}"
            assert fetch_devices(origin,"viewer",viewer["token"])[0]["identity"]=="host"
            cli("revoke","--config",str(cfg),"--identity","host")
            expect_http(lambda:request(origin,"host",host["token"],"/v1/list",{}),401)
            expect_http(lambda:request(origin,"viewer",viewer["token"],"/v1/lookup",{"identity":"host"}),404)
            assert fetch_devices(origin,"viewer",viewer["token"])==[]
            print("PASS: three actual HTTPS CLI enrollments; one-use; legacy interoperability; group isolation; signalling; restart; revocation"+("; direct TCP exchange; no relay" if ipv4 else ""))
        finally:
            listener.close();stop(http,thread)
            if prior is None: os.environ.pop("COMMANDER_CA_FILE",None)
            else: os.environ["COMMANDER_CA_FILE"]=prior

if __name__=="__main__": main()
