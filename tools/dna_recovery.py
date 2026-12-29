"""Connection Commander offline DNA adapter; deliberately not a generic provisioner.

Build from the reviewed portable archive and an operator-held release key.
Restore into a new private directory; no network, service elevation or key copying.
Python 3.12+ and OpenSSL 3 with Ed25519 are required on the target.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

FILES = {"ConnectionCommander.pyz": 8*1024*1024, "recover.py": 128*1024,
         "RECOVERY.md": 64*1024}
META = {"manifest.json": 16384, "manifest.sig": 1024}
SCHEMA = "jns-software-dna/connection-commander/1"


def read_bounded(path, limit):
    path=Path(path)
    if not path.is_file() or path.is_symlink():
        raise ValueError("Missing or unsafe recovery member: "+path.name)
    with path.open("rb") as f:
        data=f.read(limit+1)
    if len(data)>limit:
        raise ValueError("Oversized recovery member: "+path.name)
    return data


def sha(data):
    return hashlib.sha256(data).hexdigest()


def openssl(args):
    subprocess.run(["openssl",*args],check=True,stdin=subprocess.DEVNULL,
                   stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15)


def private_dir(path):
    path=Path(path)
    path.mkdir(mode=0o700,parents=False,exist_ok=False)
    return path


def write_new(directory, name, data):
    fd=os.open(directory/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,"wb") as stream:
        stream.write(data)


def build(output, key, release):
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,80}",release):
        raise ValueError("Invalid release identifier")
    from tools.build_portable import build as build_portable
    output=Path(output).absolute()
    key=Path(key).resolve(strict=True)
    if output in key.parents or key==output:
        raise ValueError("Signing key must remain outside the output")
    with tempfile.TemporaryDirectory() as tmp:
        temp=Path(tmp)
        build_portable(temp/"ConnectionCommander.pyz")
        data={"ConnectionCommander.pyz":read_bounded(temp/"ConnectionCommander.pyz",FILES["ConnectionCommander.pyz"]),
              "recover.py":read_bounded(Path(__file__),FILES["recover.py"]),
              "RECOVERY.md":read_bounded(Path(__file__).resolve().parents[1]/"docs"/"software-dna.md",FILES["RECOVERY.md"])}
        manifest=json.dumps({"schema":SCHEMA,"release":release,"files":{name:{"sha256":sha(raw),"size":len(raw)} for name,raw in data.items()}},sort_keys=True,separators=(",",":")).encode()
        (temp/"manifest.json").write_bytes(manifest)
        openssl(["pkeyutl","-sign","-rawin","-inkey",str(key),"-in",str(temp/"manifest.json"),"-out",str(temp/"manifest.sig")])
        sig=read_bounded(temp/"manifest.sig",META["manifest.sig"])
        if len(sig)!=64:
            raise ValueError("Expected Ed25519 signature")
        target=private_dir(output)
        try:
            for name,raw in {**data,"manifest.json":manifest,"manifest.sig":sig}.items():
                write_new(target,name,raw)
        except BaseException:
            shutil.rmtree(target)
            raise
    return output


def verify(bundle, trust_key, expected_release):
    """Trust key is independently provisioned, never accepted from the bundle."""
    bundle=Path(bundle)
    if bundle.is_symlink() or not bundle.is_dir():
        raise ValueError("Invalid recovery bundle")
    if set(p.name for p in bundle.iterdir()) != set(FILES)|set(META):
        raise ValueError("Unexpected recovery bundle contents")
    trust_key=Path(trust_key).resolve(strict=True)
    if trust_key==bundle.resolve() or bundle.resolve() in trust_key.parents:
        raise ValueError("Trust key must be independently supplied")
    raw={name:read_bounded(bundle/name,limit) for name,limit in {**FILES,**META}.items()}
    if len(raw["manifest.sig"])!=64:
        raise ValueError("Invalid Ed25519 signature")
    with tempfile.TemporaryDirectory() as tmp:
        temp=Path(tmp)
        (temp/"manifest.json").write_bytes(raw["manifest.json"])
        (temp/"manifest.sig").write_bytes(raw["manifest.sig"])
        try:
            openssl(["pkeyutl","-verify","-rawin","-pubin","-inkey",str(trust_key),"-in",str(temp/"manifest.json"),"-sigfile",str(temp/"manifest.sig")])
        except subprocess.CalledProcessError as exc:
            raise ValueError("Recovery signature rejected") from exc
    manifest=json.loads(raw["manifest.json"])
    if not isinstance(manifest,dict) or set(manifest)!={"schema","release","files"} or manifest["schema"]!=SCHEMA or manifest["release"]!=expected_release or not isinstance(manifest["files"],dict) or set(manifest["files"])!=set(FILES):
        raise ValueError("Unexpected recovery schema, release or inventory")
    for name in FILES:
        if manifest["files"][name]!={"sha256":sha(raw[name]),"size":len(raw[name])}:
            raise ValueError("Recovery member does not match signed manifest")
    return raw


def restore(bundle, target, trust_key, expected_release):
    raw=verify(bundle,trust_key,expected_release)
    target=private_dir(Path(target).absolute())
    try:
        recovery=private_dir(target/"dna")
        for name,value in raw.items():
            write_new(recovery,name,value)
        private=private_dir(target/"private")
        config={"database":str(private/"directory.sqlite"),"credentials":{},"port":8081}
        write_new(private,"server.json",json.dumps(config,indent=2).encode()+b"\n")
        # Signed archive contains only the reviewed standalone CLI source.
        result=subprocess.run([sys.executable,"-I",str(recovery/"ConnectionCommander.pyz"),"--help"],check=True,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15)
        if b"serve" not in result.stdout:
            raise ValueError("Restored executable smoke test failed")
    except BaseException:
        shutil.rmtree(target)
        raise
    return target


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest="mode",required=True)
    p=sub.add_parser("build")
    p.add_argument("output")
    p.add_argument("--signing-key",required=True)
    p.add_argument("--release",required=True)
    for mode in ("verify","restore"):
        p=sub.add_parser(mode)
        p.add_argument("bundle")
        p.add_argument("--trust-key",required=True)
        p.add_argument("--release",required=True)
        if mode=="restore": p.add_argument("target")
    args=parser.parse_args()
    if args.mode=="build":
        print(build(args.output,args.signing_key,args.release))
    elif args.mode=="verify":
        verify(args.bundle,args.trust_key,args.release)
        print("Verified signed recovery package")
    else:
        print(restore(args.bundle,args.target,args.trust_key,args.release))


if __name__=="__main__":
    main()
