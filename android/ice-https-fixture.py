"""Disposable HTTPS wrapper around the real directory, loopback only."""
import argparse
import hashlib
import ssl
from pathlib import Path
from commander.directory_api import server

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("lab", type=Path)
    args = parser.parse_args()
    lab = args.lab
    identities = {"lab-a": "lab-owner", "lab-b": "lab-owner", "lab-c": "other-owner"}
    credentials = {i: (owner, hashlib.sha256(("fixture-" + i).encode()).hexdigest())
                   for i, owner in identities.items()}
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(lab / "server.pem", lab / "server.key")
    with server(str(lab / "directory.sqlite"), credentials, 0) as s:
        assert s.server_address[0] == "127.0.0.1"
        s.socket = context.wrap_socket(s.socket, server_side=True)
        (lab / "port").write_text(str(s.server_port))
        s.serve_forever()

if __name__ == "__main__":
    main()
