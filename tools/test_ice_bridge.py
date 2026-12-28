"""Native ICE plus endpoint-local bridge: no root, tunnel interfaces or relay.

The fixed fixtures have WireGuard framing only; they are not cryptographic
handshakes. The Linux namespace acceptance separately tests real WireGuard.
"""
import argparse
import base64
import hashlib
import json
import socket
import tempfile
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack

from commander.agent import addresses
from commander.directory_api import server
from commander.ice_agent import Agent
from commander.ice_session import negotiate
from commander.ice_wireguard import WireGuardIceBridge


def run(library, bind):
    with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
        identities = ("test-alpha", "test-beta")
        api = server(directory + "/db", {
            identity: ("test", hashlib.sha256(identity.encode()).hexdigest())
            for identity in identities
        }, 0)
        worker = threading.Thread(target=api.serve_forever, daemon=True)
        worker.start()

        def close_server():
            api.shutdown()
            api.server_close()
            worker.join(timeout=3)

        stack.callback(close_server)
        origin = "http://127.0.0.1:" + str(api.server_port)

        # Only in-process, loopback lab HTTP; production uses verified HTTPS.
        def transport(origin, identity, token, path, data, timeout=3):
            request = urllib.request.Request(
                origin + path, data=json.dumps(data).encode(),
                headers={"X-Device-ID": identity,
                         "Authorization": "Bearer " + token,
                         "Content-Type": "application/json"})
            with urllib.request.urlopen(request, timeout=timeout) as reply:
                return json.load(reply)

        configs = [{"server": origin, "identity": identity, "token": identity}
                   for identity in identities]
        session = transport(origin, identities[0], identities[0],
                            "/v1/ice/create", {"target": identities[1]})["session"]
        keys = [base64.b64encode(bytes([n]) * 32).decode() for n in (1, 2)]
        ice = [stack.enter_context(Agent(library, bind)) for _ in identities]
        with ThreadPoolExecutor(2) as pool:
            tasks = [pool.submit(negotiate, a, c, session, transport=transport,
                                 wireguard_public_key=k)
                     for a, c, k in zip(ice, configs, keys)]
            paths = [task.result() for task in tasks]
        for i, path in enumerate(paths):
            assert path["mode"] == "direct_udp"
            assert path["peer_wireguard_key"] == keys[1-i]

        peers, bridges = [], []
        for agent in ice:
            peer = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            peer.bind(("127.0.0.1", 0))
            peer.setblocking(False)
            peers.append(peer)
            bridges.append(stack.enter_context(WireGuardIceBridge(agent, peer.getsockname()[1])))
        fixtures = [bytes([1, 0, 0, 0]) + b"A" * 144,
                    bytes([2, 0, 0, 0]) + b"B" * 88]
        for peer, bridge, fixture in zip(peers, bridges, fixtures):
            peer.sendto(b"invalid frame", bridge.endpoint)
            peer.sendto(fixture, bridge.endpoint)

        received = [[], []]
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            for i, (bridge, peer) in enumerate(zip(bridges, peers)):
                bridge.pump(.02)
                try:
                    received[i].append(peer.recv(2048))
                except BlockingIOError:
                    pass
            if received == [[fixtures[1]], [fixtures[0]]]:
                break
        else:
            raise RuntimeError("Direct bridge did not exchange expected datagrams")
        for bridge in bridges:
            assert (bridge.transmitted, bridge.received, bridge.discarded) == (1, 1, 1)
        print("PASS: authenticated key signalling and bidirectional endpoint-local bridge over native direct ICE")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("library")
    parser.add_argument("--bind")
    args = parser.parse_args()
    bind = args.bind or next((a for a in addresses() if ":" not in a), None)
    if not bind:
        raise RuntimeError("A non-loopback IPv4 interface is required for this test")
    run(args.library, bind)
