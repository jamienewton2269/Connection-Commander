"""Explicit selected-peer session invitation; never auto-accept."""
import json
import re
import time
from pathlib import Path
from commander.agent import request

def read_config(path):
    path = Path(path)
    if not path.is_file() or path.stat().st_size > 65536:
        raise ValueError("Invalid local configuration")
    config = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(config,dict) or not all(isinstance(config.get(key), str) and config[key]
               for key in ("server", "identity", "token")):
        raise ValueError("Missing enrolled device configuration")
    return config


def choose_session(config, peer, role, transport=request, clock=time.monotonic, sleep=time.sleep,
                   ready=lambda: print("READY: start the selected viewer now", flush=True)):
    if role not in ("host","viewer") or not isinstance(peer, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", peer) or peer == config["identity"]:
        raise ValueError("Explicit distinct enrolled peer required")
    def call(action, body):
        return transport(config["server"], config["identity"], config["token"],
                         "/v1/ice/" + action, body)
    if role == "viewer":
        return call("create", {"target": peer})["session"]
    def incoming():
        return {s["session"] for s in call("incoming", {})["sessions"] if s["peer"] == peer}
    # Do not consume old sessions. Start the viewer after READY.
    old = incoming()
    ready()
    deadline = clock() + 60
    while clock() < deadline:
        sessions = incoming() - old
        if len(sessions) > 1:
            raise RuntimeError("Multiple new requests from selected peer; restart isolated test")
        if sessions:
            return sessions.pop()
        sleep(.5)
    raise TimeoutError("No fresh request from selected peer")

