"""In-process signalling store; caller must supply authenticated owner and device."""
import secrets
import threading
import time
from commander.ice_policy import parse_candidate, validate_wireguard_public_key
from commander.tunnel_scope import TunnelScope

class Signalling:
    def __init__(self, clock=time.monotonic):
        self.clock=clock
        self.sessions={}
        self.lock=threading.Lock()

    def _prune(self):
        now=self.clock()
        for key in list(self.sessions):
            if self.sessions[key]["expires"]<=now:
                del self.sessions[key]

    def create(self,owner,source,target,authorized):
        with self.lock:
            self._prune()
            if source==target or not all(authorized(owner,p) for p in (source,target)):
                raise PermissionError("Peer unavailable")
            if len(self.sessions)>=1024:
                raise RuntimeError("Signalling capacity")
            key=secrets.token_urlsafe(24)
            self.sessions[key]={"owner":owner,"peers":(source,target),"expires":self.clock()+90,
                                "messages":{source:[],target:[]}, "authorized":authorized}
            return key

    def _get(self,owner,device,key):
        self._prune()
        s=self.sessions.get(key)
        if not s or s["owner"]!=owner or device not in s["peers"]:
            raise PermissionError("Session unavailable")
        if not self._authorized(s):
            del self.sessions[key]
            raise PermissionError("Session unavailable")
        return s

    @staticmethod
    def _authorized(session):
        # Recheck both peers against the current credential store. A
        # surviving peer must not retrieve a revoked peer's ICE credentials,
        # candidates, or tunnel keys even within the 90-second session TTL.
        return all(session["authorized"](session["owner"], peer)
                   for peer in session["peers"])

    def publish(self,owner,device,key,kind,value):
        if kind=="candidate":
            parse_candidate(value)
        elif kind=="description":
            if not isinstance(value,str) or not 0<len(value)<=4095 or "\x00" in value:
                raise ValueError("Invalid description")
            lines=value.splitlines()
            if any(not line.startswith(("a=ice-ufrag:","a=ice-pwd:","a=ice-options:")) for line in lines):
                raise ValueError("Unsupported description")
        elif kind=="wireguard_key":
            validate_wireguard_public_key(value)
        elif kind=="tunnel_scope":
            value=TunnelScope.from_message(value).message()
        elif kind not in ("done","probe_ready") or value is not None:
            raise ValueError("Unsupported signalling message")
        with self.lock:
            s=self._get(owner,device,key)
            messages=s["messages"][device]
            all_messages=[m for stream in s["messages"].values() for m in stream]
            if kind=="probe_ready":
                if any(m["kind"] in ("wireguard_key","tunnel_scope") for m in all_messages):
                    raise ValueError("Probe marker not valid for a tunnel session")
                if any(not {"description","candidate","done"}.issubset({m["kind"] for m in stream})
                       for stream in s["messages"].values()):
                    raise ValueError("Both probe peers must finish gathering")
                if any(m["kind"]=="probe_ready" for m in messages):
                    return
            elif any(m["kind"]=="probe_ready" for m in all_messages):
                raise ValueError("Probe gathering is already complete")
            if kind in ("wireguard_key","tunnel_scope"):
                previous=next((m["value"] for m in messages if m["kind"]==kind),None)
                if previous is not None:
                    if previous!=value: raise ValueError("Session contract already set")
                    return
            if kind=="tunnel_scope":
                role="viewer" if device==s["peers"][0] else "host"
                if value["role"]!=role: raise ValueError("Invalid session role")
                peer=next(p for p in s["peers"] if p!=device)
                previous=next((m["value"] for m in s["messages"][peer] if m["kind"]==kind),None)
                if previous is not None and TunnelScope.from_message(value).reciprocal().message()!=previous:
                    raise ValueError("Peer tunnel scope does not match")
            if len(messages)>=40: raise RuntimeError("Message capacity")
            messages.append({"kind":kind,"value":value})

    def poll(self,owner,device,key,offset=0):
        if type(offset)!=int or not 0<=offset<=40: raise ValueError("Invalid offset")
        with self.lock:
            s=self._get(owner,device,key)
            peer=next(p for p in s["peers"] if p!=device)
            return [{"kind":m["kind"], "value":dict(m["value"]) if m["kind"]=="tunnel_scope" else m["value"]}
                    for m in s["messages"][peer][offset:]]

    def incoming(self,owner,device):
        with self.lock:
            self._prune()
            result=[]
            for key,s in list(self.sessions.items()):
                if s["owner"]!=owner or s["peers"][1]!=device:
                    continue
                if not self._authorized(s):
                    del self.sessions[key]
                    continue
                result.append({"session":key,"peer":s["peers"][0]})
            return result
