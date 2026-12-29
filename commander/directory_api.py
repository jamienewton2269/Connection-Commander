"""Small directory HTTP API. Bind only to loopback behind a TLS reverse proxy."""
import hashlib
import hmac
import json
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from commander.directory import open_directory,report,lookup,list_devices

from commander.ice_signalling import Signalling
from commander.enrollment import Enrollment

ICE_PATHS = ('/v1/ice/create','/v1/ice/incoming','/v1/ice/publish','/v1/ice/poll')

def handler(db_path, credentials, cluster=None):
    signalling=Signalling()
    enrollment=Enrollment(db_path)
    # Global bounded enrollment budget; proxy is loopback, so do not trust
    # spoofable forwarded IP headers. High-entropy invites need no PIN lockout.
    attempts=deque()
    attempt_lock=threading.Lock()
    def allow_enrollment():
        with attempt_lock:
            now=time.monotonic()
            while attempts and attempts[0] <= now-60: attempts.popleft()
            if len(attempts)>=120: return False
            attempts.append(now)
            return True
    def credential(identity):
        return credentials.get(identity) or (None if cluster else enrollment.credential(identity))
    # credentials maps authenticated device identity to (owner, SHA256 token digest).
    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            self.request.settimeout(10)
            super().setup()
        def log_message(self,*args): pass
        def reply(self,status,data):
            body=json.dumps(data,ensure_ascii=False).encode()
            self.send_response(status)
            self.send_header("Content-Type","application/json")
            self.send_header("Cache-Control","no-store")
            self.send_header("Content-Length",str(len(body)))
            self.send_header("Connection","close")
            self.close_connection=True
            self.end_headers()
            self.wfile.write(body)
        def do_POST(self):
            # Drain a bounded request body before an early 401/403/404/429.
            # Closing with unread data can reset Windows TCP connections,
            # hiding the valid HTTP response from the client. Never parse
            # unauthenticated directory data or accept an unbounded body.
            try:
                lengths=self.headers.get_all("Content-Length",[])
                if len(lengths)>1 or self.headers.get("Transfer-Encoding"): raise ValueError()
                length=int(lengths[0]) if lengths else 0
                limit=1024 if self.path=="/v1/enroll" else 16384
                if not 0<=length<=limit: raise ValueError()
                raw=self.rfile.read(length)
                if len(raw)!=length: raise ValueError()
            except (ValueError,TimeoutError): return self.reply(400,{"error":"invalid request"})
            if self.path == "/v1/cluster/presence":
                if cluster is None: return self.reply(404,{"error":"not found"})
                auth=self.headers.get("Authorization","")
                if not auth.startswith("Cluster ") or not cluster.authorized(self.headers.get("X-Cluster-ID",""),auth[8:]):
                    return self.reply(403,{"error":"forbidden"})
                try: return self.reply(200,cluster.page(json.loads(raw)["after"]))
                except (ValueError,TypeError,KeyError): return self.reply(400,{"error":"invalid request"})
            if self.path == "/v1/enroll":
                if cluster is not None: return self.reply(503,{"error":"enrollment disabled in static HA pilot"})
                if not allow_enrollment(): return self.reply(429,{"error":"enrollment temporarily busy"})
                try:
                    data=json.loads(raw)
                    if not isinstance(data,dict): raise ValueError()
                    return self.reply(200,enrollment.redeem(data["invitation"],credentials))
                except PermissionError: return self.reply(403,{"error":"invalid invitation"})
                except (ValueError,TypeError,KeyError,UnicodeError): return self.reply(400,{"error":"invalid request"})
            if self.path not in ("/v1/report","/v1/lookup","/v1/list")+ICE_PATHS:
                return self.reply(404,{"error":"not found"})
            identity=self.headers.get("X-Device-ID","")
            auth=self.headers.get("Authorization","")
            entry=credential(identity)
            digest=hashlib.sha256(auth[7:].encode()).hexdigest()
            if not entry or not auth.startswith("Bearer ") or not hmac.compare_digest(digest,entry[1]):
                return self.reply(401,{"error":"unauthorized"})
            try:
                data=json.loads(raw)
                if not isinstance(data,dict): raise ValueError()
                owner=entry[0]
                if self.path in ICE_PATHS:
                    if cluster is not None: return self.reply(503,{"error":"ICE signalling is not replicated in this pilot"})
                    if self.path==ICE_PATHS[0]:
                        def authorized(o,t):
                            entry=credential(t) if isinstance(t,str) else None
                            return entry is not None and entry[0]==o
                        result={"session":signalling.create(owner,identity,data["target"],authorized)}
                    elif self.path==ICE_PATHS[1]:
                        result={"sessions":signalling.incoming(owner,identity)}
                    elif self.path==ICE_PATHS[2]:
                        signalling.publish(owner,identity,data["session"],data["kind"],data["value"])
                        result={"ok":True}
                    else:
                        result={"messages":signalling.poll(owner,identity,data["session"],data.get("offset",0))}
                    return self.reply(200,result)
                db=open_directory(db_path)
                try:
                    if self.path=="/v1/report":
                        report(db,entry[0],identity,data["name"],data["addresses"],data["services"])
                        result={"ok":True}
                    elif self.path=="/v1/list":
                        result=list_devices(db,entry[0],data.get("after",""))
                    else:
                        result=lookup(db,entry[0],data["identity"])
                finally: db.close()
                return self.reply(200 if result is not None else 404,result if result is not None else {"error":"not found"})
            except RuntimeError: return self.reply(429,{"error":"capacity exceeded"})
            except PermissionError: return self.reply(403,{"error":"forbidden"})
            except (ValueError,TypeError,KeyError,AttributeError): return self.reply(400,{"error":"invalid request"})
    return Handler

def server(db_path,credentials,port=8081,cluster=None):
    return ThreadingHTTPServer(("127.0.0.1",port),handler(db_path,credentials,cluster))
