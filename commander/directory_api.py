"""Small directory HTTP API. Bind only to loopback behind a TLS reverse proxy."""
import hashlib
import hmac
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from commander.directory import open_directory,report,lookup

from commander.ice_signalling import Signalling
from commander.enrollment import Enrollment

ICE_PATHS = ('/v1/ice/create','/v1/ice/incoming','/v1/ice/publish','/v1/ice/poll')

def handler(db_path, credentials):
    signalling=Signalling()
    enrollment=Enrollment(db_path)
    def credential(identity):
        return credentials.get(identity) or enrollment.credential(identity)
    # credentials maps authenticated device identity to (owner, SHA256 token digest).
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args): pass
        def reply(self,status,data):
            body=json.dumps(data).encode()
            self.send_response(status)
            self.send_header("Content-Type","application/json")
            self.send_header("Cache-Control","no-store")
            self.send_header("Content-Length",str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def do_POST(self):
            if self.path == "/v1/enroll":
                try:
                    length=int(self.headers.get("Content-Length","0"))
                    if not 0<length<=1024: raise ValueError()
                    data=json.loads(self.rfile.read(length))
                    if not isinstance(data,dict): raise ValueError()
                    return self.reply(200,enrollment.redeem(data["invitation"], credentials))
                except PermissionError: return self.reply(403,{"error":"invalid invitation"})
                except (ValueError,TypeError,KeyError): return self.reply(400,{"error":"invalid request"})
            if self.path not in ("/v1/report","/v1/lookup")+ICE_PATHS:
                return self.reply(404,{"error":"not found"})
            identity=self.headers.get("X-Device-ID","")
            auth=self.headers.get("Authorization","")
            entry=credential(identity)
            digest=hashlib.sha256(auth[7:].encode()).hexdigest()
            if not entry or not auth.startswith("Bearer ") or not hmac.compare_digest(digest,entry[1]):
                return self.reply(401,{"error":"unauthorized"})
            try:
                length=int(self.headers.get("Content-Length","0"))
                if not 0<length<=16384: raise ValueError()
                data=json.loads(self.rfile.read(length))
                if not isinstance(data,dict): raise ValueError()
                owner=entry[0]
                if self.path in ICE_PATHS:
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
                    else:
                        result=lookup(db,entry[0],data["identity"])
                finally: db.close()
                return self.reply(200 if result is not None else 404,result if result is not None else {"error":"not found"})
            except RuntimeError: return self.reply(429,{"error":"capacity exceeded"})
            except PermissionError: return self.reply(403,{"error":"forbidden"})
            except (ValueError,TypeError,KeyError,AttributeError): return self.reply(400,{"error":"invalid request"})
    return Handler

def server(db_path,credentials,port=8081):
    return ThreadingHTTPServer(("127.0.0.1",port),handler(db_path,credentials))
