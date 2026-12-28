"""Optional libjuice v1.7.6 adapter. Single owner thread; callbacks queue events."""
import ctypes as C
import queue
from commander.ice_policy import parse_candidate, selected_pair

State=C.CFUNCTYPE(None,C.c_void_p,C.c_int,C.c_void_p)
Candidate=C.CFUNCTYPE(None,C.c_void_p,C.c_char_p,C.c_void_p)
Done=C.CFUNCTYPE(None,C.c_void_p,C.c_void_p)
Recv=C.CFUNCTYPE(None,C.c_void_p,C.c_void_p,C.c_size_t,C.c_void_p)

class Config(C.Structure):
    _fields_=[("mode",C.c_int),("stun",C.c_char_p),("stun_port",C.c_uint16),
              ("turn",C.c_void_p),("turn_count",C.c_int),("bind",C.c_char_p),
              ("port_begin",C.c_uint16),("port_end",C.c_uint16),
              ("state",State),("candidate",Candidate),("done",Done),("recv",Recv),("user",C.c_void_p)]

class Agent:
    def __init__(self,library,bind=None,stun_host=None,stun_port=3478,local_port=0):
        if type(local_port)!=int or not 0<=local_port<=65535: raise ValueError("Invalid local UDP port")
        if stun_host is not None and (not isinstance(stun_host,str) or not stun_host or len(stun_host)>253 or any(c.isspace() for c in stun_host) or '\x00' in stun_host):
            raise ValueError('Invalid STUN host')
        if type(stun_port)!=int or not 1<=stun_port<=65535: raise ValueError('Invalid STUN port')
        self.lib=C.CDLL(library)
        self.events=queue.Queue(maxsize=256)
        self.overflow=False
        p=C.c_void_p; s=C.c_char_p; n=C.c_size_t
        for name,args,result in [
            ("create",[C.POINTER(Config)],p),("destroy",[p],None),
            ("gather_candidates",[p],C.c_int),("get_local_description",[p,p,n],C.c_int),
            ("set_remote_description",[p,s],C.c_int),("add_remote_candidate",[p,s],C.c_int),
            ("set_remote_gathering_done",[p],C.c_int),("get_state",[p],C.c_int),
            ("get_selected_candidates",[p,p,n,p,n],C.c_int),("send",[p,s,n],C.c_int)]:
            f=getattr(self.lib,"juice_"+name); f.argtypes=args; f.restype=result
        self.callbacks=(State(lambda a,v,u:self._event("state",v)),
                        Candidate(lambda a,v,u:self._event("candidate",v.decode("ascii"))),
                        Done(lambda a,u:self._event("done",None)),
                        Recv(lambda a,v,n,u:self._event("data",C.string_at(v,n))))
        self.config=Config(0,stun_host.encode('ascii') if stun_host else None,stun_port if stun_host else 0,None,0,bind.encode() if bind else None,local_port,local_port,*self.callbacks,None)
        self.handle=self.lib.juice_create(C.byref(self.config))
        if not self.handle: raise RuntimeError("ICE creation failed")
    def _event(self,k,v):
        try: self.events.put_nowait((k,v))
        except queue.Full: self.overflow=True
    def _call(self,name,*args):
        if not self.handle or self.overflow: raise RuntimeError("ICE closed or event overflow")
        r=getattr(self.lib,"juice_"+name)(self.handle,*args)
        if r!=0: raise RuntimeError(f"ICE {name}: {r}")
    def description(self):
        b=C.create_string_buffer(4096); self._call("get_local_description",b,len(b)); return b.value.decode("ascii")
    def remote_description(self,value):
        if len(value)>4095 or "\x00" in value: raise ValueError("Invalid SDP")
        # Only initial credentials/options, candidates arrive separately.
        if any(not line.startswith(("a=ice-ufrag:","a=ice-pwd:","a=ice-options:")) for line in value.splitlines()):
            raise ValueError("Unsupported SDP line")
        self._call("set_remote_description",value.encode("ascii"))
    def gather(self): self._call("gather_candidates")
    def candidate(self,value):
        parse_candidate(value); self._call("add_remote_candidate",value.encode("ascii"))
    def done(self): self._call("set_remote_gathering_done")
    def path(self):
        a=C.create_string_buffer(256); b=C.create_string_buffer(256)
        self._call("get_selected_candidates",a,len(a),b,len(b))
        return selected_pair(a.value.decode(),b.value.decode())
    def send(self,data):
        self.path()
        if not isinstance(data,bytes) or not 0<len(data)<=1200: raise ValueError("Invalid datagram")
        self._call("send",data,len(data))
    def close(self):
        if self.handle:
            self.lib.juice_destroy(self.handle); self.handle=None
    def __enter__(self): return self
    def __exit__(self,*args): self.close()
