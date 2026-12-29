"""Negotiate an explicitly authorized session; application authenticates peer separately."""
import queue
import time
from commander.agent import request
from commander.ice_policy import validate_wireguard_public_key
from commander.tunnel_scope import TunnelScope

def negotiate(agent, config, session, timeout=25, transport=request, wireguard_public_key=None, tunnel_scope=None, probe_only=False):
    if probe_only and (wireguard_public_key is not None or tunnel_scope is not None):
        raise ValueError("Probe-only mode cannot negotiate a tunnel")
    if tunnel_scope is not None and (not isinstance(tunnel_scope,TunnelScope) or wireguard_public_key is None):
        raise ValueError("Scope requires a local WireGuard public key")
    def call(action, **data):
        return transport(config["server"],config["identity"],config["token"],
                         "/v1/ice/"+action,data,timeout=3)
    def publish(kind,value):
        if call("publish",session=session,kind=kind,value=value).get("ok") is not True:
            raise RuntimeError("Signalling rejected")
    deadline=time.monotonic()+timeout
    peer_key=None
    peer_scope=False
    if tunnel_scope is not None:
        publish("tunnel_scope",tunnel_scope.message())
    if wireguard_public_key is not None:
        publish("wireguard_key",validate_wireguard_public_key(wireguard_public_key))
    publish("description",agent.description())
    agent.gather()
    offset=0
    remote_done=False
    local_done=False
    local_ready=False
    remote_ready=False
    while time.monotonic()<deadline:
        if agent.overflow: raise RuntimeError("ICE event overflow")
        while True:
            try: kind,value=agent.events.get_nowait()
            except queue.Empty: break
            if probe_only and kind=="data": raise ValueError("Unexpected data in ICE probe")
            if kind in ("candidate","done"):
                publish(kind,value)
                if kind=="done": local_done=True
        messages=call("poll",session=session,offset=offset)["messages"]
        for message in messages:
            kind,value=message["kind"],message["value"]
            if kind=="description": agent.remote_description(value)
            elif kind=="candidate": agent.candidate(value)
            elif kind=="done": agent.done(); remote_done=True
            elif kind=="probe_ready" and probe_only:
                if value is not None or not remote_done or not local_done or remote_ready:
                    raise ValueError("Invalid probe readiness")
                remote_ready=True
            elif kind=="tunnel_scope" and tunnel_scope is not None:
                if TunnelScope.from_message(value)!=tunnel_scope.reciprocal():
                    raise ValueError("Peer scope does not match explicitly authorized scope")
                peer_scope=True
            elif kind=="wireguard_key" and wireguard_public_key is not None:
                candidate=validate_wireguard_public_key(value)
                if candidate==wireguard_public_key or (peer_key is not None and peer_key!=candidate):
                    raise ValueError("Invalid peer WireGuard public key")
                peer_key=candidate
            else: raise ValueError("Unsupported signalling")
            offset+=1
        state=agent.lib.juice_get_state(agent.handle)
        if state==5: raise RuntimeError("No direct route")
        if local_done and remote_done and state==4 and (wireguard_public_key is None or peer_key is not None) and (tunnel_scope is None or peer_scope):
            path=agent.path()
            if probe_only and not local_ready:
                publish("probe_ready",None); local_ready=True
            if not probe_only or remote_ready:
                if peer_key is not None: path["peer_wireguard_key"]=peer_key
                return path
        time.sleep(.1)
    raise TimeoutError("No direct route before deadline")
