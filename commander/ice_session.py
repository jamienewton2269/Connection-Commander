"""Negotiate an explicitly authorized session; application authenticates peer separately."""
import queue
import time
from commander.agent import request

def negotiate(agent, config, session, timeout=25, transport=request):
    def call(action, **data):
        return transport(config["server"],config["identity"],config["token"],
                         "/v1/ice/"+action,data,timeout=3)
    def publish(kind,value):
        if call("publish",session=session,kind=kind,value=value).get("ok") is not True:
            raise RuntimeError("Signalling rejected")
    deadline=time.monotonic()+timeout
    publish("description",agent.description())
    agent.gather()
    offset=0
    remote_done=False
    local_done=False
    while time.monotonic()<deadline:
        if agent.overflow: raise RuntimeError("ICE event overflow")
        while True:
            try: kind,value=agent.events.get_nowait()
            except queue.Empty: break
            if kind in ("candidate","done"):
                publish(kind,value)
                if kind=="done": local_done=True
        messages=call("poll",session=session,offset=offset)["messages"]
        for message in messages:
            kind,value=message["kind"],message["value"]
            if kind=="description": agent.remote_description(value)
            elif kind=="candidate": agent.candidate(value)
            elif kind=="done": agent.done(); remote_done=True
            else: raise ValueError("Unsupported signalling")
            offset+=1
        state=agent.lib.juice_get_state(agent.handle)
        if state==5: raise RuntimeError("No direct route")
        if local_done and remote_done and state==4: return agent.path()
        time.sleep(.1)
    raise TimeoutError("No direct route before deadline")
