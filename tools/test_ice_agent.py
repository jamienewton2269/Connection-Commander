import sys,time,queue
from commander.ice_agent import Agent

def pump(a,b,received):
    while True:
        try: kind,value=a.events.get_nowait()
        except queue.Empty: return
        if kind=="candidate": b.candidate(value)
        elif kind=="done": b.done()
        elif kind=="data": received.append(value)

with Agent(sys.argv[1],sys.argv[2]) as a, Agent(sys.argv[1],sys.argv[2]) as b:
    a.remote_description(b.description())
    b.remote_description(a.description())
    a.gather(); b.gather()
    ra=[]; rb=[]; sent=False
    deadline=time.monotonic()+12
    while time.monotonic()<deadline:
        pump(a,b,ra); pump(b,a,rb)
        if not sent and all(x.lib.juice_get_state(x.handle) in (3,4) for x in (a,b)):
            assert a.path()["mode"]==b.path()["mode"]=="direct_udp"
            a.send(b"alpha"); b.send(b"beta"); sent=True
        if ra==[b"beta"] and rb==[b"alpha"]:
            print("PASS: adapter direct UDP bidirectional exchange"); break
        time.sleep(.02)
    else: raise RuntimeError("Direct exchange timed out")
