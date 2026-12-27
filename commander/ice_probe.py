"""Diagnostic only: exchange fixed non-sensitive payloads after explicit peer selection."""
import argparse,json,time,queue
from commander.agent import request
from commander.ice_agent import Agent
from commander.ice_session import negotiate

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config",required=True)
    p.add_argument("--library",required=True)
    p.add_argument("--peer",required=True)
    p.add_argument("--listen",action="store_true")
    p.add_argument("--stun")
    p.add_argument("--stun-port",type=int,default=3478)
    p.add_argument("--bind")
    a=p.parse_args()
    with open(a.config,encoding="utf-8") as f: c=json.load(f)
    def call(action,data):
        return request(c["server"],c["identity"],c["token"],"/v1/ice/"+action,data)
    with Agent(a.library,a.bind,a.stun,a.stun_port) as agent:
        if a.listen:
            deadline=time.monotonic()+60
            while time.monotonic()<deadline:
                matches=[s for s in call("incoming",{})["sessions"] if s["peer"]==a.peer]
                if matches:
                    key=matches[-1]["session"]; break
                time.sleep(.5)
            else: raise TimeoutError("No request from selected peer")
        else:
            key=call("create",{"target":a.peer})["session"]
        path=negotiate(agent,c,key)
        print(json.dumps(path),flush=True)
        outgoing=b"commander-probe-reply" if a.listen else b"commander-probe-request"
        expected=b"commander-probe-request" if a.listen else b"commander-probe-reply"
        deadline=time.monotonic()+10
        while time.monotonic()<deadline:
            agent.send(outgoing)
            try: kind,value=agent.events.get(timeout=.2)
            except queue.Empty: continue
            if kind=="data" and value==expected:
                agent.send(outgoing)
                print("PASS: direct diagnostic datagram received",flush=True)
                return
        raise TimeoutError("No diagnostic response")

if __name__=="__main__": main()
