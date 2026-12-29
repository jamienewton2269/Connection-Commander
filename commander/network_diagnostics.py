"""Bounded, on-demand TCP diagnostics for a selected directory service."""
import ipaddress
import statistics
import time
import urllib.error
from commander.agent import request
from commander.direct import candidates
from commander.monitor import probe

SERVICES = ("rdp", "ru", "ssh", "vnc")
SAMPLES = 5
MAX_CANDIDATES = 4

def summarize(samples):
    if not samples or len(samples)>SAMPLES:
        raise ValueError("Invalid sample count")
    success=[s["tcp_connect_ms"] for s in samples if s["reachable"]]
    return {"attempted":len(samples),"succeeded":len(success),
            "success_percent":round(100*len(success)/len(samples),1),
            "min_ms":round(min(success),2) if success else None,
            "median_ms":round(statistics.median(success),2) if success else None,
            "max_ms":round(max(success),2) if success else None,
            "spread_ms":round(max(success)-min(success),2) if len(success)>1 else None}

def diagnose_service(server, identity, token, target, service, local_networks=(),
                     cancel=lambda:False, requester=request, connector=probe,
                     clock=time.monotonic):
    if target==identity or service not in SERVICES:
        raise ValueError("Select another enrolled device and advertised service")
    def guard():
        if cancel(): raise InterruptedError("Diagnostic cancelled")
    guard()
    started=clock()
    try:
        record=requester(server,identity,token,"/v1/lookup",{"identity":target},timeout=3)
    except urllib.error.HTTPError as e:
        if e.code==404: return {"reason":"offline_or_unknown","lookup_ms":round((clock()-started)*1000,2)}
        raise
    lookup_ms=round((clock()-started)*1000,2)
    guard()
    if record.get("identity")!=target or record.get("online") is not True:
        return {"reason":"offline_or_unknown","lookup_ms":lookup_ms}
    port=record.get("services",{}).get(service)
    if type(port) is not int or not 1<=port<=65535:
        return {"reason":"service_unavailable","lookup_ms":lookup_ms}
    eligible=candidates(record,local_networks)
    selection_attempts=[]
    result={"lookup_ms":lookup_ms,"service":service,"port":port,
            "eligible_candidates":len(eligible),"selection_attempts":selection_attempts}
    for address in eligible[:MAX_CANDIDATES]:
        guard()
        first=connector([address],port,timeout=2)
        selection_attempts.append({"address":address,"reachable":bool(first.get("reachable"))})
        if not first.get("reachable"): continue
        samples=[{"reachable":True,"tcp_connect_ms":first["tcp_connect_ms"]}]
        for _ in range(SAMPLES-1):
            guard()
            measurement=connector([address],port,timeout=2)
            samples.append({"reachable":bool(measurement.get("reachable")),
                            "tcp_connect_ms":measurement.get("tcp_connect_ms")})
        guard()
        ip=ipaddress.ip_address(address)
        local=any(ip.version==n.version and ip in n for n in
                  (ipaddress.ip_network(s,strict=False) for s in local_networks))
        return dict(result,reason="measured",address=address,family="IPv"+str(ip.version),
                    candidate_scope="locally attached subnet" if local else "global address",
                    samples=samples,summary=summarize(samples))
    guard()
    return dict(result,reason="no_direct_route")
