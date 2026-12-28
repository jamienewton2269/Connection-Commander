"""Authenticated paginated device list for the local controller."""
import math
import re
from commander.agent import request
from commander.enrollment import service_map

def fetch_devices(server, identity, token):
    records=[]
    after=""
    for _ in range(256):
        result=request(server,identity,token,"/v1/list",{"after":after})
        page=result["devices"]
        if not isinstance(page,list) or len(page)>16:
            raise ValueError("Invalid directory page")
        for item in page:
            device=item["identity"]
            if not isinstance(device,str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}",device) or device<=after:
                raise ValueError("Invalid directory ordering")
            if not isinstance(item["name"],str) or not 1<=len(item["name"])<=128:
                raise ValueError("Invalid name")
            if type(item["online"]) is not bool or type(item["last_seen"]) not in (int,float) or not math.isfinite(item["last_seen"]) or not 0<=item["last_seen"]<=253402300799:
                raise ValueError("Invalid presence")
            services=service_map(item["services"])
            records.append(dict(identity=device,name=item["name"],online=item["online"],last_seen=item["last_seen"],services=services))
            after=device
        cursor=result["next"]
        if cursor is None:
            return records
        if not page or cursor!=after:
            raise ValueError("Invalid page cursor")
    raise ValueError("Directory size limit exceeded")
