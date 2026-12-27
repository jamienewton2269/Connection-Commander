"""Direct directory lookup followed by native application launch."""
from commander.direct import resolve
from commander.launch import launch

def connect(server,identity,token,target,service,local_networks=(),username=None):
    if service not in ("ru","rdp","ssh"):
        raise ValueError("Unsupported service")
    result=resolve(server,identity,token,target,service,local_networks)
    if not result.get("reachable"):
        return result
    if result.get("mode")!="direct":
        raise RuntimeError("Non-direct transport prohibited")
    if service=="ru":
        return dict(result,handoff="manual_direct_viewer")
    process=launch(service,result["address"],result["port"],username)
    return dict(result,pid=process.pid)


def connect_native(server,identity,token,target,service,local_networks=(),username=None,ssh_alias=None):
    from commander.native import launch_native
    if service not in ("ru","rdp","ssh","vnc"):
        raise ValueError("Unsupported service")
    result=resolve(server,identity,token,target,service,local_networks)
    if not result.get("reachable"):
        return result
    if result.get("mode")!="direct":
        raise RuntimeError("Non-direct transport prohibited")
    if ssh_alias is not None and service=="ssh":
        process=launch_native(service,result["address"],result["port"],None,ssh_alias)
    else:
        process=launch_native(service,result["address"],result["port"],username)
    return dict(result,pid=process.pid)
