"""Conservative read-only network identification and switching decisions."""
import json
import subprocess
from commander.profiles import validate

def inspect_client(executable="tailscale",socket_path=None):
    args=[executable]
    if socket_path: args.extend(["--socket",socket_path])
    try:
        result=subprocess.run(args+["status","--json"],capture_output=True,text=True,timeout=10,check=True)
        status=json.loads(result.stdout)
        state=status.get("BackendState","Unknown")
        # Tailnet name and MagicDNS suffix are not proof of broker identity.
        return {"state":state,"broker":None}
    except (OSError,ValueError,subprocess.SubprocessError):
        return {"state":"Unknown","broker":None}

def decision(current, target, verified=False):
    target=validate("Target",target)["server"]
    if not verified: return "verify_target"
    state=current.get("state")
    if state=="NeedsLogin": return "confirm_enrollment"
    if state!="Running": return "blocked_unknown_state"
    broker=current.get("broker")
    if not broker: return "blocked_unknown_broker"
    try: broker=validate("Current",broker)["server"]
    except ValueError: return "blocked_unknown_broker"
    return "retain" if broker==target else "confirm_switch"
