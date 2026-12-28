"""Optional local OpenSSH aliases indexed by enrolled device identity."""
import json
import re
from pathlib import Path

def validate_alias(value):
    if not isinstance(value,str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}",value):
        raise ValueError("Invalid local SSH alias")
    return value

def load_aliases(config_path):
    p=Path(config_path).expanduser().parent/"ssh-aliases.json"
    if not p.exists():
        return {}
    if p.stat().st_size>32768:
        raise ValueError("SSH alias file too large")
    data=json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(data,dict) or len(data)>256:
        raise ValueError("Invalid SSH alias map")
    for ident,alias in data.items():
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,128}",ident):
            raise ValueError("Invalid device identity")
        validate_alias(alias)
    return data
