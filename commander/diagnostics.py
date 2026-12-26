"""Bounded, structured local diagnostics with allowlisted event fields."""
import json
import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path
from datetime import datetime, timezone

EVENTS={"refresh_ok","refresh_failed","connection_ok","connection_failed","startup","shutdown"}
ERRORS={"RuntimeError","TimeoutExpired","OSError","ConnectionError","TimeoutError","CalledProcessError","JSONDecodeError","ValueError","Other"}

class Diagnostics:
    def __init__(self,path,max_bytes=1048576,backups=4):
        path=Path(path).expanduser()
        path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        path.touch(mode=0o600,exist_ok=True)
        self.handler=RotatingFileHandler(path,maxBytes=max_bytes,backupCount=backups,encoding="utf-8")
    def record(self,event,*,count=None,error=None):
        if event not in EVENTS:
            raise ValueError("Unknown diagnostic event")
        data={"time":datetime.now(timezone.utc).isoformat(),"event":event}
        if count is not None:
            if type(count) is not int or count<0:
                raise ValueError("Invalid count")
            data["count"]=count
        if error is not None:
            data["error"]=error if error in ERRORS else "Other"
        self.handler.handle(logging.LogRecord("commander",logging.INFO,"",0,json.dumps(data),(),None))
    def refresh_event(self,event):
        if event.get("ok"):
            self.record("refresh_ok",count=event["result"]["imported"])
        else:
            self.record("refresh_failed",error=event.get("error","Other"))
    def close(self):
        self.handler.close()
