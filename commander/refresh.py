"""Resilient periodic refresh with bounded backoff and cooperative shutdown."""
import threading
from commander.inventory import connect
from commander.controller import refresh

def run(db_path, stop, notify, interval=15, max_backoff=120,
        executable="tailscale", socket_path=None):
    if not 0<interval<=max_backoff:
        raise ValueError("Invalid refresh intervals")
    delay=interval
    while not stop.is_set():
        db=None
        try:
            db=connect(db_path)
            result=refresh(db,executable,socket_path)
            event={"ok":True,"result":result}
            delay=interval
        except Exception as exc:
            event={"ok":False,"error":type(exc).__name__}
            delay=min(max_backoff,delay*2)
        finally:
            if db is not None:
                db.close()
        notify(event)
        if stop.wait(delay):
            break
