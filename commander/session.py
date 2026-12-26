"""Guarded broker-scoped operations. Identity must come from a trusted client reader."""
from commander.scopes import active_storage
from commander.inventory import connect
from commander.controller import refresh,connect_service
from commander.ru import prepare

class ScopedSession:
    def __init__(self,root,selected,reader,executable="tailscale",socket_path=None):
        self.root=root
        self.selected=selected
        self.reader=reader
        self.executable=executable
        self.socket_path=socket_path

    def paths(self):
        current=self.reader()
        if current.get("state")!="Running":
            raise RuntimeError("Client not running")
        return active_storage(self.root,self.selected,current.get("broker"))

    def refresh(self):
        db=connect(self.paths()["inventory"])
        try: return refresh(db,self.executable,self.socket_path)
        finally: db.close()

    def connect(self,identity,name,username=None):
        db=connect(self.paths()["inventory"])
        try:
            return prepare(db,identity) if name=="ru" else connect_service(db,identity,name,username)
        finally: db.close()
