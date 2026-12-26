"""Local private inventory; never store credentials in this database."""
import argparse
import ipaddress
import json
import sqlite3
from pathlib import Path

def connect(path):
    if str(path) == ':memory:':
        db = sqlite3.connect(':memory:')
    else:
        path = Path(path).expanduser()
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if not path.exists():
            path.touch(mode=0o600, exist_ok=True)
        db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    db.executescript("""
    CREATE TABLE IF NOT EXISTS nodes (
      identity TEXT PRIMARY KEY, name TEXT NOT NULL,
      ipv4 TEXT, ipv6 TEXT, updated TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS services (
      identity TEXT REFERENCES nodes(identity) ON DELETE CASCADE,
      name TEXT NOT NULL, port INTEGER CHECK(port BETWEEN 1 AND 65535),
      PRIMARY KEY(identity,name)
    );
    """)
    return db

def address(value, version):
    if value is None:
        return None
    parsed = ipaddress.ip_address(value)
    if parsed.version != version:
        raise ValueError("Incorrect address family")
    return str(parsed)

def upsert(db, identity, name, ipv4=None, ipv6=None):
    if not identity.strip() or not name.strip():
        raise ValueError("Identity and name required")
    with db:
        db.execute("""INSERT INTO nodes(identity,name,ipv4,ipv6)
          VALUES(?,?,?,?) ON CONFLICT(identity) DO UPDATE SET
          name=excluded.name, ipv4=excluded.ipv4, ipv6=excluded.ipv6,
          updated=CURRENT_TIMESTAMP""",
          (identity,name,address(ipv4,4),address(ipv6,6)))

def service(db, identity, name, port):
    with db:
        db.execute("""INSERT INTO services VALUES(?,?,?)
          ON CONFLICT(identity,name) DO UPDATE SET port=excluded.port""",
          (identity,name,port))

def inventory(db):
    result=[]
    for row in db.execute("SELECT * FROM nodes ORDER BY name,identity"):
        node=dict(row)
        node["services"]=[dict(s) for s in db.execute(
            "SELECT name,port FROM services WHERE identity=? ORDER BY name",
            (node["identity"],))]
        result.append(node)
    return result

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--db",default="~/.connection-commander/inventory.sqlite")
    sub=p.add_subparsers(dest="cmd",required=True)
    n=sub.add_parser("node")
    n.add_argument("identity"); n.add_argument("name")
    n.add_argument("--ipv4"); n.add_argument("--ipv6")
    s=sub.add_parser("service")
    s.add_argument("identity"); s.add_argument("name"); s.add_argument("port",type=int)
    sub.add_parser("list")
    a=p.parse_args()
    with connect(a.db) as db:
        if a.cmd=="node": upsert(db,a.identity,a.name,a.ipv4,a.ipv6)
        elif a.cmd=="service": service(db,a.identity,a.name,a.port)
        else: print(json.dumps(inventory(db),indent=2))

if __name__=="__main__":
    main()
