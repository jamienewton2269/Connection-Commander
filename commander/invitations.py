"""Local administrator invitation store; no public invitation issuance."""
import hashlib
import re
import secrets
import sqlite3
import time
from contextlib import closing

def digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()

class Enrollment:
    def __init__(self, path, clock=time.time):
        self.path, self.clock = path, clock
        with closing(self.connect()) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS enrollment_devices (identity TEXT PRIMARY KEY, owner TEXT NOT NULL, digest TEXT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0)")
            db.execute("CREATE TABLE IF NOT EXISTS enrollment_invites (digest TEXT PRIMARY KEY, identity TEXT NOT NULL, owner TEXT NOT NULL, expires REAL NOT NULL)")

    def connect(self):
        return sqlite3.connect(self.path, timeout=5)

    def issue(self, owner, identity, reserved=()):
        for value in (owner, identity):
            if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", value):
                raise ValueError("invalid identity")
        if identity in reserved:
            raise ValueError("identity already registered")
        invitation = secrets.token_urlsafe(32)
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM enrollment_invites WHERE expires <= ?", (self.clock(),))
            if db.execute("SELECT 1 FROM enrollment_devices WHERE identity=?", (identity,)).fetchone():
                raise ValueError("identity already registered")
            db.execute("DELETE FROM enrollment_invites WHERE identity=?", (identity,))
            db.execute("INSERT INTO enrollment_invites VALUES (?,?,?,?)", (digest(invitation), identity, owner, self.clock()+300))
        return invitation

    def redeem(self, invitation, reserved=()):
        if not isinstance(invitation, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", invitation):
            raise PermissionError("invalid invitation")
        token = secrets.token_urlsafe(32)
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT identity,owner FROM enrollment_invites WHERE digest=? AND expires>?", (digest(invitation), self.clock())).fetchone()
            if row is None:
                raise PermissionError("invalid invitation")
            identity, owner = row
            if identity in reserved:
                raise PermissionError("identity unavailable")
            db.execute("INSERT INTO enrollment_devices(identity,owner,digest) VALUES (?,?,?)", (identity,owner,digest(token)))
            db.execute("DELETE FROM enrollment_invites WHERE digest=?", (digest(invitation),))
        return {"identity": identity, "token": token}

    def credential(self, identity):
        with closing(self.connect()) as db:
            return db.execute("SELECT owner,digest FROM enrollment_devices WHERE identity=? AND revoked=0", (identity,)).fetchone()

    def revoke(self, identity):
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT owner FROM enrollment_devices WHERE identity=?", (identity,)).fetchone()
            db.execute("UPDATE enrollment_devices SET revoked=1 WHERE identity=?", (identity,))
            if row and db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='devices'").fetchone():
                db.execute("DELETE FROM devices WHERE identity=? AND owner=?", (identity,row[0]))
            db.execute("DELETE FROM enrollment_invites WHERE identity=?", (identity,))
