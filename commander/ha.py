"""Opt-in direct directory HA pilot: trusted static membership, bounded presence gossip."""
import concurrent.futures
import hashlib
import hmac
import json
import math
import re
import threading
import sqlite3
import time
import urllib.error
import urllib.request
from contextlib import closing
from commander.broker import NoRedirect, tls_context
from commander.profiles import validate
from commander.directory import open_directory, report

PATH = "/v1/cluster/presence"
MAX_NODES = 8
MAX_DEVICES = 4096
PAGE = 16
TTL = 90
ID = re.compile(r"[A-Za-z0-9._-]{1,128}")
KEY = re.compile(r"[0-9a-f]{64}")


def origin(value):
    return validate("Cluster member", value)["server"]


class BrokerPool:
    """Explicitly configured trust list; never forwards credentials to discovered URLs."""
    def __init__(self, primary, alternatives):
        if not isinstance(alternatives, list) or not 1 <= len(alternatives) < MAX_NODES:
            raise ValueError("Configure one to seven alternate brokers")
        self.origins = tuple(origin(v) for v in [primary, *alternatives])
        if len(set(self.origins)) != len(self.origins):
            raise ValueError("Duplicate broker")
        self.preferred = self.origins[0]
        self.lock = threading.Lock()

    def call(self, transport, identity, token, path, data, timeout):
        if path not in ("/v1/report", "/v1/list", "/v1/lookup"):
            raise ValueError("Choose one explicit broker for non-replicated signalling")
        def invoke(url):
            return transport(url, identity, token, path, data, timeout)
        if path == "/v1/report":
            # A failed member must not prevent other members receiving presence.
            with concurrent.futures.ThreadPoolExecutor(max_workers=len(self.origins)) as pool:
                jobs = {pool.submit(invoke, url): url for url in self.origins}
                successful = []
                for job in concurrent.futures.as_completed(jobs):
                    try:
                        if job.result().get("ok") is True:
                            successful.append(jobs[job])
                    except (OSError, ValueError):
                        pass
            if not successful:
                raise ConnectionError("No directory accepted report")
            return {"ok": True, "brokers_available": len(successful)}
        with self.lock:
            order = (self.preferred, *(v for v in self.origins if v != self.preferred))
        last = None
        for url in order:
            try:
                value = invoke(url)
            except urllib.error.HTTPError as exc:
                # Never bypass an authentication/authorization or other application denial.
                if exc.code not in (502, 503, 504):
                    raise
                last = exc
                continue
            except OSError as exc:
                last = exc
                continue
            with self.lock:
                self.preferred = url
            return value
        raise ConnectionError("All configured directories unavailable") from last


class PresenceCluster:
    """All participants are trusted with endpoint metadata. Static pilot only."""
    def __init__(self, path, credentials, config):
        if not isinstance(config, dict) or set(config) != {"id", "peers"}:
            raise ValueError("Invalid cluster config")
        self.id = config["id"]
        if not isinstance(self.id, str) or not ID.fullmatch(self.id):
            raise ValueError("Invalid cluster identity")
        peers = config["peers"]
        if not isinstance(peers, dict) or not 1 <= len(peers) < MAX_NODES or self.id in peers:
            raise ValueError("Invalid cluster peers")
        self.peers = {}
        for ident, peer in peers.items():
            if not ID.fullmatch(ident) or not isinstance(peer, dict) or set(peer) != {"origin", "key"} or not isinstance(peer["key"], str) or not KEY.fullmatch(peer["key"]):
                raise ValueError("Invalid cluster peer")
            self.peers[ident] = (origin(peer["origin"]), bytes.fromhex(peer["key"]))
        if len({p[0] for p in self.peers.values()}) != len(peers) or len({p[1] for p in self.peers.values()}) != len(peers):
            raise ValueError("Each peer needs a distinct origin and pairwise key")
        if not isinstance(credentials, dict) or not 1 <= len(credentials) <= MAX_DEVICES:
            raise ValueError("Invalid static membership")
        self.credentials = {}
        for ident, entry in credentials.items():
            if not ID.fullmatch(ident) or not isinstance(entry, (tuple, list)) or len(entry) != 2 or not ID.fullmatch(entry[0]) or not KEY.fullmatch(entry[1]):
                raise ValueError("Invalid static membership entry")
            self.credentials[ident] = list(entry)
        self.policy = json.dumps(self.credentials,sort_keys=True,separators=(",",":")).encode()
        self.path = path
        # Refuse to silently migrate invitation-managed identities or revocations.
        with closing(open_directory(path)) as db, db:
            for table in ("enrollment_devices","enrollment_invites"):
                if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone() and db.execute("SELECT 1 FROM "+table+" LIMIT 1").fetchone():
                    raise ValueError("Cluster pilot requires a fresh static-membership database")
            # An existing pilot DB must never silently accept a new membership policy.
            db.execute("CREATE TABLE IF NOT EXISTS cluster_policy (slot INTEGER PRIMARY KEY CHECK(slot=1), fingerprint TEXT NOT NULL)")
            fingerprint=hashlib.sha256(self.policy).hexdigest()
            previous=db.execute("SELECT fingerprint FROM cluster_policy WHERE slot=1").fetchone()
            if previous is None:
                if db.execute("SELECT 1 FROM devices LIMIT 1").fetchone():
                    raise ValueError("Use a fresh dedicated cluster database")
                db.execute("INSERT INTO cluster_policy VALUES (1,?)",(fingerprint,))
            elif not hmac.compare_digest(previous[0],fingerprint):
                raise ValueError("Static membership changed; recreate the pilot database")

    def proof(self, key, caller, receiver):
        # Bind direction and identical static membership to this TLS-only credential.
        return hmac.new(key, b"CC-HA1\0"+caller.encode()+b"\0"+receiver.encode()+b"\0"+self.policy, hashlib.sha256).hexdigest()

    def authorized(self, caller, proof):
        peer = self.peers.get(caller)
        return bool(peer and isinstance(proof,str) and hmac.compare_digest(proof,self.proof(peer[1],caller,self.id)))

    def page(self, after, now=None):
        if not isinstance(after,str) or (after and not ID.fullmatch(after)):
            raise ValueError("Invalid cursor")
        now = time.time() if now is None else now
        with closing(open_directory(self.path)) as db:
            rows = db.execute("SELECT identity,owner,name,addresses,services,seen FROM devices WHERE identity>? AND seen>=? AND seen<=? ORDER BY identity LIMIT ?",(after,now-TTL,now,PAGE+1)).fetchall()
        return {"records":[dict(identity=i,owner=o,name=n,addresses=json.loads(a),services=json.loads(s),seen=t) for i,o,n,a,s,t in rows[:PAGE]],"next":rows[PAGE-1][0] if len(rows)>PAGE else None}

    def merge(self, records, now=None):
        now = time.time() if now is None else now
        if not isinstance(records,list) or len(records)>PAGE:
            raise ValueError("Invalid replica page")
        with closing(open_directory(self.path)) as db:
            for item in records:
                ident, owner, seen = item["identity"], item["owner"], item["seen"]
                if self.credentials.get(ident, [None])[0] != owner:
                    raise PermissionError("Unknown cluster membership")
                if type(seen) not in (float,int) or not math.isfinite(seen) or seen < now-TTL or seen > now:
                    continue
                report(db,owner,ident,item["name"],item["addresses"],item["services"],now=seen,replica=True)

    def pull_page(self, ident, after):
        url,key=self.peers[ident]
        req=urllib.request.Request(url+PATH,data=json.dumps({"after":after}).encode(),headers={"Content-Type":"application/json","X-Cluster-ID":self.id,"Authorization":"Cluster "+self.proof(key,self.id,ident)},method="POST")
        opener=urllib.request.build_opener(NoRedirect(),urllib.request.HTTPSHandler(context=tls_context()))
        with opener.open(req,timeout=3) as response:
            raw=response.read(65537)
            if len(raw)>65536:
                raise ValueError("Oversized replica page")
            return json.loads(raw)

    def sync_peer(self, ident, fetch=None):
        fetch=fetch or self.pull_page
        after=""
        for _ in range(MAX_DEVICES//PAGE+1):
            page=fetch(ident,after)
            records=page["records"]
            if not isinstance(records,list) or len(records)>PAGE:
                raise ValueError("Invalid replica page")
            for record in records:
                if not ID.fullmatch(record["identity"]) or record["identity"]<=after:
                    raise ValueError("Invalid replica ordering")
                after=record["identity"]
            self.merge(records)
            if page["next"] is None:
                return
            if not records or page["next"]!=after:
                raise ValueError("Invalid replica cursor")
        raise ValueError("Replica size exceeded")

    def run(self, stop, interval=5):
        while not stop.is_set():
            for ident in self.peers:
                if stop.is_set():
                    return
                try:
                    self.sync_peer(ident)
                except (OSError, ValueError, KeyError, TypeError, sqlite3.Error):
                    # A failed member does not stop the rest; no stale lease renewal.
                    continue
            stop.wait(interval)
