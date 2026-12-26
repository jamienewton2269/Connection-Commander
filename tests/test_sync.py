import tempfile
import unittest
from pathlib import Path
from commander.inventory import connect, inventory, service
from commander.sync import sync

class SyncTests(unittest.TestCase):
    def test_import_and_update(self):
        with tempfile.TemporaryDirectory() as d:
            db=connect(Path(d)/"test.db")
            try:
                s={"Self":{"ID":"a","HostName":"alpha","TailscaleIPs":["100.64.0.1"]},"Peer":{"key":{"ID":"b","HostName":"beta","TailscaleIPs":["100.64.0.2","fd7a:115c:a1e0::2"]}}}
                self.assertEqual(sync(db,s),2)
                service(db,"b","RU",5650)
                s["Peer"]["key"]["TailscaleIPs"]=["100.64.0.3"]
                sync(db,s)
                rows=inventory(db)
                self.assertEqual(len(rows),2)
                self.assertEqual(rows[1]["ipv4"],"100.64.0.3")
                self.assertEqual(rows[1]["services"][0]["port"],5650)
            finally:
                db.close()
    def test_empty_snapshot(self):
        with tempfile.TemporaryDirectory() as d:
            db=connect(Path(d)/"test.db")
            try:
                self.assertEqual(sync(db,{}),0)
            finally:
                db.close()
