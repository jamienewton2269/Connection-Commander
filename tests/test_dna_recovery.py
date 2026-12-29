import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from tools.dna_recovery import build, restore, verify

@unittest.skipUnless(shutil.which("openssl"),"OpenSSL required for signed DNA test")
class DNARecoveryTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.key=self.root/"sign.pem"
        self.pub=self.root/"verify.pem"
        subprocess.run(["openssl","genpkey","-algorithm","Ed25519","-out",str(self.key)],check=True,capture_output=True)
        subprocess.run(["openssl","pkey","-in",str(self.key),"-pubout","-out",str(self.pub)],check=True,capture_output=True)
        self.seed=build(self.root/"seed",self.key,"test-release")

    def test_recover_second_and_third_generation(self):
        self.key.unlink()
        second=restore(self.seed,self.root/"second",self.pub,"test-release")
        third=restore(second/"dna",self.root/"third",self.pub,"test-release")
        for dest in (second,third):
            config=json.loads((dest/"private/server.json").read_text())
            self.assertEqual(config["credentials"],{})
            self.assertNotIn("cluster",config)
            self.assertEqual(Path(config["database"]).parent,dest/"private")
            self.assertFalse(Path(config["database"]).exists())
            self.assertEqual(set((dest/"private").iterdir()),{dest/"private/server.json"})
            self.assertEqual(verify(dest/"dna",self.pub,"test-release"),verify(self.seed,self.pub,"test-release"))
        self.assertNotEqual((second/"private/server.json").read_bytes(),(third/"private/server.json").read_bytes())
        with self.assertRaises(FileExistsError):
            restore(self.seed,second,self.pub,"test-release")

    def test_tampered_archive_rejected_before_restore(self):
        with (self.seed/"ConnectionCommander.pyz").open("ab") as f:
            f.write(b"corruption")
        target=self.root/"bad"
        with self.assertRaises(ValueError): restore(self.seed,target,self.pub,"test-release")
        self.assertFalse(target.exists())

    def test_wrong_release_or_unexpected_member_rejected(self):
        with self.assertRaises(ValueError): verify(self.seed,self.pub,"wrong")
        (self.seed/"secrets.json").write_text("{}")
        with self.assertRaises(ValueError): verify(self.seed,self.pub,"test-release")

    def test_wrong_signing_key_rejected(self):
        key=self.root/"other.pem"
        pub=self.root/"other.pub"
        subprocess.run(["openssl","genpkey","-algorithm","Ed25519","-out",str(key)],check=True,capture_output=True)
        subprocess.run(["openssl","pkey","-in",str(key),"-pubout","-out",str(pub)],check=True,capture_output=True)
        with self.assertRaises(ValueError): verify(self.seed,pub,"test-release")
