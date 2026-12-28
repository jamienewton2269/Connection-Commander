import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from commander.enrollment import Enrollment, digest

class EnrollmentTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = str(Path(self.tmp.name) / "directory.sqlite")
        self.now = 1000
        self.store = Enrollment(self.path, lambda: self.now)

    def test_persistence_and_revocation(self):
        invite = self.store.issue("org", "aurora")
        result = self.store.redeem(invite)
        self.assertEqual(result["identity"], "aurora")
        reopened = Enrollment(self.path)
        self.assertEqual(reopened.credential("aurora"), ("org", digest(result["token"])))
        reopened.revoke("aurora")
        self.assertIsNone(self.store.credential("aurora"))
        with self.assertRaises(PermissionError):
            self.store.redeem(invite)

    def test_expiry(self):
        invite = self.store.issue("org", "sage")
        self.now += 300
        with self.assertRaises(PermissionError):
            self.store.redeem(invite)

    def test_concurrent_redemption(self):
        invite = self.store.issue("org", "sage")
        def redeem(_):
            try:
                return self.store.redeem(invite)
            except PermissionError:
                return None
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(redeem, range(8)))
        self.assertEqual(sum(r is not None for r in results), 1)

    def test_replaced_and_cancelled_invites(self):
        old = self.store.issue("org", "sage")
        new = self.store.issue("org", "sage")
        with self.assertRaises(PermissionError):
            self.store.redeem(old)
        self.store.revoke("sage")
        with self.assertRaises(PermissionError):
            self.store.redeem(new)

    def test_invalid_and_duplicate_identity(self):
        with self.assertRaises(ValueError):
            self.store.issue("org", "bad identity")
        self.store.redeem(self.store.issue("org", "sage"))
        with self.assertRaises(ValueError):
            self.store.issue("other", "sage")
        with self.assertRaises(PermissionError):
            self.store.redeem("invalid")


    def test_static_identity_collision(self):
        with self.assertRaises(ValueError):
            self.store.issue("org","legacy",{"legacy":None})
        invite=self.store.issue("org","legacy")
        with self.assertRaises(PermissionError):
            self.store.redeem(invite,{"legacy":None})
        self.assertIsNone(self.store.credential("legacy"))
        with self.assertRaises(ValueError):
            self.store.issue("org","bad/name")
