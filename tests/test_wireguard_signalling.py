import base64
import unittest
from commander.ice_policy import validate_wireguard_public_key
from commander.ice_signalling import Signalling

A = base64.b64encode(b"a"*32).decode()
B = base64.b64encode(b"b"*32).decode()

class WireGuardSignallingTests(unittest.TestCase):
    def test_public_key_validation(self):
        self.assertEqual(validate_wireguard_public_key(A), A)
        for invalid in ("", "not-a-key", base64.b64encode(bytes(32)).decode(),
                        A[:-1], A[:-2]+"==", None):
            with self.assertRaises(ValueError):
                validate_wireguard_public_key(invalid)

    def test_session_bound_immutable_public_keys(self):
        s = Signalling()
        k = s.create("owner", "a", "b", lambda owner, target: True)
        s.publish("owner", "a", k, "wireguard_key", A)
        s.publish("owner", "a", k, "wireguard_key", A)
        self.assertEqual(s.poll("owner", "b", k), [{"kind":"wireguard_key","value":A}])
        self.assertEqual(s.poll("owner", "a", k), [])
        with self.assertRaises(ValueError):
            s.publish("owner", "a", k, "wireguard_key", B)
        with self.assertRaises(PermissionError):
            s.poll("other", "b", k)
        with self.assertRaises(PermissionError):
            s.publish("owner", "c", k, "wireguard_key", B)
        s.publish("owner", "b", k, "wireguard_key", B)
        self.assertEqual(s.poll("owner", "a", k), [{"kind":"wireguard_key","value":B}])
