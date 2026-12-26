import unittest
from unittest.mock import patch
from commander.network import inspect_client,decision

class NetworkTests(unittest.TestCase):
    target="https://example.com"
    def test_unverified(self):
        self.assertEqual(decision({"state":"NeedsLogin"},self.target),"verify_target")
    def test_unknown(self):
        self.assertEqual(decision({"state":"Running"},self.target,True),"blocked_unknown_broker")
    def test_retain(self):
        self.assertEqual(decision({"state":"Running","broker":self.target},self.target,True),"retain")
    def test_switch(self):
        self.assertEqual(decision({"state":"Running","broker":"https://other.example.com"},self.target,True),"confirm_switch")
    def test_enroll(self):
        self.assertEqual(decision({"state":"NeedsLogin"},self.target,True),"confirm_enrollment")
    def test_stopped(self):
        self.assertEqual(decision({"state":"Stopped"},self.target,True),"blocked_unknown_state")
    @patch("commander.network.subprocess.run")
    def test_no_inference(self,run):
        run.return_value.stdout='{"BackendState":"Running","MagicDNSSuffix":"example.com"}'
        self.assertEqual(inspect_client(),{"state":"Running","broker":None})
    @patch("commander.network.subprocess.run",side_effect=FileNotFoundError)
    def test_missing(self,run):
        self.assertEqual(inspect_client()["state"],"Unknown")
