import unittest
import ssl
from pathlib import Path
import tempfile
from unittest.mock import patch,MagicMock
from commander.broker import check,NoRedirect,tls_context

class BrokerTests(unittest.TestCase):
    @patch("commander.broker.urllib.request.build_opener")
    def test_success(self,build):
        response=build.return_value.open.return_value.__enter__.return_value
        response.status=200
        response.read.return_value=b'{"status":"pass"}'
        self.assertEqual(check("https://example.com")["health"],"pass")
        self.assertEqual(build.return_value.open.call_args.args[0].full_url,"https://example.com/health")
    @patch("commander.broker.urllib.request.build_opener")
    def test_bad_health(self,build):
        response=build.return_value.open.return_value.__enter__.return_value
        response.status=200
        response.read.return_value=b'{"status":"fail"}'
        with self.assertRaises(RuntimeError): check("https://example.com")
    @patch("commander.broker.urllib.request.build_opener")
    def test_oversized(self,build):
        response=build.return_value.open.return_value.__enter__.return_value
        response.status=200
        response.read.return_value=b"x"*4097
        with self.assertRaises(RuntimeError): check("https://example.com")
    def test_insecure(self):
        with self.assertRaises(ValueError): check("http://example.com")
    def test_redirect(self):
        self.assertIsNone(NoRedirect().redirect_request(None,None,302,None,None,"https://other.example.com"))

    def test_default_tls_verifies_hostname_and_certificate(self):
        with patch.dict("os.environ", {"COMMANDER_CA_FILE": ""}):
            context=tls_context()
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode,ssl.CERT_REQUIRED)

    @patch("commander.broker.ssl.create_default_context")
    def test_explicit_ca_bundle_is_passed_to_tls(self, create):
        with patch.dict("os.environ", {"COMMANDER_CA_FILE": "/test/explicit-ca.pem"}):
            self.assertIs(tls_context(),create.return_value)
        create.assert_called_once_with(cafile="/test/explicit-ca.pem")

    def test_missing_explicit_ca_fails_closed(self):
        with tempfile.TemporaryDirectory() as d:
            with patch.dict("os.environ", {"COMMANDER_CA_FILE": str(Path(d)/"missing.pem")}):
                with self.assertRaises(OSError):
                    tls_context()
