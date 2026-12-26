import unittest
from unittest.mock import patch,MagicMock
from commander.broker import check,NoRedirect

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
