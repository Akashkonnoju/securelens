import unittest
from unittest.mock import patch, MagicMock
from tools.collect import parse_origin, redact_cookie, collect

class CollectorTests(unittest.TestCase):
    def test_origin(self):
        self.assertEqual(parse_origin("https://example.com/"), "example.com")
    def test_reject_invalid_targets(self):
        for target in ["http://example.com", "https://example.com/path", "https://user:pass@example.com",
                       "https://example.com?token=secret", "https://example.com:444", "https://127.0.0.1",
                       "https://localhost", "https://example.com/#x", "https://example.com/\n"]:
            with self.subTest(target=target), self.assertRaises(ValueError):
                parse_origin(target)
    def test_redaction(self):
        self.assertEqual(redact_cookie("auth=secret; Path=/; Domain=example.com; Secure; HttpOnly; SameSite=Lax"),
                         "example=REDACTED; Secure; HttpOnly; SameSite=Lax")
    @patch("tools.collect.http.client.HTTPSConnection")
    def test_collects_one_head_no_redirect_and_redacts(self, mock_connection):
        conn = mock_connection.return_value
        conn.sock.getpeercert.return_value = {"notAfter":"Jan 1 00:00:00 2030 GMT"}
        conn.sock.version.return_value = "TLSv1.3"
        response = conn.getresponse.return_value
        response.status = 302
        response.getheaders.return_value = [("Location","https://other.example/"),("Set-Cookie","name=secret; Secure"),
                                            ("Content-Security-Policy","script-src 'nonce-abc123'"),("Authorization","secret")]
        output, info = collect("https://example.com")
        conn.request.assert_called_once()
        self.assertEqual(conn.request.call_args.args,("HEAD","/"))
        self.assertIn("HTTP/1.1 302",output)
        self.assertNotIn("secret", output)
        self.assertNotIn("Location",output)
        self.assertNotIn("abc123", output)
        self.assertIn("TLSv1.3",info)
        conn.close.assert_called_once()
    @patch("tools.collect.http.client.HTTPSConnection")
    def test_close_on_error(self, mock_connection):
        conn = mock_connection.return_value
        conn.connect.side_effect = OSError("refused")
        with self.assertRaises(OSError):
            collect("https://example.com")
        conn.close.assert_called_once()

if __name__ == "__main__":
    unittest.main()
