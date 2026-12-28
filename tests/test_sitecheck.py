"""Validation is always strict. These tests do not open a network socket."""

import contextlib
import hashlib
import io
import json
from pathlib import Path
import ssl
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import sitecheck as sc


class Diagnostics(unittest.TestCase):
    def setUp(self):
        self.ctx = ssl.create_default_context()
        self.host = sc.ENDPOINTS[0]
        client = patch.object(sc.http.client, "HTTPSConnection")
        self.dial = client.start()
        self.addCleanup(client.stop)
        self.conn = self.dial.return_value
        self.conn.sock.getpeercert.side_effect = lambda binary_form=False: (
            b"fixture" if binary_form else {"issuer": ((("commonName", "test\n\x1b[2J"),),)}
        )
        self.conn.sock.version.return_value = "TLSv1.3"

    def test_no_user_content(self):
        row = sc.check(self.host, 7890, self.ctx)
        self.dial.assert_called_once_with("127.0.0.1", 7890, context=self.ctx, timeout=5)
        self.conn.set_tunnel.assert_called_once_with(self.host, 443)
        self.conn.request.assert_not_called()
        self.conn.close.assert_called_once()
        self.assertNotIn("\n", row["issuer"])
        self.assertNotIn("\x1b", row["issuer"])
        self.assertEqual(row["sha256"], hashlib.sha256(b"fixture").hexdigest())
        self.assertEqual(row["status"], "valid")

    def test_fixed_hosts_and_strict_tls(self):
        with self.assertRaises(ValueError):
            sc.check("example.org", None, self.ctx)
        for p in [0, 65536, "8080", False]:
            with self.assertRaises(ValueError):
                sc.check(self.host, p, self.ctx)
        self.ctx.check_hostname = False
        with self.assertRaises(ValueError):
            sc.check(self.host, None, self.ctx)
        self.dial.assert_not_called()

    def test_failure_is_not_retried_without_verification(self):
        for exc, category in [
            (ssl.SSLCertVerificationError("invalid"), "invalid"),
            (ssl.SSLError("TLS"), "handshake"),
            (TimeoutError(), "network"),
        ]:
            with self.subTest(exc=type(exc)):
                self.conn.reset_mock()
                self.conn.connect.side_effect = exc
                row = sc.check(self.host, None, self.ctx)
                self.assertEqual(category, row["status"])
                self.conn.connect.assert_called_once()
                self.conn.request.assert_not_called()
                self.conn.set_tunnel.assert_not_called()
                self.conn.close.assert_called_once()

    def test_summary_when_one_handshake_fails(self):
        def one(h, port, ctx):
            return {"host": h, "status": "network" if h == self.host else "valid"}
        out = io.StringIO()
        with patch.object(sc, "check", side_effect=one), contextlib.redirect_stdout(out):
            self.assertFalse(sc.report(structured=True))
        data = json.loads(out.getvalue())
        self.assertFalse(data["ok"])
        self.assertEqual(8, len(data["checks"]))
        self.assertEqual(data["source"], "host")


if __name__ == "__main__":
    unittest.main()
