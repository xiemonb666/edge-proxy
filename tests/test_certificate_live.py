"""Offline checks. All sockets, trust store access and certificate files are mocked."""

import contextlib
import io
import ssl
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, call, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import certificates as cert

CFG = {"domain": "unit.example.org", "cert_chain": "/test/chain"}
PEM = ssl.DER_cert_to_PEM_cert(b"leaf").encode()
CHAIN = PEM + ssl.DER_cert_to_PEM_cert(b"intermediate").encode()


class LiveTests(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)

        def mock(obj, name, **kw):
            return self.stack.enter_context(patch.object(obj, name, **kw))

        mock(cert.socket, "getaddrinfo", side_effect=AssertionError("DNS lookup"))
        self.raw = mock(cert.socket, "socket").return_value.__enter__.return_value
        self.trust = mock(ssl.SSLContext, "load_default_certs", autospec=True)
        self.wrap = mock(ssl.SSLContext, "wrap_socket", autospec=True)
        self.peer = self.wrap.return_value.__enter__.return_value
        self.peer.getpeercert.return_value = b"leaf"
        mock(cert, "DEPLOYED").read_bytes.return_value = CHAIN
        self.source = mock(Path, "read_bytes", return_value=CHAIN)
        mock(Path, "is_file", return_value=False)
        self.x509 = mock(
            cert.sp, "check_output",
            return_value=b"notAfter=Jan  1 00:00:00 2099 GMT\nissuer=Example\n",
        )
        self.run = mock(cert.sp, "run", return_value=Mock(returncode=0))
        self.sleep = mock(cert.time, "sleep")

    def test_loopback_sni_and_trusted_leaf(self):
        data = cert.status(CFG)
        self.assertTrue(data["synchronized"])
        self.assertEqual(data["tcp_tls"], "match")
        self.assertEqual(self.x509.call_args.kwargs["input"], CHAIN)
        self.raw.connect.assert_called_once_with(("127.0.0.1", 443))
        timeout = self.raw.settimeout.call_args.args[0]
        self.assertTrue(0 < timeout <= 0.5)
        ctx = self.wrap.call_args.args[0]
        self.assertEqual(ctx.protocol, ssl.PROTOCOL_TLS_CLIENT)
        self.trust.assert_called_once_with(ctx, ssl.Purpose.SERVER_AUTH)
        self.assertTrue(ctx.check_hostname)
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertGreaterEqual(ctx.minimum_version, ssl.TLSVersion.TLSv1_2)
        self.wrap.assert_called_once_with(ctx, self.raw, server_hostname=CFG["domain"])
        self.peer.getpeercert.assert_called_once_with(binary_form=True)
        self.peer.sendall.assert_not_called()

    def test_disk_sync_and_loaded_are_independent(self):
        self.peer.getpeercert.return_value = b"previous"
        data = cert.status(CFG)
        self.assertTrue(data["synchronized"])
        self.assertEqual(data["tcp_tls"], "mismatch")
        self.source.return_value = b"new source"
        self.peer.getpeercert.return_value = b"leaf"
        data = cert.status(CFG)
        self.assertFalse(data["synchronized"])
        self.assertEqual(data["tcp_tls"], "match")
        self.sleep.assert_not_called()

    def test_status_does_not_retry_or_expose_details(self):
        for error, result in [
            (ssl.SSLCertVerificationError("sensitive"), "invalid"),
            (TimeoutError("sensitive"), "unavailable"),
            (ConnectionRefusedError("sensitive"), "unavailable"),
        ]:
            with self.subTest(result=result):
                self.wrap.side_effect = error
                data = cert.status(CFG)
                self.assertEqual(data["tcp_tls"], result)
                self.assertNotIn("sensitive", repr(data))
        self.assertEqual(self.wrap.call_count, 3)
        self.sleep.assert_not_called()

    def test_disk_only_does_not_require_listener(self):
        self.assertEqual(cert.status(CFG, live=False)["tcp_tls"], "skipped")
        self.raw.connect.assert_not_called()

    def test_missing_source_does_not_hide_deployed_status(self):
        self.source.side_effect = FileNotFoundError()
        result = cert.status(CFG)
        self.assertFalse(result["synchronized"])
        self.assertEqual(result["tcp_tls"], "match")
        self.assertIn("2099", result["expires"])

    def test_renew_never_reports_success_for_missing_source(self):
        cfg = dict(CFG, cert_chain="/etc/letsencrypt/live/unit.example.org/fullchain.pem")
        self.source.side_effect = FileNotFoundError()
        output = io.StringIO()
        with contextlib.redirect_stdout(output), self.assertRaisesRegex(RuntimeError, "source missing"):
            cert.renew(cfg)
        self.assertEqual(output.getvalue(), "")
        self.assertEqual(self.run.call_args.args[0][:4], ["certbot", "renew", "--cert-name", cfg["domain"]])
        self.raw.connect.assert_not_called()

    def test_reload_converges(self):
        self.raw.connect.side_effect = [ConnectionRefusedError(), None, None]
        self.peer.getpeercert.side_effect = [b"previous", b"leaf"]
        cert.require_live(CFG)
        self.assertEqual(self.sleep.call_args_list, [call(0.1), call(0.2)])
        self.assertEqual(self.raw.connect.call_count, 3)

    def test_renew_rejects_persistent_stale_listener(self):
        self.peer.getpeercert.return_value = b"previous"
        state = {"managed_by": "certbot", "synchronized": True, "expires": "2099"}
        output = io.StringIO()
        with patch.object(cert, "status", return_value=state) as read, \
                contextlib.redirect_stdout(output), self.assertRaisesRegex(RuntimeError, "mismatch"):
            cert.renew(CFG)
        self.assertEqual(output.getvalue(), "")
        self.assertEqual(read.call_args_list, [call(CFG, live=False)] * 2)
        self.assertEqual(self.raw.connect.call_count, 6)
        self.run.assert_called_once()


if __name__ == "__main__":
    unittest.main()
