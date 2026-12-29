"""Offline installer checks with synthetic settings. Never enter the deployment path."""

import contextlib
import io
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from generate import validate_domain
import release

ROOT = Path(__file__).resolve().parents[1]

with patch.dict(sys.modules, {k: Mock() for k in ("fcntl", "pwd", "grp")} if os.name != "posix" else {}):
    import setup as installer


class InstallTests(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.config = Mock()
        self.config.exists.return_value = False
        self.creds = Mock()
        self.creds.is_file.return_value = True
        ledger = Mock()
        ledger.exists.return_value = False
        self.ledger = ledger
        etc = Mock()
        etc.is_symlink.return_value = False
        stack.enter_context(patch.multiple(installer, CONFIG=self.config, CREDS=self.creds, ETC=etc))
        stack.enter_context(patch.object(installer.meter, "LEDGER", ledger))
        stack.enter_context(patch.object(installer.meter, "existing", side_effect=AssertionError))
        stack.enter_context(patch.object(installer.os, "geteuid", create=True, return_value=0))
        stack.enter_context(patch.dict(installer.os.environ, {}, clear=True))
        stack.enter_context(patch.object(Path, "exists", return_value=False))
        stack.enter_context(patch.object(installer.shutil, "which", return_value=None))
        stack.enter_context(patch.object(installer.sp, "run", side_effect=AssertionError))
        stack.enter_context(patch.object(installer, "deploy", side_effect=AssertionError))
        self.cmd = stack.enter_context(patch.object(installer, "cmd", return_value=""))
        self.dns = stack.enter_context(
            patch.object(installer.socket, "gethostbyname", return_value="192.0.2.1"))
        self.nic = stack.enter_context(
            patch.object(installer.socket, "if_nametoindex", return_value=1))

    def run_preflight(self, *args):
        buf = io.StringIO()
        with patch.object(sys, "argv", ["setup.py", "--preflight", *args]), \
                contextlib.redirect_stdout(buf):
            installer.main()
        return buf.getvalue()

    def fresh(self, domain, *args):
        return self.run_preflight("--interface", "eth0", "--ipv6", "", "--cert-chain",
                                  "/test/chain", "--cert-key", "/test/key", *args, "--", domain)

    def test_canonical_name_and_dns_label_bounds(self):
        self.assertEqual(self.fresh("Edge.Example.ORG."), "edge.example.org\n")
        self.dns.assert_called_once_with("edge.example.org")
        longest = ".".join(["a" * 63] * 3 + ["b" * 61])
        validate_domain(longest)
        for bad in ("edge..org", "-a.example.org", "a-.org", "x.org-", "edge.org..",
                    "a.1a", "a.x", "a" * 64 + ".org", longest + "b", "K.example.org"):
            with self.subTest(domain=bad), self.assertRaises(ValueError):
                self.fresh(bad)
        self.assertEqual(self.dns.call_count, 1)

    def test_invalid_inputs_fail_before_package_changes(self):
        shell = (ROOT / "install.sh").read_text(encoding="utf-8")
        check = shell.index("src/setup.py --preflight")
        for step in ("apt-get update", "certbot certonly", "curl --proto", "dpkg -i"):
            self.assertLess(check, shell.index(step))
        for args in [("--label", "auto"), ("--ssh-port", "443"), ("--lanes", "11"),
                     ("--cap-gb", "2000"), ("--ipv4", "bad"), ("--lane-mbps", "0")]:
            with self.subTest(args=args), self.assertRaises(ValueError):
                self.fresh("edge.example.org", *args)
        self.nic.side_effect = OSError()
        with self.assertRaisesRegex(ValueError, "interface"):
            self.fresh("edge.example.org")
        with self.assertRaisesRegex(ValueError, "interface"):
            self.run_preflight("--", "edge.example.org")

    def test_update_requires_same_domain_and_existing_state(self):
        self.config.exists.return_value = True
        cfg = dict(domain="edge.example.org", ipv4="192.0.2.1", ipv6="", label="Lab",
                   interface="eth0", lanes=6, lane_mbps=153, ssh_ports=[22],
                   client_bytes=1000, test_bytes=100, wire_bytes=2000,
                   cert_chain="/test/chain", cert_key="/test/key")
        with patch.object(installer, "load", return_value=cfg):
            for name in ("", "EDGE.Example.org."):
                self.assertEqual(self.run_preflight("--", name), "edge.example.org\n")
            with self.assertRaisesRegex(ValueError, "differs"):
                self.run_preflight("--", "other.example.org")
            self.ledger.is_file.return_value = False
            with self.assertRaisesRegex(RuntimeError, "Repair"):
                self.run_preflight("--", "")
        self.cmd.assert_not_called()
        self.dns.assert_not_called()

    def test_archive_and_install_require_complete_source_tree(self):
        with patch.object(release, "FILES", ("assets/index.html",)):
            for target in ("assets", "index.html"):
                with self.subTest(target=target), patch.object(
                        Path, "is_symlink", lambda p: p.name == target):
                    with self.assertRaisesRegex(RuntimeError, "Unsafe release input"):
                        release.archive()
                    with self.assertRaisesRegex(RuntimeError, "Unsafe release input"):
                        self.fresh("edge.example.org")
            with patch.object(Path, "is_file", return_value=False):
                with self.assertRaisesRegex(RuntimeError, "Missing release input"):
                    self.fresh("edge.example.org")
        self.dns.assert_not_called()


if __name__ == "__main__":
    unittest.main()
