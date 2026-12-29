"""Offline fixtures only. Never run SSH, a real launcher action, a GUI or a proxy."""

import argparse
import base64
from copy import deepcopy
import hashlib
import importlib.util
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))
import build_kit as kit  # noqa: E402

ROOT = kit.PROJECT
IP = "192.0.2.123"
IP6 = "2001:db8::123"
DOMAIN = "edge.example.org"
LOGIN = "operator"
HOSTS = IP.encode() + b" ssh-ed25519 " + base64.b64encode(
    b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + bytes(range(32))
)


def module(path):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Kit(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory(dir=HERE)
        self.addCleanup(work.cleanup)
        self.base = Path(work.name)
        self.pin = self.base / "known_hosts"
        self.pin.write_bytes(HOSTS + b"\r\n")
        self.output = self.base / "临时 20% ! ^ (A & B)"
        for name in ("socket", "getaddrinfo"):
            guard = patch.object(socket, name, side_effect=AssertionError("unexpected network access"))
            guard.start()
            self.addCleanup(guard.stop)

    def generate(self, **options):
        args = dict(project=ROOT, ipv4=IP, domain=DOMAIN, user=LOGIN, console=False)
        args.update(options)
        kit.build(self.output, self.pin, **args)
        return self.output

    def test_record(self):
        for suffix in (b"", b"\n", b"\r\n"):
            self.assertEqual(kit.known_hosts(HOSTS + suffix, IP), HOSTS + b"\n")
        for record in (b"", HOSTS + b"\n\n", HOSTS + b" comment", HOSTS + b"\n" + HOSTS,
                       HOSTS.replace(b"ssh-ed25519", b"ssh-rsa"), HOSTS[:-2], HOSTS[:-68] + b"A"*68,
                       HOSTS.replace(IP.encode(), b"192.0.2.1"), HOSTS.replace(IP.encode(), b"*"),
                       b"\xef\xbb\xbf" + HOSTS, b"@revoked " + HOSTS):
            with self.assertRaises(kit.BuildError):
                kit.known_hosts(record, IP)

    def test_reject_before_publish(self):
        for key, values in {
            "user": ["-arg", "x&y", "name!", "a\r\nb", "%TEMP%", "user@host", "测试", "u"*33],
            "ipv4": ["::1", "127.0.0.1", IP + ":22", IP + " ", "0.0.0.0", "192.0.2.1"],
            "ipv6": ["ff02::1", "fe80::1%3", IP, "::", "::ffff:192.0.2.1"],
            "domain": ["localhost", "x.example:80", "a.b/secret", "a..b", "a.123", "x.\norg",
                       "https://example.org", "a&b.example", "中文.example", "a"*64 + ".com"],
            "python_dir": ["relative", r"\\example\share", r"C:\A;B", r"C:\%TEMP%", r"D:\..\dir",
                           r"C:\Python&extra", 'D:\\p"q', "C:\\x\ncmd", r"C:\NUL"],
        }.items():
            for value in values:
                with self.subTest(key=key, value=value), self.assertRaises(kit.BuildError):
                    self.generate(**{key: value})
                self.assertFalse(self.output.exists())
        with patch.object(kit, "compile_console", side_effect=kit.BuildError("mock failure")):
            with self.assertRaises(kit.BuildError):
                self.generate(console=True)
        self.assertFalse(self.output.exists())
        self.output.mkdir()
        with self.assertRaises(kit.BuildError):
            self.generate()
        self.assertEqual(list(self.output.iterdir()), [])

    def test_contents(self):
        out = self.generate(ipv6=IP6, python_dir=r"D:\公共 程序\Python (环境)")
        personal = out / "personal"
        self.assertEqual((personal / "known_hosts").read_bytes(), HOSTS + b"\n")
        self.assertEqual(list((out / "keys").iterdir()), [])
        self.assertFalse((personal / "fetch.py").exists())
        self.assertEqual(len(list(out.glob("*.cmd"))), 8)
        self.assertFalse((out / "EdgeConsole.exe").exists())
        for cmd in out.glob("*.cmd"):
            data = cmd.read_bytes()
            self.assertTrue(data.startswith(b"@echo off\r\n"))
            self.assertNotIn(b"\n", data.replace(b"\r\n", b""))
            text = data.decode("utf-8")
            self.assertNotIn("@@", text)
            self.assertIn("EDGE_CONSOLE", text)
            if cmd.stem in kit.REMOTE:
                for token in ("-F NUL", "StrictHostKeyChecking=yes", "HostKeyAlgorithms=ssh-ed25519",
                              "UpdateHostKeys=no", "UserKnownHostsFile=./personal/known_hosts",
                              "IdentityAgent=none", "ForwardAgent=no", "./keys/edge.pem", LOGIN + "@" + IP):
                    self.assertIn(token, text)
            else:
                self.assertIn(r"EP_RUNTIME=D:\公共 程序\Python (环境)", text)
                self.assertIn("-I -B -X utf8", text)
        for item in kit.CORE:
            self.assertEqual((ROOT / item).read_bytes(), (out / "edge-proxy" / item).read_bytes())
        for path in personal.glob("*.py"):
            self.assertNotIn("@@", path.read_text("utf-8"))
        for name, deps in {
            "hf.py": ["edge-proxy/client/fetch.py"],
            "diagnose.py": ["edge-proxy/src/sitecheck.py", "personal/hf.py"],
            "mobile.py": ["personal/known_hosts"],
            "smart_launch.py": ["edge-proxy/" + s for s in kit.SMART],
        }.items():
            script = (personal / name).read_text("utf-8")
            for dep in deps:
                digest = hashlib.sha256((out / dep).read_bytes()).hexdigest()
                self.assertIn(digest, script)
        with self.assertRaises(kit.BuildError):
            kit.render("hf.py", FETCH="ab")
        with self.assertRaises(kit.BuildError):
            kit.render("hf.py", FETCH="ab", DOMAIN="@@UNKNOWN@@")

    def test_mobile(self):
        out = self.generate()
        tk = types.ModuleType("tkinter")
        tk.ttk = None
        with patch.dict(sys.modules, {"cv2": types.ModuleType("cv2"), "tkinter": tk}), \
                patch.dict(os.environ, {"SystemRoot": str(self.base)}), \
                patch.object(subprocess, "run", side_effect=AssertionError("unexpected child")):
            mobile = module(out / "personal/mobile.py")
            self.assertEqual(mobile.KEY, out / "keys/edge.pem")
            for fmt in mobile.OPTIONS.values():
                url = f"https://{DOMAIN}/{'a'*43}?format={fmt}"
                with patch.object(mobile, "ssh_read", return_value=url):
                    self.assertEqual(mobile.subscription(mobile.PRIMARY, fmt), url)
                with patch.object(mobile, "ssh_read", return_value=url.replace(".", "x", 1)):
                    with self.assertRaises(mobile.DisplayError):
                        mobile.subscription(mobile.PRIMARY, fmt)
                wrong = "private-lite" if fmt != "private-lite" else "lite"
                with patch.object(mobile, "ssh_read", return_value=url):
                    with self.assertRaises(mobile.DisplayError):
                        mobile.subscription(mobile.PRIMARY, wrong)
            with patch.object(mobile, "ssh_read", side_effect=AssertionError("invalid format")):
                with self.assertRaises(mobile.DisplayError):
                    mobile.subscription(mobile.PRIMARY, "Parallel")

    def test_profiles(self):
        # Exercise the public profile generator and its exact pool validator.
        domain = DOMAIN.encode()
        body = b"\x01" * 42 + bytes([len(domain)]) + domain + b"\0\0"
        body = b"\xfe\r" + len(body).to_bytes(2, "big") + body
        echo = base64.b64encode(len(body).to_bytes(2, "big") + body).decode()
        original = self.output
        for ip6 in ("", IP6):
            self.output = original.with_name("v6" if ip6 else "v4")
            out = self.generate(ipv6=ip6)
            env = {k: str(self.base) for k in ("APPDATA", "ProgramFiles", "LOCALAPPDATA")}
            with patch.dict(os.environ, env), patch.dict(sys.modules), patch.object(sys, "path", sys.path[:]):
                tk = types.ModuleType("tkinter")
                tk.filedialog = None
                for name in ("requests", "psutil"):
                    sys.modules[name] = types.ModuleType(name)
                sys.modules["tkinter"] = tk
                hf = module(out / "personal/hf.py")
                launcher = module(out / "personal/smart_launch.py")
                launcher.setup()
                import profiles

                def sample(settings, fmt, legacy):
                    src = profiles.make(settings, lite=fmt.endswith("lite"), private=fmt.startswith("private"),
                                        _legacy=legacy)
                    for node in src["proxies"] + [n for pool in src["proxy-providers"].values()
                                                 for n in pool["payload"]]:
                        node["password"] = ("a" if node["type"] == "hysteria2" else "b") * 43
                    return src

                formats = ("clash", "lite", "private", "private-lite")
                for fmt in formats:
                    lite = fmt.endswith("lite")
                    # The full format can also have exactly two lanes.
                    settings = dict(domain=DOMAIN, ipv4=IP, ipv6=ip6, _ech_public=echo,
                                    label="Sample", lanes=4 if ip6 else 2, lane_mbps=80)
                    current = sample(settings, fmt, False)
                    for legacy in (False, True):
                        with self.subTest(ip6=ip6, fmt=fmt, legacy=legacy):
                            src = sample(settings, fmt, legacy)
                            self.assertEqual(hf.download_mode(src), "legacy" if legacy else
                                             ("lite" if lite else "full"))
                            rebuilt = launcher.rebuild(src, fmt)
                            self.assertEqual(rebuilt, current)
                            for name, pool in rebuilt["proxy-providers"].items():
                                kind, token = ("anytls", "b") if name == "Standby" else ("hysteria2", "a")
                                for node in pool["payload"]:
                                    self.assertEqual((node["type"], node["password"]), (kind, token * 43))
                            for wrong in (*formats, "Parallel"):
                                if wrong != fmt:
                                    with self.assertRaises(launcher.Notice):
                                        launcher.rebuild(src, wrong)
                            if not legacy:
                                for override in ({"type": "hysteria2"}, {"password": "a"*43},
                                                 {"down": "3 Mbps"}, {"skip-cert-verify": True}):
                                    bad = deepcopy(src)
                                    bad["proxy-providers"]["Standby"]["payload"][0].update(override)
                                    with self.assertRaises(launcher.Notice):
                                        launcher.rebuild(bad, fmt)
                                bad = deepcopy(src)
                                bad["proxy-providers"]["Standby"]["health-check"]["enable"] = 1
                                with self.assertRaises(launcher.Notice):
                                    launcher.rebuild(bad, fmt)
                            bad = deepcopy(src)
                            for node in bad["proxies"] + launcher.pool_nodes(bad["proxy-providers"]):
                                node["password"] = "a" * 43
                            with self.assertRaises(launcher.Notice):
                                launcher.rebuild(bad, fmt)
                            src["proxies"][0]["skip-cert-verify"] = True
                            with self.assertRaises(launcher.Notice):
                                launcher.rebuild(src, fmt)

    @unittest.skipUnless(os.name == "nt", "Windows .NET Framework only")
    def test_console(self):
        out = self.generate(console=True)
        result = subprocess.run([str(out / "EdgeConsole.exe"), "--self-test"], stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=10, check=True)
        self.assertIn(b"PASS 8 tools", result.stdout)

    @unittest.skipUnless(os.name == "nt", "Windows CMD only")
    def test_synthetic_menu(self):
        # Substitute a constant return code for the complete action body.
        # Only the batch menu runs, with no SSH, port checks or Python actions.
        cmd = str(Path(os.environ["SystemRoot"]) / "System32/cmd.exe")
        location = r"D:\公共 程序\Python (环境)"
        for filename, data in kit.launchers(LOGIN + "@" + IP, location):
            mock = re.sub(rb"\r\n:start\r\n.*?\r\n:finish\r\n",
                          b"\r\n:start\r\nif defined EP_RUNTIME set EP_RUNTIME\r\nexit /b 91\r\n:finish\r\n",
                          data, flags=re.DOTALL)
            self.assertNotIn(b"ssh.exe", mock)
            self.assertNotIn(b"RUNPY", mock)
            self.output.mkdir(exist_ok=True)
            (self.output / filename).write_bytes(mock)
            for option, code in (("--help", 0), ("--check", 91), ("", 91), ("--other", 2)):
                result = subprocess.run(f'"{cmd}" /d /q /v:off /s /c "".\\{filename}" {option}"',
                                        cwd=self.output, capture_output=True, timeout=10,
                                        env={**os.environ, "EDGE_CONSOLE": "1"}, stdin=subprocess.DEVNULL)
                self.assertEqual(result.returncode, code)
                if option == "--help":
                    self.assertIn(Path(filename).stem, result.stdout.decode("utf-8"))
                if option == "--check" and Path(filename).stem in kit.LOCAL:
                    self.assertIn(location, result.stdout.decode("utf-8"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--project", type=Path, default=ROOT)
    ROOT = parser.parse_args().project.absolute()
    unittest.main(argv=[sys.argv[0]], verbosity=2)
