"""Offline policy checks. Run this file with --core PATH to exercise a trusted Mihomo."""

import argparse
from contextlib import ExitStack
from ipaddress import ip_address
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import mihomo
import profiles
from dns_fixture import resolver


def fixture(missing):
    # Use the same closed REJECT groups as the full MRS suite. The synthetic
    # names deliberately overlap across domain, address and service rules.
    with patch.multiple(profiles, BULK=["files.test", "files.cn"], INTERACTIVE=["chat.files.test"],
                        AUTH_RESOURCES=["login.files.test"]):
        cfg, _ = mihomo.fixture()
    v4, v6 = "192.0.2.11", "2001:db8:1::11"
    other4, other6 = "198.51.100.11", "2001:db8:2::11"
    cfg["hosts"] = {
        "plain4.test": v4, "plain6.test": v6, "overseas4.test": other4, "overseas6.test": other6,
        "ordinary.cn": other4, "listed.test": other6, "overlap.test": other4,
        "chat.files.test": v4, "login.files.test": v6, "cdn.files.test": other6,
        "private.files.test": other4, "cdn.files.cn": other6,
        "foreign.files.test": other6, "download.test": v4,
    }
    payloads = {
        "SitesCN": ["listed.test", "overlap.test", "download.test", "cdn.files.test",
                    "chat.files.test", "login.files.test"],
        "SitesWorld": ["overlap.test", "foreign.files.test", "cdn.files.test"],
        "SitesPrivate": ["private.files.test"],
        "IPCN": ["192.0.2.0/24", "2001:db8:1::/48"],
    }
    for name, provider in cfg["rule-providers"].items():
        # Leave a missing file provider pointing into the empty test directory.
        if name not in missing:
            cfg["rule-providers"][name] = dict(
                type="inline", behavior=provider["behavior"], payload=payloads[name]
            )
    ip = "Lab" if "IPCN" in missing else "DIRECT"
    site = "Lab" if "SitesCN" in missing else "DIRECT"
    return cfg, {
        v4: ip, v6: ip, other4: "Lab", other6: "Lab", "plain4.test": ip, "plain6.test": ip,
        "overseas4.test": "Lab", "overseas6.test": "Lab", "ordinary.cn": "DIRECT",
        "listed.test": site, "overlap.test": site, "chat.files.test": "Lab", "login.files.test": "Lab",
        # Give overlapping domain rules foreign answers to isolate their precedence.
        "cdn.files.test": "Download" if "SitesCN" in missing else "DIRECT",
        "private.files.test": "Download" if "SitesPrivate" in missing else "DIRECT",
        "cdn.files.cn": "DIRECT", "foreign.files.test": "Download",
        "download.test": ip if "SitesCN" in missing else "DIRECT",
    }


STATES = (set(), {"SitesCN"}, {"IPCN"}, {"SitesCN", "SitesPrivate", "SitesWorld", "IPCN"})


def local_dns(cfg, stack):
    # A static host can already match the first no-resolve rule. Give unknown
    # names an actual resolver with only A or only AAAA, bound to loopback.
    policy = {}
    for name in ("plain4.test", "plain6.test", "overseas4.test", "overseas6.test"):
        addr = cfg["hosts"].pop(name)
        a, aaaa = (None, addr) if ":" in addr else (addr, None)
        server = resolver(stack, "test", a, aaaa)
        policy[name] = [f"udp://127.0.0.1:{server.server_address[1]}"]
    default = policy["overseas4.test"]
    cfg["dns"] = {
        "enable": True, "ipv6": True, "enhanced-mode": "fake-ip",
        "use-system-hosts": False, "use-hosts": True, "nameserver-policy": policy,
        "nameserver": default, "default-nameserver": default,
    }


class Domestic(unittest.TestCase):
    @patch.object(mihomo, "mixed_port", lambda: 50001)
    def test_cold_start_fixture(self):
        for missing in STATES:
            with self.subTest(missing=missing):
                cfg, cases = fixture(missing)
                providers = cfg["rule-providers"]
                self.assertEqual({k for k, p in providers.items() if p["type"] == "file"}, missing)
                self.assertFalse(any("url" in p for p in providers.values()))
                self.assertFalse(cfg["tun"]["enable"] or cfg["proxies"])
                self.assertTrue(all(g["proxies"] == ["REJECT"] for g in cfg["proxy-groups"]))
                for dest in cases:
                    ip_address(cfg["hosts"].get(dest, dest))
                with patch(__name__ + ".resolver") as bind:
                    bind.return_value.server_address = ("127.0.0.1", 50002)
                    local_dns(cfg, None)
                dns = cfg["dns"]
                self.assertFalse(dns["use-system-hosts"])
                self.assertTrue(dns["nameserver-policy"].keys().isdisjoint(cfg["hosts"]))
                for upstream in (dns["nameserver"], dns["default-nameserver"], *dns["nameserver-policy"].values()):
                    self.assertEqual(upstream, ["udp://127.0.0.1:50002"])
                rules = cfg["rules"]
                protected = rules.index("DOMAIN-SUFFIX,login.files.test,Test-Lab")
                download = rules.index("DOMAIN-SUFFIX,files.test,Test-Download")
                for direct in ("RULE-SET,SitesPrivate,Test-DIRECT", "DOMAIN-SUFFIX,cn,Test-DIRECT",
                               "RULE-SET,SitesCN,Test-DIRECT", "RULE-SET,IPCN,Test-DIRECT,no-resolve"):
                    self.assertLess(protected, rules.index(direct))
                    self.assertLess(rules.index(direct), download)
                self.assertLess(download, rules.index("RULE-SET,SitesWorld,Test-Lab"))
                self.assertEqual(rules[-2:], ["RULE-SET,IPCN,Test-DIRECT", "MATCH,Test-Lab"])


def exercise(core):
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith(("CLASH_", "MIHOMO_"))}
    for missing in STATES:
        print("Unavailable providers", sorted(missing))
        with tempfile.TemporaryDirectory(prefix="domestic-") as tmp, ExitStack() as stack:
            cfg, cases = fixture(missing)
            local_dns(cfg, stack)
            command = [str(core.resolve(strict=True)), "-d", tmp, "-f", "-"]
            opts = dict(cwd=tmp, env=env, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            with mihomo.running(command, opts, cfg) as rows:
                mihomo.exercise(cfg["mixed-port"], cases, rows)


if __name__ == "__main__":
    if "--core" in sys.argv:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--core", type=Path, required=True)
        exercise(parser.parse_args().core)
    else:
        unittest.main()
