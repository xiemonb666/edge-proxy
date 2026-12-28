"""Manage a server ECH key independently of subscription secrets and ACME certificates."""

import base64
import hashlib
import re
import subprocess
from pathlib import Path

from base import SOURCE

TLS = Path("/etc/edge-proxy-tls")
KEY = TLS / "ech.pem"
HOST = TLS / "hostname"
DISPATCH = TLS / "dispatch"
BIN = Path("/usr/local/lib/edge-proxy/edge-tls")


def generate_key(domain):
    pem = subprocess.check_output(
        ["sing-box", "generate", "ech-keypair", domain],
        stderr=subprocess.DEVNULL,
        text=True,
        timeout=10,
    )
    match = re.search(r"-----BEGIN ECH KEYS-----\n.*?\n-----END ECH KEYS-----", pem, re.S)
    if not match:
        raise RuntimeError("No ECH key was returned")
    return (match.group() + "\n").encode("ascii")


def context(cfg, key):
    # sing-box stores a single private key and its matching ECHConfig as two
    # length-prefixed values. Publish only the ECHConfigList from the second.
    lines = key.decode("ascii").strip().splitlines()
    if not lines or lines[0] != "-----BEGIN ECH KEYS-----" or lines[-1] != "-----END ECH KEYS-----":
        raise ValueError("Invalid ECH key envelope")
    raw = base64.b64decode("".join(lines[1:-1]), validate=True)
    n = int.from_bytes(raw[:2], "big")
    public = raw[2 + n:]
    domain = cfg["domain"].encode("ascii")
    if (n != 32 or len(public) < 46 or int.from_bytes(public[:2], "big") != len(public) - 2
            or public[2:4] != b"\xfe\r" or not public.endswith(bytes([len(domain)]) + domain + b"\0\0")):
        raise ValueError("Unexpected ECH key format or public name")
    wire = base64.b64encode(public).decode("ascii")
    return {**cfg, "_ech_public": wire, "_ech_private": lines}


def public_pem(wire):
    body = [wire[i:i+64] for i in range(0, len(wire), 64)]
    return ["-----BEGIN ECH CONFIGS-----", *body, "-----END ECH CONFIGS-----"]


def dispatch(owner, members):
    return "".join(hashlib.sha256(d["AT"].encode("ascii")).hexdigest() + "\n"
                   for d in (owner, *(members[k] for k in sorted(members))))


def frontend(template):
    # HAProxy owns the public sockets, rate limits, fallback and web routes.
    # The TLS service uses local sockets. The transport validates credentials.
    start = template.index("frontend secure\n")
    end = template.index("    tcp-request inspect-delay", start)
    header = (SOURCE / "assets/tls-front.cfg.in").read_text(encoding="utf-8").rstrip("\n") + "\n"
    return (
        (template[:start] + header + template[end:])
        .replace("    maxconn 2048\n", "    maxconn 4096\n", 1)
    )
