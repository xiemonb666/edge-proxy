"""Reject malformed settings before rendering credentials or HAProxy text."""

import base64
import hashlib
import ipaddress
import json
import re
import secrets

from base import SOURCE, dump
from privacy import frontend
from firewall import valid_device


def credentials():
    return {key: secrets.token_urlsafe(32) for key in ("TOKEN", "HY", "AT")}


def validate_domain(domain):
    if not re.fullmatch(
        r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
        r"[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?", domain
    ):
        raise ValueError("Expected a fully qualified ASCII DNS name")


def validate(s):
    validate_domain(s["domain"])
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,26}", s["label"]) or s["label"].lower() in {
        "auto",
        "parallel",
        "download",
        "direct",
        "reject",
        "pass",
        "match",
        "global",
        "anytls",
    }:
        raise ValueError("Invalid label")
    if not isinstance(s["ipv4"], str) or not isinstance(s.get("ipv6", ""), str):
        raise ValueError("Expected public interface address strings")
    ipaddress.IPv4Address(s["ipv4"])
    if s.get("ipv6"):
        if "%" in s["ipv6"]:
            raise ValueError("An IPv6 zone ID is not valid for a public gateway")
        ipaddress.IPv6Address(s["ipv6"])
    valid_device(s["interface"])
    if not s["ssh_ports"] or any(
        type(i) is not int or not 1 <= i < 65536 or i in (80, 443) for i in s["ssh_ports"]
    ):
        raise ValueError("Invalid SSH port(s)")
    if (type(s["lanes"]) is not int or not 2 <= s["lanes"] <= 10
            or type(s["lane_mbps"]) is not int or not 1 <= s["lane_mbps"] <= 1000):
        raise ValueError("Choose 2 to 10 lanes and 1 to 1000 Mbps per lane")
    pool = s.get("pool_mbps", 0)
    count = s.get("pool_lanes", 0)
    if (type(pool) is not int or type(count) is not int
            or ((pool or count) and not (1 <= pool <= 1000 and 2 <= count <= s["lanes"]))):
        raise ValueError("Invalid calibrated download pool")
    rate = s.get("queue_mbps", 0)
    if type(rate) is not int or (rate and not 50 <= rate <= 2000):
        raise ValueError("Choose off or 50 to 2000 Mbps for the shared transmit queue")
    if "auto_lanes" in s and type(s["auto_lanes"]) is not bool:
        raise ValueError("Invalid automatic lane flag")
    if "memory_mib" in s and (type(s["memory_mib"]) is not int or s["memory_mib"] < 1):
        raise ValueError("Invalid memory budget")
    for k in ["client_bytes", "wire_bytes", "test_bytes"]:
        if type(s[k]) is not int or not 0 < s[k] < 2**62:
            raise ValueError("Invalid limit")
    if s["wire_bytes"] < s["client_bytes"]:
        raise ValueError("Invalid interface cap")
    for k in ["cert_chain", "cert_key"]:
        if not s[k].startswith("/") or ".." in s[k].split("/") or "\n" in s[k]:
            raise ValueError("Absolute certificate paths are required")
    return s


def device_id(name):
    if not re.fullmatch("[a-z0-9][a-z0-9_-]{0,23}", name) or name in ("owner", "user"):
        raise ValueError("Device IDs use lowercase ASCII letters, digits, underscores or hyphens")
    return name


def rendered(cfg, auth, devices=None):
    # The read-only installer check runs before apt installs PyYAML.
    from profiles import make, native, render, server, share_links

    validate(cfg)
    if devices and len(devices) > 64:
        raise ValueError("Too many device profiles")
    for identity in (auth, *(devices or {}).values()):
        if any(not re.fullmatch("[A-Za-z0-9_-]{43}", identity[k]) for k in ("HY", "AT", "TOKEN")):
            raise ValueError("Invalid secret format")

    # Serialize four YAML and two JSON templates once per configuration.
    # Credentials are URL-safe, fixed-length strings. The templates hold
    # placeholders, never another account's secrets.
    def sb(tun):
        markers = {"HY": "@HY@", "AT": "@AT@"}
        return json.dumps(native(cfg, markers, tun), ensure_ascii=False, separators=(",", ":"))

    templates = {
        "profile.yaml": render(make(cfg)),
        "lite.yaml": render(make(cfg, True)),
        "private.yaml": render(make(cfg, private=True)),
        "private-lite.yaml": render(make(cfg, True, private=True)),
        "native.json": sb(True),
        "mixed.json": sb(False),
    }
    # Equal-length subscription bodies add no bytes to user traffic.
    # Headers and the underlying network records can still differ.
    def size(text):
        return len(text.encode("utf8")) + (43 - len("@HY@")) * (text.count("@HY@") + text.count("@AT@"))

    target = (max(map(size, templates.values())) + 1023) // 1024 * 1024
    for name, content in templates.items():
        left = target - size(content)
        if left:
            templates[name] += " " * (left - 1) + "\n"

    def profiles_for(identity):
        result = {name: body.replace("@HY@", identity["HY"]).replace("@AT@", identity["AT"])
                  for name, body in templates.items()}
        result["urls.txt"] = share_links(cfg, identity)
        return result

    front = (SOURCE / "assets/haproxy.cfg.in").read_text(encoding="utf8")
    if cfg.get("_ech_public"):
        front = frontend(front)
    site = (SOURCE / "assets/index.html").read_text(encoding="utf8")
    for element in ("style", "script"):
        part = site.split("<" + element + ">", 1)[1].split("</" + element + ">", 1)[0]
        digest = base64.b64encode(hashlib.sha256(part.encode("utf8")).digest()).decode("ascii")
        front = front.replace("@" + element.upper() + "HASH@", digest)
    for k, v in {
        "KEY": hashlib.sha256(auth["AT"].encode()).hexdigest(),
        "LABEL": cfg["label"],
        "TOTAL": str(cfg["client_bytes"]),
        "TOKEN": auth["TOKEN"],
        "DOMAIN": cfg["domain"],
    }.items():
        front = front.replace("@" + k + "@", v)
    payloads = {
        "usage.map": f"up 0\ndown 0\ntotal {cfg['client_bytes']}\n",
        "index.html": site,
        **profiles_for(auth),
    }
    largest = max(len(d if isinstance(d, bytes) else d.encode("utf8")) for d in payloads.values())
    if largest > 20480:
        front = front.replace("    tune.bufsize 24576", "    tune.bufsize 32768", 1)
    if largest > 28672:
        raise ValueError("Response too large for in-memory serving")
    sb = server(cfg, auth)
    if devices:
        entries = [("owner", auth)] + sorted(devices.items())
        unique = {c[k] for _, c in entries for k in ("HY", "AT", "TOKEN")}
        if len(unique) != 3 * len(entries):
            raise ValueError("Duplicate device secret")
        auth_rule = next(line for line in front.splitlines() if "use_backend session if " in line)
        path_rule = next(line for line in front.splitlines() if "acl personal path" in line)
        first = front.index("    http-request return status 200 content-type application/json")
        routes = front[first:].strip("\n").splitlines()
        front = front[:first]
        auth_checks = [auth_rule]
        path_checks = [path_rule]
        for i, (name, d) in enumerate(entries):
            prefix = ""
            if i:
                device_id(name)
                # The separator is excluded by device_id, so identifiers like
                # phone and phone-private cannot share a subscription filename.
                prefix = "device-" + name + "."
                payloads.update({prefix + f: b for f, b in profiles_for(d).items()})
                for item in sb["inbounds"]:
                    item["users"].append(
                        {"name": name, "password": d["HY" if item["type"] == "hysteria2" else "AT"]}
                    )
                auth_checks.append(
                    auth_rule.replace(
                        hashlib.sha256(auth["AT"].encode()).hexdigest(),
                        hashlib.sha256(d["AT"].encode()).hexdigest(),
                    )
                )
                path_checks.append(path_rule.replace(auth["TOKEN"], d["TOKEN"]))
            acl = f"member{i}"
            front += f"    acl {acl} path -m str /{d['TOKEN']}\n"
            for raw in routes:
                if not raw.strip():
                    continue
                before, sep, cond = raw.partition(" if ")
                before = before.replace("file /etc/edge-proxy/", "file /etc/edge-proxy/" + prefix)
                conditions = " or ".join(acl + " " + x for x in cond.split(" or ")) if sep else acl
                front += before + " if " + conditions + "\n"
        front = front.replace(auth_rule, "\n".join(auth_checks)).replace(
            path_rule, "\n".join(path_checks)
        )
    # Only local root processes may contact this socket. Its independent
    # bearer token rotates at each configuration rebuild. The UI aggregates
    # by outbound tag, without persisting the destinations in the snapshot.
    sb["experimental"] = {
        "clash_api": {
            "external_controller": "127.0.0.1:16083",
            "secret": secrets.token_urlsafe(32),
            "access_control_allow_origin": ["https://localhost.invalid"],
            "access_control_allow_private_network": False,
        }
    }
    for name in ["user", *sorted(devices or {})]:
        tag = "account-" + ("owner" if name == "user" else name)
        sb["outbounds"].append({"type": "direct", "tag": tag})
        sb["route"]["rules"].append({"auth_user": [name], "outbound": tag})
    return payloads, front, dump(sb)
