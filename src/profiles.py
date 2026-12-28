"""Portable, stateless generators for the same authenticated endpoints."""

import base64
import ipaddress
import json

import yaml
from base import SOURCE
from privacy import public_pem
from mihomo_rules import rulesets

# Only captive-portal discovery belongs on the local network. Do not
# broaden these exceptions to the rest of Apple, Google or Microsoft.
CONNECTIVITY = [
    "www.msftconnecttest.com", "ipv6.msftconnecttest.com",
    "www.msftncsi.com", "dns.msftncsi.com",
    "captive.apple.com", "connectivitycheck.gstatic.com", "connectivitycheck.android.com",
]

INTERACTIVE = [
    "chatgpt.com",
    "openai.com",
    "oaistatic.com",
    "oaiusercontent.com",
    "oaistatsig.com",
    "gemini.google.com",
    "aistudio.google.com",
    "generativelanguage.googleapis.com",
    "claude.ai",
    "anthropic.com",
    "claude.com",
    "claudeusercontent.com",
    "perplexity.ai",
    "api-inference.huggingface.co",
    "router.huggingface.co",
    "inference.huggingface.co",
]
# Narrow authentication and device-validation dependencies. Keep unrelated
# Apple, identity-provider and CDN domains on the original geographic policy.
AUTH_RESOURCES = [
    "cdn.openaimerge.com",
    "cdn.workos.com",
    "forwarder.workos.com",
    "frontend-apps-multi-region.workos.com",
    "images.workoscdn.com",
    "setup.workos.com",
    "workos.imgix.net",
    "humb.apple.com",
    "register.appattest.apple.com",
    "www.gstatic.com",
    "accounts.gstatic.com",
    "ssl.gstatic.com",
    "accounts.google.com",
    "apis.google.com",
    "oauth2.googleapis.com",
    "www.googleapis.com",
    "aida.googleapis.com",
    "clients6.google.com",
    "lh3.googleusercontent.com",
    "challenges.cloudflare.com",
]
BULK = [
    "huggingface.co",
    "hf.co",
    "xethub.hf.co",
    "huggingfaceusercontent.com",
    "download.pytorch.org",
    "release-assets.githubusercontent.com",
    "objects.githubusercontent.com",
    "github-releases.githubusercontent.com",
    "codeload.github.com",
    "files.pythonhosted.org",
    "repo.anaconda.com",
    "conda.anaconda.org",
    "registry.npmjs.org",
    "registry-1.docker.io",
    "production.cloudflare.docker.com",
    "speed.cloudflare.com",
]


def make(settings, lite=False, *, private=False):
    ip4, ip6, domain = settings["ipv4"], settings.get("ipv6", ""), settings["domain"]
    lanes = 2 if lite else int(settings["lanes"])
    down = 0 if lite else int(settings["lane_mbps"])
    gateway = settings.get("label", "Gateway")
    localdns = ["https://223.5.5.5/dns-query#DIRECT", "https://doh.pub/dns-query#DIRECT"]
    worldwide = [f"https://1.1.1.1/dns-query#{gateway}", f"https://8.8.8.8/dns-query#{gateway}"]
    # Keep DNS precedence consistent with routing, including at cold start.
    policy = {host: ["system"] for host in CONNECTIVITY}
    policy.update({"rule-set:SitesPrivate": ["system"], "+.cn": localdns[:]})
    for host in INTERACTIVE + AUTH_RESOURCES + BULK:
        policy["+." + host] = worldwide[:]
    policy["rule-set:SitesCN"] = localdns[:]
    policy["rule-set:SitesWorld"] = worldwide[:]
    profile = {
        "mixed-port": 7890,
        "allow-lan": False,
        "bind-address": "127.0.0.1",
        "mode": "rule",
        "log-level": "warning",
        "ipv6": True,
        "tcp-concurrent": True,
        "unified-delay": True,
        "find-process-mode": "off",
        "geodata-mode": False,
        "hosts": {domain: [ip4, ip6] if ip6 else ip4},
        "dns": {
            "enable": True,
            "ipv6": True,
            "enhanced-mode": "fake-ip",
            "use-hosts": True,
            "fake-ip-range": "198.18.0.1/16",
            "fake-ip-range6": "fdfe:dcba:9876::1/64",
            "fake-ip-filter": [
                "+.lan",
                "+.local",
                "+.home.arpa",
                "localhost",
                domain,
                *CONNECTIVITY,
            ],
            "default-nameserver": ["https://223.5.5.5/dns-query", "https://223.6.6.6/dns-query"],
            "proxy-server-nameserver": localdns[:],
            "nameserver-policy": policy,
            "nameserver": worldwide[:] if private else localdns[:],
        },
        "proxies": [],
    }
    profile["rule-providers"] = rulesets()
    if not private:
        # Only retry a missing address family, a failed query or an invalid
        # response through the gateway. Do not race every lookup twice.
        profile["dns"].update({
            "fallback": worldwide[:],
            "fallback-lazy-query": True,
            "fallback-filter": {
                "geoip": False, "ipcidr": ["0.0.0.0/8", "127.0.0.0/8", "::/128", "::1/128"]
            },
        })
    grp = []

    def node(v, kind="H", lane=0):
        addr = ip4 if v == 4 else ip6
        label = ("Hysteria 2" if kind == "H" else "AnyTLS") + " · IPv" + str(v)
        if lane:
            label = "DL" + str(lane) + " · " + label
        n = {
            "name": label,
            "type": "hysteria2" if kind == "H" else "anytls",
            "server": addr,
            "port": 443,
            "sni": domain,
            "password": "@HY@" if kind == "H" else "@AT@",
            "udp": True,
            "skip-cert-verify": False,
            "alpn": ["h3"] if kind == "H" else ["h2", "http/1.1"],
        }
        if kind == "A":
            n.update(
                {
                    "client-fingerprint": "chrome",
                    "idle-session-check-interval": 30,
                    "idle-session-timeout": 90,
                    "min-idle-session": 0,
                }
            )
        else:
            n["handshake-timeout"] = 1 if lane else 2
            if lane and down:
                n["down"] = f"{down} Mbps"
        if settings.get("_ech_public"):
            n["ech-opts"] = {"enable": True, "config": settings["_ech_public"]}
        profile["proxies"].append(n)
        return label

    a4 = node(4, "A")
    h4 = node(4)
    h6 = node(6)
    a6 = node(6, "A")
    browse = [h4, h6, a4, a6]
    fast = [node(4 if i % 2 == 0 else 6, "H", i + 1) for i in range(lanes)]
    # The first update must work before the UDP health checks converge.
    # A TCP dial to the TLS name uses the local address list, so fetching
    # rule files has no dependency on DNS policy or an active UDP path.
    profile["proxies"].append(
        {**profile["proxies"][0], "name": "AnyTLS · Dual", "server": domain, "ip-version": "dual"}
    )
    # Keep the ordinary download session separate from both interactive
    # traffic and the optional pool of independent high-rate sessions.
    adaptive = "DL · Adaptive"
    gentle = "DL · Gentle 3 Mbps"
    for name in (adaptive, gentle):
        entry = {**profile["proxies"][1], "name": name, "server": domain, "ip-version": "dual"}
        if name == gentle:
            entry["down"] = "3 Mbps"
        profile["proxies"].append(entry)
    test = {
        "url": "https://www.gstatic.com/generate_204",
        "expected-status": 204,
        "interval": 600,
        "timeout": 1350,
        "max-failed-times": 2,
        "lazy": True,
    }
    grp.append({"name": "Gateway", "type": "select", "proxies": ["Auto"] + browse})
    grp.append(
        {"name": "Auto", "type": "fallback", "proxies": ["Low latency", h6, h4, a6, a4], **test}
    )
    grp.append(
        {"name": "Low latency", "type": "url-test", "tolerance": 15, "proxies": ["AnyTLS · Dual", h6, h4], **test}
    )
    grp.append(
        {
            "name": "Download",
            "type": "select",
            "proxies": ["Adaptive transfer", "Fast transfer", gentle, "AnyTLS · Dual"],
        }
    )
    grp.append(
        {
            "name": "Adaptive transfer",
            "type": "fallback",
            "proxies": [adaptive, "AnyTLS · Dual", a6, a4],
            **test,
        }
    )
    grp.append(
        {
            "name": "Fast transfer",
            "type": "fallback",
            "proxies": ["Parallel", fast[1], fast[0], "AnyTLS · Dual", a6, a4],
            **test,
            "interval": 600,
        }
    )
    grp.append(
        {
            "name": "Parallel",
            "type": "load-balance",
            "strategy": "round-robin",
            "proxies": fast,
            **test,
            "interval": 600,
        }
    )
    profile["proxy-groups"] = grp
    rules = [
        "DOMAIN," + domain + ",DIRECT",
        "DOMAIN,localhost,DIRECT",
        "DOMAIN-SUFFIX,lan,DIRECT",
        "DOMAIN-SUFFIX,local,DIRECT",
        "DOMAIN-SUFFIX,home.arpa,DIRECT",
        "IP-CIDR," + ip4 + "/32,DIRECT,no-resolve",
        "IP-CIDR6," + ip6 + "/128,DIRECT,no-resolve",
    ]
    rules.extend(
        "IP-CIDR," + net + ",DIRECT,no-resolve"
        for net in [
            "127.0.0.0/8",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
            "100.64.0.0/10",
            "224.0.0.0/4",
            "255.255.255.255/32",
        ]
    )
    rules.extend(
        "IP-CIDR6," + net + ",DIRECT,no-resolve"
        for net in ["::1/128", "fc00::/7", "fe80::/10", "ff00::/8"]
    )
    rules.extend("DOMAIN," + host + ",DIRECT" for host in CONNECTIVITY)
    rules.extend(["RULE-SET,SitesPrivate,DIRECT", "DOMAIN-SUFFIX,cn,DIRECT"])
    # Explicit rules keep latency-sensitive requests out of the download pool.
    for host in INTERACTIVE + AUTH_RESOURCES:
        rules.append("DOMAIN-SUFFIX," + host + ",Gateway")
    for host in BULK:
        rules.append("DOMAIN-SUFFIX," + host + ",Download")
    # Use a known hostname or an existing IP immediately. Only a hostname
    # missing from both site databases needs a routing-time lookup.
    rules.extend(
        [
            "RULE-SET,SitesCN,DIRECT",
            "RULE-SET,IPCN,DIRECT,no-resolve",
            "RULE-SET,SitesWorld,Gateway",
            "RULE-SET,IPCN,DIRECT",
            "MATCH,Gateway",
        ]
    )
    profile["rules"] = rules
    if not ip6:
        for n in profile["proxies"]:
            if n["name"].startswith("DL") and not n["server"]:
                n["server"] = ip4
                n["name"] = n["name"].replace("IPv6", "IPv4")
        profile["proxies"] = [n for n in profile["proxies"] if n["server"]]
        for g in grp:
            g["proxies"] = [
                x.replace("IPv6", "IPv4") if x.startswith("DL") else x
                for x in g["proxies"]
                if x not in (h6, a6)
            ]
        profile["rules"] = [r for r in rules if not r.startswith("IP-CIDR6,/")]
    if gateway != "Gateway":
        profile["proxy-groups"][0]["name"] = gateway
        profile["rules"] = [r.replace(",Gateway", "," + gateway) for r in profile["rules"]]
    return profile


def render(c):
    return yaml.safe_dump(c, allow_unicode=True, sort_keys=False, width=180)


# Public country and domain rule sets, cached and refreshed by the client.
RULES = {"geosite": "rule-set", "geoip": "rule-set"}


def native(settings, data, tun=True):
    domain = settings["domain"]
    addresses = [settings["ipv4"]] + ([settings["ipv6"]] if settings.get("ipv6") else [])
    nodes = []

    def add(kind, addr, bulk=False, prefix="", rate=0):
        is_h = kind == "hysteria2"
        tag = (
            (prefix or ("DL-" if bulk else ""))
            + ("HY" if is_h else "AT")
            + str(ipaddress.ip_address(addr).version)
        )
        n = dict(
            type=kind,
            tag=tag,
            server=addr,
            server_port=443,
            password=data["HY" if is_h else "AT"],
            tls=dict(
                enabled=True,
                server_name=domain,
                insecure=False,
                alpn=["h3"] if is_h else ["h2", "http/1.1"],
            ),
        )
        if bulk or rate:
            n["down_mbps"] = rate or settings["lane_mbps"]
        if not is_h:
            n.update(
                idle_session_check_interval="30s", idle_session_timeout="90s", min_idle_session=0
            )
        if settings.get("_ech_public"):
            n["tls"]["min_version"] = "1.3"
            n["tls"]["ech"] = dict(enabled=True, config=public_pem(settings["_ech_public"]))
        nodes.append(n)
        return tag

    browse = [add("hysteria2", a) for a in addresses]
    tcp = [add("anytls", a) for a in addresses]
    bulk = [add("hysteria2", a, True) for a in addresses]

    adaptive = [add("hysteria2", a, prefix="Adaptive-") for a in addresses]
    gentle = add("hysteria2", addresses[0], prefix="Gentle-", rate=3)

    def urltest(tag, choices):
        return dict(
            type="urltest",
            tag=tag,
            outbounds=choices,
            url="https://www.gstatic.com/generate_204",
            interval="10m",
            tolerance=20,
            interrupt_exist_connections=False,
        )

    outbounds = [
        dict(type="selector", tag="Proxy", outbounds=["Auto"] + browse + tcp),
        urltest("Auto", browse + tcp),
        dict(type="selector", tag="Download", outbounds=["Adaptive transfer", "Fast transfer", gentle] + tcp),
        urltest("Adaptive transfer", adaptive + tcp),
        urltest("Fast transfer", bulk + tcp),
        *nodes,
        # A direct dialer resolves a CONNECT hostname using its own resolver,
        # independently of DNS rules for captured packets.
        dict(
            type="direct",
            tag="Direct",
            domain_resolver=dict(server="local-dns", strategy="prefer_ipv4"),
        ),
    ]
    outbounds.append(dict(
        type="direct", tag="Local", domain_resolver=dict(server="device-dns")
    ))
    cn_rules = [
        dict(
            type="remote",
            tag=k + "-cn",
            format="binary",
            url=f"https://raw.githubusercontent.com/SagerNet/sing-{k}/{v}/{k}-cn.srs",
            http_client=dict(detour="Proxy"),
            update_interval="72h",
        )
        for k, v in RULES.items()
    ]
    local_suffix = [".lan", ".local", ".home.arpa"]
    domestic = dict(domain_suffix=[".cn"], rule_set="geosite-cn")
    dns = {
        "servers": [
            dict(type="local", tag="device-dns"),
            dict(
                type="https",
                tag="local-dns",
                server="223.5.5.5",
                tls=dict(enabled=True, server_name="dns.alidns.com"),
            ),
            dict(
                type="https",
                tag="cn-backup",
                server="doh.pub",
                domain_resolver=dict(server="local-dns", strategy="prefer_ipv4"),
                tls=dict(enabled=True, server_name="doh.pub"),
            ),
            dict(
                type="https",
                tag="cn-reserve",
                server="223.6.6.6",
                tls=dict(enabled=True, server_name="dns.alidns.com"),
            ),
            dict(
                type="https",
                tag="remote-dns",
                server="1.1.1.1",
                tls=dict(enabled=True, server_name="cloudflare-dns.com"),
                detour="Proxy",
            ),
        ],
        "rules": [
            dict(domain=["localhost", *CONNECTIVITY], domain_suffix=local_suffix, server="device-dns"),
            dict(domain_suffix=INTERACTIVE + AUTH_RESOURCES + BULK, server="remote-dns",
                 remove_client_subnet=True),
            dict(domain=[domain], server="local-dns", remove_client_subnet=True),
            # Two local resolvers race only for a domestic name. A valid
            # answer wins without waiting for the other provider's timeout.
            dict(
                **domestic,
                action="evaluate",
                tag="primary",
                server="local-dns",
                timeout="350ms",
                remove_client_subnet=True,
            ),
            dict(match_response="primary", response_rcode="NOERROR", action="respond", race=True),
            dict(
                **domestic,
                action="evaluate",
                tag="secondary",
                server="cn-backup",
                speculative=True,
                timeout="350ms",
                remove_client_subnet=True,
            ),
            dict(match_response="secondary", response_rcode="NOERROR", action="respond", race=True),
            dict(match_response="primary", response_rcode="NXDOMAIN", action="respond"),
            dict(match_response="secondary", response_rcode="NXDOMAIN", action="respond"),
            dict(
                **domestic,
                action="route",
                server="cn-reserve",
                timeout="1500ms",
                remove_client_subnet=True,
            ),
        ],
        "strategy": "prefer_ipv4",
        "final": "remote-dns",
        "reverse_mapping": True,
        "cache_capacity": 4096,
        "optimistic": dict(enabled=True, timeout="30s"),
    }
    rules = [
        dict(port=53, action="hijack-dns"),
        dict(domain=["localhost", *CONNECTIVITY], domain_suffix=local_suffix, outbound="Local"),
        dict(domain=[domain], outbound="Direct"),
        dict(ip_is_private=True, outbound="Direct"),
        # CONNECT and SOCKS5H already provide a hostname. Only inspect the
        # first packets of web traffic for which no hostname is available.
        dict(
            type="logical",
            mode="and",
            rules=[dict(port=[80, 443, 8080, 8443]), dict(domain_regex=[".+"], invert=True)],
            action="sniff",
            sniffer=["http", "tls", "quic"],
            timeout="80ms",
        ),
        dict(domain_suffix=INTERACTIVE + AUTH_RESOURCES, outbound="Proxy"),
        dict(domain_suffix=BULK, outbound="Download"),
        dict(**domestic, action="resolve", strategy="prefer_ipv4"),
        dict(**domestic, outbound="Direct"),
        dict(action="resolve", strategy="prefer_ipv4"),
        dict(rule_set="geoip-cn", outbound="Direct"),
    ]
    inbounds = (
        [
            dict(
                type="tun",
                tag="tun",
                address=["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
                mtu=1400,
                auto_route=True,
                strict_route=True,
                stack="mixed",
            )
        ]
        if tun
        else [dict(type="mixed", tag="local", listen="127.0.0.1", listen_port=7890)]
    )
    return {
        "log": {"level": "error"},
        "dns": dns,
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": dict(
            auto_detect_interface=True,
            default_domain_resolver="remote-dns",
            rules=rules,
            rule_set=cn_rules,
            final="Proxy",
        ),
        "experimental": {"cache_file": {"enabled": True}},
    }


def share_links(cfg, cred):
    links = []
    domain = cfg["domain"]
    for addr in [cfg["ipv4"], cfg.get("ipv6")]:
        if not addr:
            continue
        version = ipaddress.ip_address(addr).version
        host = "[" + addr + "]" if version == 6 else addr
        for protocol, key in (("hysteria2", "HY"), ("anytls", "AT")):
            links.append(
                f"{protocol}://{cred[key]}@{host}:443?sni={domain}&insecure=0#{cfg['label']}-{protocol}-IPv{version}"
            )
    return base64.b64encode(("\n".join(links) + "\n").encode("ascii"))


def server(cfg, cred):
    obj = json.loads((SOURCE / "assets/server.json").read_text(encoding="utf8"))
    obj["inbounds"][0]["tls"]["server_name"] = cfg["domain"]
    if cfg.get("_ech_private"):
        obj["inbounds"][0]["tls"]["ech"] = dict(enabled=True, key=cfg["_ech_private"])
    for inbound in obj["inbounds"]:
        inbound["users"][0]["password"] = cred["HY" if inbound["type"] == "hysteria2" else "AT"]
    for rule in obj["route"]["rules"]:
        if "ip_cidr" in rule:
            rule["ip_cidr"].append(cfg["ipv4"] + "/32")
            if cfg.get("ipv6"):
                rule["ip_cidr"].append(cfg["ipv6"] + "/128")
    return obj
