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
# The policy compiler starts mixed and unknown sites in the ordinary class.
# Only payload origins may use the rotating pool. Do not match a whole
# repository, registry, media service or shared object-storage namespace.
PAYLOAD_ORIGINS = {
    "model-data": (
        "cdn.hf.co", "cas-bridge.xethub.hf.co", "transfer.xethub.hf.co",
        "cas-bridge.xethub-eu.hf.co", "transfer.xethub-eu.hf.co",
        "cdn-lfs.hf.co", "cdn-lfs-us-1.hf.co", "cdn-lfs-eu-1.hf.co",
        "cdn-lfs.huggingface.co", "cdn-lfs-us-1.huggingface.co",
        "download.pytorch.org",
    ),
    "archives": (
        "release-assets.githubusercontent.com", "objects.githubusercontent.com",
        "objects-origin.githubusercontent.com", "github-registry-files.githubusercontent.com",
        "pkg-containers.githubusercontent.com", "github-releases.githubusercontent.com",
        "github-cloud.s3.amazonaws.com", "codeload.github.com",
    ),
    "packages": (
        "files.pythonhosted.org", "production.cloudflare.docker.com",
        "production.cloudfront.docker.com", "dl-cdn.alpinelinux.org",
        "deb.debian.org", "static.rust-lang.org",
    ),
    "distributions": (
        "developer.download.nvidia.com", "builds.dotnet.microsoft.com",
        "dl.google.com", "dl.googleusercontent.com", "download.visualstudio.microsoft.com",
        "vscode.download.prss.microsoft.com", "download.docker.com",
        "download.jetbrains.com", "download-cdn.jetbrains.com", "downloads.sourceforge.net",
    ),
}
BULK = [host for origins in PAYLOAD_ORIGINS.values() for host in origins]


# One schedule for the subscription and the local Smart client's migration
# of the exact pre-1.4.1 dual-stack template. Does not move active streams.
DUAL_RANK = (17, 2200, 15)


def make(settings, lite=False, *, private=False, _legacy=False, _v132=False):
    # Private compatibility flags only reconstruct previously trusted client templates.
    classic = _legacy or _v132
    ip4, ip6, domain = settings["ipv4"], settings.get("ipv6", ""), settings["domain"]
    lanes = 2 if lite else int(settings["lanes"])
    down = 0 if lite else int(settings["lane_mbps"])
    gateway = settings.get("label", "Gateway")
    localdns = ["https://223.5.5.5/dns-query#DIRECT", "https://doh.pub/dns-query#DIRECT"]
    worldwide = [f"https://1.1.1.1/dns-query#{gateway}", f"https://8.8.8.8/dns-query#{gateway}"]
    # Keep DNS precedence consistent with routing, including at cold start.
    local_names = ["localhost", "+.lan", "+.local", "+.home.arpa"]
    policy = {host: ["system"] for host in [*local_names, *CONNECTIVITY]}
    # Share identical resolver lists. YAML can reference one immutable
    # sequence instead of duplicating every address for every service.
    for host in INTERACTIVE + AUTH_RESOURCES:
        policy["+." + host] = worldwide
    policy.update({"rule-set:SitesPrivate": ["system"], "+.cn": localdns[:]})
    policy["rule-set:SitesCN"] = localdns[:]
    for host in BULK:
        policy["+." + host] = worldwide
    policy["rule-set:SitesWorld"] = worldwide[:]
    profile = {
        "mixed-port": 7890,
        "allow-lan": False,
        "bind-address": "127.0.0.1",
        "mode": "rule",
        "log-level": "warning",
        "ipv6": True,
        "tcp-concurrent": True,
        # One real request per check, including connection establishment.
        "unified-delay": False,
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
                *local_names,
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

    def node(v, kind="H"):
        addr = ip4 if v == 4 else ip6
        label = ("Hysteria 2" if kind == "H" else "AnyTLS") + " · IPv" + str(v)
        # Keep one TCP endpoint independent of both DNS and host overrides.
        prefer = ip6 and not (kind == "A" and v == 4)
        if prefer:
            label += " 优先"
        n = {
            "name": label,
            "type": "hysteria2" if kind == "H" else "anytls",
            "server": domain if prefer else addr,
            "port": 443,
            "sni": domain,
            "password": "@HY@" if kind == "H" else "@AT@",
            "udp": True,
            "skip-cert-verify": False,
            "alpn": ["h3"] if kind == "H" else ["h2", "http/1.1"],
        }
        if prefer:
            n["ip-version"] = f"ipv{v}-prefer"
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
            n["handshake-timeout"] = 2
        if settings.get("_ech_public"):
            n["ech-opts"] = {"enable": True, "config": settings["_ech_public"]}
        profile["proxies"].append(n)
        return label

    a4 = node(4, "A")
    h4 = node(4)
    h6 = node(6)
    a6 = node(6, "A")
    browse = [h4, h6, a4, a6]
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
    entry = {**profile["proxies"][1], "name": adaptive, "server": domain, "ip-version": "dual"}
    profile["proxies"].extend([entry, {**entry, "name": gentle, "down": "3 Mbps"}])
    # A pool of independent sessions to one endpoint. A fallback probe
    # advances round-robin in the selected pool, one lane per check.
    payload = [
        {**entry, "name": f"DL{i + 1} · Hysteria 2 · Dual", **({"down": f"{down} Mbps"} if down else {})}
        for i in range(lanes)
    ]
    profile["proxy-providers"] = {
        "DLPool": {"type": "inline", "health-check": {"enable": False}, "payload": payload}
    }
    # Only an explicit path calibration can set the automatic pool's
    # bandwidth. The mobile preset, interactive sessions and generic
    # installations keep congestion control independent of this value.
    auto = "Parallel" if lite else "On demand"
    if not lite:
        profile["proxy-providers"]["AutoPool"] = {
            "type": "inline",
            "health-check": {"enable": False},
            "payload": [{**entry, "name": f"Flow {i + 1} · Dual"} for i in range(lanes)],
        }
        if not classic and settings.get("pool_mbps"):
            pool = profile["proxy-providers"]["AutoPool"]["payload"]
            del pool[settings["pool_lanes"]:]
            for flow in pool:
                flow["down"] = f'{settings["pool_mbps"]} Mbps'
        if ip6 and not classic:
            # Distribute new sessions across the two preferred families. Either
            # family can carry every connection when the other one is unavailable.
            for i, lane in enumerate(profile["proxy-providers"]["AutoPool"]["payload"]):
                lane["ip-version"] = "ipv6-prefer" if i % 2 else "ipv4-prefer"
    # Test the selected path more often than we rank all candidates. This
    # allows fallback even if the inner latency selector caches a stale lane.
    test = {
        "url": "https://www.gstatic.com/generate_204",
        "expected-status": 204,
        "interval": 12,
        "timeout": 2700,
        "max-failed-times": 2,
        "lazy": True,
    }
    # Keep standby sessions separate from the ordinary latency ranking.
    # The two fallback groups share one check of each TCP backup.
    backup = a6 if ip6 else "AnyTLS · Dual"
    if not _legacy:
        nodes = {n["name"]: n for n in profile["proxies"]}
        fields = ("url", "expected-status", "interval", "timeout", "lazy")
        profile["proxy-providers"]["Standby"] = {
            "type": "inline",
            "health-check": {"enable": True, **{k: test[k] for k in fields}},
            "payload": [
                {**nodes[backup], "name": "Standby 1"},
                {**nodes[a4], "name": "Standby 2"},
            ],
        }

        if not classic:
            profile["proxy-providers"]["Standby"]["health-check"]["interval"] = 24

    def fallback(name, primary):
        group = {"name": name, "type": "fallback", "proxies": [primary], **test}
        if _legacy:
            # Reconstruct the exact v1.3.1 template for cached profile checks.
            group["proxies"].extend([backup, a4])
        else:
            group["use"] = ["Standby"]
            if not classic:
                # Only the active primary is on this short cycle. Healthy
                # requests do not wait for a probe or open a second path.
                group.update(interval=5, timeout=2200)
        return group

    grp.append({"name": "Gateway", "type": "select", "proxies": ["Auto"] + browse})
    grp.append(fallback("Auto", "Low latency"))
    grp.append(
        {
            "name": "Low latency",
            "type": "url-test",
            "tolerance": DUAL_RANK[2] if ip6 and not classic else 15,
            # Leave TCP fallback to Auto, where both backup paths have
            # independent health. Avoid picking an idle TCP session for a
            # long-lived interactive request on a loaded access link.
            "proxies": ["AnyTLS · Dual", h6, h4] if classic else [h4, h6],
            **test,
            # Refresh both active paths in the background. Existing requests
            # and the independent download pools keep their sessions.
            "interval": DUAL_RANK[0] if ip6 and not classic else 90,
            "timeout": DUAL_RANK[1] if ip6 and not classic else test["timeout"],
        }
    )
    downloads = ["Adaptive transfer", adaptive, gentle, "AnyTLS · Dual"]
    if _legacy:
        downloads.insert(1, "Fast transfer")
    grp.append({"name": "Download", "type": "select", "proxies": downloads})
    # Lazy groups still probe once at startup. Place the pool selector
    # inside one fallback so startup leaves the unselected pool alone.
    grp.append(fallback("Adaptive transfer", auto if lite or _legacy else "Transfer mode"))
    if _legacy:
        grp.append(fallback("Fast transfer", "Parallel"))
    elif not lite:
        grp.append({"name": "Transfer mode", "type": "select", "proxies": [auto, "Parallel"]})
    grp.append(
        {
            "name": "Parallel",
            "type": "load-balance",
            "strategy": "round-robin",
            "use": ["DLPool"],
            "empty-fallback": "AnyTLS · Dual",
        }
    )
    if not lite:
        grp.append({**grp[-1], "name": auto, "use": ["AutoPool"]})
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
    for host in INTERACTIVE + AUTH_RESOURCES:
        rules.append("DOMAIN-SUFFIX," + host + ",Gateway")
    # The first match wins. Resolve unknown names only after both site
    # databases miss. An existing domestic address needs no DNS round trip.
    rules.extend([
        "RULE-SET,SitesPrivate,DIRECT", "DOMAIN-SUFFIX,cn,DIRECT",
        "RULE-SET,SitesCN,DIRECT", "RULE-SET,IPCN,DIRECT,no-resolve",
    ])
    rules.extend("DOMAIN-SUFFIX," + host + ",Download" for host in BULK)
    rules.extend([
        "RULE-SET,SitesWorld,Gateway",
        "RULE-SET,IPCN,DIRECT",
        "MATCH,Gateway",
    ])
    profile["rules"] = rules
    if not ip6:
        profile["proxies"] = [n for n in profile["proxies"] if n["server"]]
        for g in grp:
            if "proxies" in g:
                g["proxies"] = [x for x in g["proxies"] if x not in (h6, a6)]
        profile["rules"] = [r for r in rules if not r.startswith("IP-CIDR6,/")]
    if gateway != "Gateway":
        profile["proxy-groups"][0]["name"] = gateway
        profile["rules"] = [r.replace(",Gateway", "," + gateway) for r in profile["rules"]]
    return profile


def render(c):
    return yaml.safe_dump(c, allow_unicode=True, sort_keys=False, width=180)


# Public country and domain rule sets, cached and refreshed by the client.
RULES = {"geosite": "rule-set", "geoip": "rule-set"}


def native(settings, data, tun=True, *, dual_stack=True):
    domain = settings["domain"]
    addresses = [settings["ipv4"]] + ([settings["ipv6"]] if settings.get("ipv6") else [])
    nodes = []

    def add(kind, addr, bulk=False, prefix="", rate=0, *, dual=False):
        is_h = kind == "hysteria2"
        tag = (
            (prefix or ("DL-" if bulk else ""))
            + ("HY" if is_h else "AT")
            + ("-Dual" if dual else str(ipaddress.ip_address(addr).version))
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
        if dual:
            n["domain_resolver"] = dict(server="gateway-hosts", strategy="prefer_ipv4")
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

    # Before the first test result, urltest takes the first supported node.
    # Keep literal-IP choices for forced-family operation and TLS failures.
    startup = [add("anytls", domain, dual=True)] if dual_stack and len(addresses) == 2 else []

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
        dict(type="selector", tag="Proxy", outbounds=["Auto"] + browse + tcp + startup),
        urltest("Auto", startup + browse + tcp),
        dict(
            type="selector",
            tag="Download",
            outbounds=["Adaptive transfer", "Fast transfer", gentle] + tcp + startup,
        ),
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
    domestic = dict(type="logical", mode="or", rules=[
        dict(domain_suffix=[".cn"]), dict(rule_set="geosite-cn"),
    ])

    def remote(tag, **match):
        # Retry transport and server errors only. Neither resolver sees a
        # client-supplied ECS option, and both travel through the gateway.
        return [
            dict(**match, action="evaluate", tag=tag, server="remote-dns",
                 remove_client_subnet=True, timeout="1500ms"),
            dict(match_response=tag, response_rcode="NOERROR", action="respond"),
            dict(match_response=tag, response_rcode="NXDOMAIN", action="respond"),
            dict(**match, action="route", server="remote-backup",
                 remove_client_subnet=True, timeout="2s"),
        ]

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
                tag="cn-reserve",
                server="223.6.6.6",
                tls=dict(enabled=True, server_name="dns.alidns.com"),
            ),
            # Resolve DNSPod's hostname over the reserve DoH endpoint so
            # a cold start can still race DNSPod when 223.5.5.5 is down.
            dict(
                type="https",
                tag="cn-backup",
                server="doh.pub",
                domain_resolver=dict(server="cn-reserve", strategy="prefer_ipv4"),
                tls=dict(enabled=True, server_name="doh.pub"),
            ),
            dict(
                type="https",
                tag="remote-dns",
                server="1.1.1.1",
                tls=dict(enabled=True, server_name="cloudflare-dns.com"),
                detour="Proxy",
            ),
            dict(
                type="https", tag="remote-backup", server="8.8.8.8",
                tls=dict(enabled=True, server_name="dns.google"), detour="Proxy",
            ),
        ],
        "rules": [
            dict(domain=["localhost", *CONNECTIVITY], domain_suffix=local_suffix, server="device-dns"),
            *remote("services", domain_suffix=INTERACTIVE + AUTH_RESOURCES),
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
            *remote("other"),
        ],
        "strategy": "prefer_ipv4",
        "final": "remote-dns",
        "reverse_mapping": True,
        "cache_capacity": 4096,
        "optimistic": dict(enabled=True, timeout="30s"),
    }
    if startup:
        # Limit the override to the outbound dialer. No application DNS rule
        # or public AAAA record is required to resolve the gateway.
        dns["servers"].append(
            dict(type="hosts", tag="gateway-hosts", predefined={domain: addresses})
        )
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
        dict(**domestic, action="resolve", strategy="prefer_ipv4"),
        dict(**domestic, outbound="Direct"),
        dict(domain_suffix=BULK, outbound="Download"),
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
