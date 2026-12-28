"""Generate only the project's own inet table. Never flush a host ruleset."""

import re

TABLE = "edge_proxy"
QUANTUM = 1514


def valid_device(name):
    if not re.fullmatch(r"[a-zA-Z0-9_.:-]{1,15}", name) or name == "lo":
        raise ValueError("Invalid public interface")
    return name


def rules(cfg, uid, limits, used, up=0, down=0, existing=False):
    dev = valid_device(cfg["interface"])
    ports = sorted({int(p) for p in cfg["ssh_ports"]})
    if not ports or any(p < 1 or p > 65535 or p in (80, 443) for p in ports):
        raise ValueError("Check SSH port list")
    if int(uid) <= 0:
        raise ValueError("A dedicated non-root service account is required")
    ssh = ", ".join(map(str, ports))
    for key in ("client", "wire"):
        if not 0 <= used[key] <= limits[key] < 2**63:
            raise ValueError("Bad quota or checkpoint")
    if not 0 <= up + down <= used["client"] or min(up, down) < 0:
        raise ValueError("Bad directional counters")
    # 443/UDP is counted on the external leg. AnyTLS is counted only once
    # on loopback, after TLS termination and the HAProxy credential check.
    # The subscription, web page and SSH remain reachable at the client cap.
    head = f"delete table inet {TABLE}\n" if existing else ""
    return (
        head
        + f'''table inet {TABLE} {{
 quota client {{ over {limits["client"]} bytes used {used["client"]} bytes; }}
 quota wire {{ over {limits["wire"]} bytes used {used["wire"]} bytes; }}
 counter up {{ packets 0 bytes {up}; }}
 counter down {{ packets 0 bytes {down}; }}
 counter refused {{ }}
 counter invalid {{ }}
 counter private_block {{ }}
 counter rate_drop {{ }}
 chain from_client {{
    quota name "client" counter name "refused" drop
    counter name "up"
 }}
 chain to_client {{
    quota name "client" counter name "refused" drop
    counter name "down"
 }}
 chain wire_input_limit {{
    udp dport 443 drop
    tcp dport 443 drop
 }}
 chain wire_output_limit {{
    udp sport 443 drop
    tcp sport 443 drop
    meta skuid {uid} drop
 }}
 chain new_tcp {{
    meta nfproto ipv4 meter t4 size 16384 {{ ip saddr timeout 60s limit rate over 40/second burst 80 packets }} counter name "rate_drop" drop
    meta nfproto ipv6 meter t6 size 16384 {{ ip6 saddr timeout 60s limit rate over 40/second burst 80 packets }} counter name "rate_drop" drop
 }}
 chain new_udp {{
    meta nfproto ipv4 meter u4 size 16384 {{ ip saddr timeout 30s limit rate over 60/second burst 120 packets }} counter name "rate_drop" drop
    meta nfproto ipv6 meter u6 size 16384 {{ ip6 saddr timeout 30s limit rate over 60/second burst 120 packets }} counter name "rate_drop" drop
 }}
 chain ssh_guard {{
    meta nfproto ipv4 meter s4 size 8192 {{ ip saddr timeout 90s limit rate over 30/minute burst 30 packets }} counter name "rate_drop" drop
    meta nfproto ipv6 meter s6 size 8192 {{ ip6 saddr timeout 90s limit rate over 30/minute burst 30 packets }} counter name "rate_drop" drop
 }}
 chain input {{
    type filter hook input priority -10; policy accept;
    iifname "lo" accept
    iifname "{dev}" quota name "wire" jump wire_input_limit
    ct state invalid counter name "invalid" drop
    udp dport 443 ct state new jump new_udp
    udp dport 443 jump from_client
    ct state established,related accept
    meta l4proto {{ icmp, ipv6-icmp }} accept
    udp sport 67 udp dport 68 accept
    udp sport 547 udp dport 546 accept
    tcp dport {{ {ssh} }} ct state new jump ssh_guard
    tcp dport {{ {ssh}, 80, 443 }} ct state new jump new_tcp
    tcp dport {{ {ssh}, 80, 443 }} accept
    udp dport 443 accept
    counter drop
 }}
 chain guard_origin {{
    ct state established,related return
    oifname "lo" ip daddr 127.0.0.1 tcp dport 16081 return
    fib daddr type local counter name "private_block" drop
    ip daddr {{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/3 }} counter name "private_block" drop
    ip6 daddr {{ ::/128, ::1/128, fc00::/7, fe80::/10, ff00::/8 }} counter name "private_block" drop
    tcp dport {{ 25, 135, 137, 138, 139, 445 }} counter name "private_block" drop
 }}
 chain output {{
    type filter hook output priority -10; policy accept;
    oifname "lo" tcp dport 16083 meta skuid != 0 reject with tcp reset
    oifname "{dev}" quota name "wire" jump wire_output_limit
    oifname "lo" tcp dport 16080 jump from_client
    oifname "lo" tcp sport 16080 jump to_client
    oifname != "lo" udp sport 443 jump to_client
    meta skuid {uid} jump guard_origin
 }}
}}
'''
    )
