"""Exercise Mihomo DNS priority with disposable local upstreams and no usable outbound."""

from collections import Counter
from contextlib import ExitStack
from ipaddress import ip_address
import socket
import socketserver
import struct
import threading

from profiles import AUTH_RESOURCES, BULK, CONNECTIVITY, INTERACTIVE


class Resolver(socketserver.BaseRequestHandler):
    def handle(self):
        packet, sock = self.request
        pos, labels = 12, []
        while pos < len(packet) and packet[pos]:
            n = packet[pos]
            if n > 63 or pos + n >= len(packet):
                return
            labels.append(packet[pos + 1:pos + n + 1])
            pos += n + 1
        if pos + 5 > len(packet):
            return
        name = b".".join(labels).decode("ascii", "replace").lower()
        kind = int.from_bytes(packet[pos + 1:pos + 3], "big")
        self.server.queries[name, kind] += 1
        address = self.server.answers.get(kind)
        if self.server.region and name == "no-answer.example.net":
            address = None
        answer = b""
        if address:
            data = ip_address(address).packed
            answer = b"\xc0\x0c" + struct.pack("!HHIH", kind, 1, 60, len(data)) + data
        hdr = packet[:2] + struct.pack("!HHHHH", 0x8180, 1, int(bool(answer)), 0, 0)
        sock.sendto(hdr + packet[12:pos + 5] + answer, self.client_address)


def resolver(stack, tag, a, aaaa):
    server = stack.enter_context(socketserver.UDPServer(("127.0.0.1", 0), Resolver))
    server.queries = Counter()
    server.region = tag == "region"
    server.answers = {1: a, 28: aaaa}
    worker = threading.Thread(target=server.serve_forever, args=(.05,), daemon=True)
    worker.start()
    stack.callback(worker.join, 1)
    stack.callback(server.shutdown)
    return server


def mapped(source, resolvers, port, fake):
    dns = dict(source)
    dns.update({"listen": f"127.0.0.1:{port}", "use-system-hosts": False})

    def replace(values):
        targets = []
        for url in values:
            if url == "system":
                key = "device"
            elif url.endswith("#DIRECT") or url.startswith(("https://223.5.", "https://223.6.")):
                key = "region"
            elif url.endswith("#Lab"):
                key = "gateway"
            else:
                raise ValueError("Unexpected resolver in synthetic profile")
            targets.append("udp://127.0.0.1:" + str(resolvers[key].server_address[1]))
        # Simulate the policy's provider groups, not individual providers.
        return list(dict.fromkeys(targets))

    for key in ("nameserver", "default-nameserver", "proxy-server-nameserver", "fallback"):
        if key in dns:
            dns[key] = replace(dns[key])
    dns["nameserver-policy"] = {k: replace(v) for k, v in dns["nameserver-policy"].items()}
    if not fake:
        dns["enhanced-mode"] = "redir-host"
        for key in ("fake-ip-range", "fake-ip-range6", "fake-ip-filter"):
            dns.pop(key, None)
    return dns


def requests(private):
    targets = {name: {"device"} for name in [*CONNECTIVITY, "test.lan", "test.home.arpa"]}
    for name in [*INTERACTIVE, *AUTH_RESOURCES, *BULK]:
        targets[name] = targets["s1." + name] = {"gateway"}
    for name in ("unlisted-shop.cn", "baidu.com", "www.bilibili.com"):
        targets[name] = {"region"}
    for name in ("download.visualstudio.microsoft.com", "vscode.download.prss.microsoft.com"):
        targets[name] = targets["s1." + name] = {"region"}
    targets["www.google.com"] = {"gateway"}
    targets["no-entry.example.net"] = {"gateway"} if private else {"region"}
    targets["no-answer.example.net"] = {"gateway"} if private else {"region", "gateway"}
    return targets


def query(sock, num, name, kind):
    question = b"".join(bytes((len(part),)) + part.encode("ascii") for part in name.split("."))
    raw = struct.pack("!HHHHHH", num, 0x0100, 1, 0, 0, 0) + question + struct.pack("!BHH", 0, kind, 1)
    sock.send(raw)
    response = sock.recv(4096)
    if response[:2] != raw[:2] or len(response) < 12 or response[3] & 15 or not int.from_bytes(response[6:8], "big"):
        raise RuntimeError(f"Missing DNS answer for {name}, type {kind}")


def exercise_dns(profile, cfg, mixed_port, private, fake, start):
    if cfg["proxies"] or any(g.get("proxies") != ["REJECT"] for g in cfg["proxy-groups"]):
        raise ValueError("Resolver test requires a closed route fixture")
    with ExitStack() as stack:
        servers = {
            "device": resolver(stack, "device", "192.0.2.1", "2001:db8::1"),
            "region": resolver(stack, "region", "223.5.5.5", "2400:3200::1"),
            "gateway": resolver(stack, "gateway", "1.1.1.1", "2606:4700:4700::1111"),
        }
        port = mixed_port()
        if port == cfg["mixed-port"]:
            raise RuntimeError("Test port collision")
        cfg["dns"] = mapped(profile["dns"], servers, port, fake)
        cfg["hosts"] = dict(profile["hosts"])
        stack.enter_context(start(cfg))
        sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        sock.settimeout(2)
        sock.connect(("127.0.0.1", port))
        n = 0
        errors = []
        for host, target in requests(private).items():
            expected = set() if fake and target != {"device"} else target
            for kind in (1, 28):
                n += 1
                query(sock, n, host, kind)
                used = {k for k, s in servers.items() if s.queries[host, kind]}
                if used != expected:
                    errors.append((host, kind, expected, used))
        if errors:
            raise RuntimeError(f"{len(errors)} unexpected DNS paths, first examples {errors[:4]}")
        print("PASS", n, "local queries", cfg["dns"]["enhanced-mode"], "private", private)
        return n
