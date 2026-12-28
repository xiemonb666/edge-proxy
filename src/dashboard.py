"""SSH-only terminal console. Sampling stops when the operator exits."""

import argparse
import collections
import datetime as dt
import json
import os
import re
import select
import subprocess as sp
import sys
import termios
import time
import tty

from rich import box
from rich.console import Console, Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from telemetry import Sample, UNITS

BRIGHT = "bold bright_cyan"
MINT = "bold green"
WARM = "bold yellow"
BAD = "bold red"
MUTED = "dim"
CLI = "/usr/local/sbin/proxyctl"


def line(*parts):
    t = Text(no_wrap=True, overflow="ellipsis")
    for part in parts:
        if isinstance(part, tuple):
            t.append(str(part[0]), style=part[1])
        elif isinstance(part, Text):
            t.append_text(part)
        else:
            t.append(str(part))
    return t


def amount(n):
    if n is None:
        return "—"
    for step in ("B", "KiB", "MiB", "GiB", "TiB"):
        if n < 1024 or step == "TiB":
            return f"{n:.1f} {step}"
        n /= 1024


def rate(n):
    if n is None:
        return "采样中"
    return f"{n * 8 / 1e6:.2f} Mbps" if n >= 125000 else f"{n * 8 / 1000:.1f} Kbps"


def gauge(title, n, total, width, detail=True):
    frac = n / total
    color = BAD if frac >= 0.95 else WARM if frac >= 0.8 else BRIGHT
    percent = f"{100 * frac:5.1f}%"
    counts = f"{n / 1e9:.3f} / {total / 1e9:.0f} GB"
    remaining = f"  剩 {max(0, total - n) / 1e9:.2f} GB" if detail and width >= 76 else ""
    bare = line(title, "  ", (percent, color), "  ", counts, remaining)
    size = min(42, max(0, width - bare.cell_len - 8))
    if size < 4:
        return bare
    fill = min(size, round(frac * size))
    return line(
        title,
        "  ",
        ("━" * fill, color),
        ("─" * (size - fill), "bright_black"),
        "  ",
        (percent, color),
        "  ",
        counts,
        remaining,
    )


def spark(points, size):
    values = list(points)[-size:]
    maximum = max(values + [1])
    return "".join("▁▂▃▄▅▆▇█"[min(7, round(7 * v / maximum))] for v in values)


def boxgroup(label, body, color="bright_black"):
    return Panel(
        Group(*body),
        box=box.ROUNDED,
        border_style=color,
        title=Text(label, style="bold"),
        title_align="left",
        padding=(0, 1),
    )


def unit_line(snap):
    service = snap.get("units") or {}
    row = []
    for name in UNITS:
        state = service.get(name, "?")
        row.extend(
            [
                ("● ", MINT if state == "active" else BAD),
                name + ("  " if state == "active" else "/" + state + " "),
            ]
        )
    return line(*row)


def badge(snap):
    units = snap.get("units") or {}
    usage = snap.get("usage")
    cert = snap.get("certificate")
    if any(units.get(u) != "active" for u in UNITS[:3]) or not usage:
        return "服务异常", BAD
    if any(usage[k] >= usage["caps"][k] for k in ("wire", "client")):
        return "额度已用尽", BAD
    if cert and cert.get("tcp_tls") in ("invalid", "mismatch"):
        return "TCP 证书异常", BAD
    if cert and cert["days"] <= 7:
        return "证书即将过期", BAD
    if (
        snap["unavailable"]
        or not cert
        or not cert["synchronized"]
        or cert.get("tcp_tls") != "match"
        or cert["days"] <= 21
        or not cert["renewal"]
    ):
        return "请检查", WARM
    if any(usage[k] >= 0.9 * usage["caps"][k] for k in ("wire", "client")):
        return "额度不足 10%", WARM
    return "运行正常", MINT


def top(cfg, snap, page, width):
    moment = dt.datetime.fromtimestamp(snap["sampled_at"], dt.timezone.utc)
    when = moment.strftime("%m-%d %H:%M:%S UTC" if width >= 76 else "%H:%M:%S UTC")
    status = badge(snap)
    title = line(
        (" EDGE PROXY ", BRIGHT),
        ("· " + cfg["label"] + "   ", "bold"),
        ("● " + status[0], status[1]),
    )
    title.append(" " * max(1, width - title.cell_len - len(when) - 2) + when, style="dim")
    tabs = []
    for i, name in enumerate(["总览", "设备", "网络", "维护"], 1):
        tabs.extend(
            [
                (
                    " " + str(i) + " " + name + " ",
                    "bold black on bright_cyan" if page == i else "bold",
                ),
                " ",
            ]
        )
    return [title, line(*tabs)]


def machine(s):
    sysinfo = s.get("system") or {}
    if not sysinfo:
        return line(("系统采样不可用", WARM))
    cpu = "—" if s.get("cpu_percent") is None else f"{s['cpu_percent']:.1f}%"
    return line(
        "CPU ",
        (cpu, BRIGHT),
        " / ",
        sysinfo["cores"],
        " 核    内存 ",
        (amount(sysinfo["used"]), BRIGHT),
        " / ",
        amount(sysinfo["memory"]),
        "    负载 ",
        sysinfo["load1"],
    )


def summary(cfg, s, hist, w, h):
    a = s["sessions"]
    m = s["usage"]
    cert = s["certificate"]
    rates = s["rates_Bps"]
    body = []
    if m:
        phase = " · 调试" if m["phase"] == "trial" else ""
        a1 = gauge("客户端", m["client"], m["caps"]["client"], w)
        a2 = gauge("公网口", m["wire"], m["caps"]["wire"], w)
        body.append(
            boxgroup(
                "流量  /  " + m["month"] + " UTC" + phase,
                [
                    a1,
                    a2,
                    line(
                        ("客户端  ", MUTED),
                        "↑ ",
                        f"{m['up'] / 1e9:.3f} GB",
                        "    ↓ ",
                        f"{m['down'] / 1e9:.3f} GB",
                        ("    每月 1 日重置", MUTED),
                    ),
                ],
            )
        )
    else:
        body.append(boxgroup("流量", [line(("计量不可用，按 C 运行检查", BAD))]))
    speed = [
        line("客户端  ↑ ", (rate(rates["up"]), BRIGHT), "    ↓ ", (rate(rates["down"]), MINT)),
        line(
            s["interface"], "  接收 ", rate(rates["rx_bytes"]), "    发送 ", rate(rates["tx_bytes"])
        ),
    ]
    if h >= 23 and hist["down"]:
        n = max(5, min(60, w - 23))
        speed.append(line(("下载趋势  ", MUTED), (spark(hist["down"], n), MINT)))
    if a:
        speed.append(
            line(
                "当前身份 ",
                (len(a["accounts"]), BRIGHT),
                " / ",
                len(s.get("roster") or []),
                "    连接 ",
                a["anytls"] + a["hysteria2"],
                "    HY2 ",
                a["hysteria2"],
                "   AnyTLS ",
                a["anytls"],
            )
        )
    else:
        speed.append(line(("连接统计暂不可用", WARM)))
    body.append(boxgroup("实时  /  应用连接与网卡速率", speed))
    health = [unit_line(s), machine(s)]
    if cert:
        healthy = cert["days"] > 21 and cert["synchronized"] and cert.get("tcp_tls") == "match"
        health.append(
            line(
                "TLS ",
                (str(cert["days"]) + " 天", MINT if healthy else WARM),
                "   ",
                cert["expires"][:10],
                "    ",
                cert["managed_by"],
                ("  续期已启用", MINT) if cert["renewal"] else ("  检查续期", WARM),
            )
        )
    body.append(boxgroup("健康", health))
    return body


def device_page(s, index, h, w):
    entries = s.get("roster") or ["owner"]
    active = s.get("sessions")
    table = Table.grid(expand=True, padding=(0, 1))
    table.add_column(ratio=3, no_wrap=True, overflow="ellipsis")
    for _ in range(3):
        table.add_column(justify="right")
    table.add_row("身份 / 设备别名", "HY2", "AnyTLS", "状态", style="dim")
    shown = min(len(entries), max(1, h - 13))
    left = min(len(entries) - shown, max(0, index - shown + 1))
    for i in range(left, left + shown):
        name = entries[i]
        current = active["accounts"].get(name) if active else None
        last = s["recent_seconds"].get(name)
        state = "在线" if current else (str(last) + " 秒前" if last is not None else "无连接")
        if not active:
            state = "未知"
        table.add_row(
            ("› " if i == index else "  ") + name,
            str(current["hysteria2"]) if current else "—",
            str(current["anytls"]) if current else "—",
            state,
            style="bold black on bright_cyan" if i == index else "green" if current else "",
        )
    n = len(active["accounts"]) if active else "?"
    extra = [line(("每个独立订阅算一个身份。近期状态仅统计面板开启期间。", MUTED))]
    if active and active["unknown"]:
        extra.append(line(("未归属的连接  ", WARM), active["unknown"]))
    return [
        boxgroup(f"在线身份 {n} / {len(entries)}   ·   当前 {index + 1} / {len(entries)}", [table]),
        *extra,
        line("↑ ↓ 选择   L 查看订阅   A 新增   X 撤销所选"),
    ]


def network_page(s, h, w):
    a = s.get("nic") or {}
    r = s["rates_Bps"]
    q = s.get("queue") or {}
    sysinfo = s.get("system") or {}
    m = s.get("usage") or {}
    ena = s["ena"] or {}
    ram = s.get("service_memory") or {}
    return [
        boxgroup(
            "网卡  /  " + s["interface"],
            [
                line(
                    "接收  ",
                    (rate(r["rx_bytes"]), BRIGHT),
                    "    累计 ",
                    amount(a.get("rx_bytes")),
                    "    丢弃 ",
                    a.get("rx_dropped", "—"),
                ),
                line(
                    "发送  ",
                    (rate(r["tx_bytes"]), MINT),
                    "    累计 ",
                    amount(a.get("tx_bytes")),
                    "    丢弃 ",
                    a.get("tx_dropped", "—"),
                ),
                line(
                    "TCP ",
                    sysinfo.get("cc", "—"),
                    "    根队列 ",
                    q.get("root", "—"),
                    "    FQ-CoDel × ",
                    q.get("fq_codel", "—"),
                    "    队列丢包 ",
                    q.get("drops", "—"),
                ),
                line(
                    "带宽限额计数   入 ",
                    ena.get("bw_in_allowance_exceeded", "—"),
                    "    出 ",
                    ena.get("bw_out_allowance_exceeded", "—"),
                    "    PPS ",
                    ena.get("pps_allowance_exceeded", "—"),
                ),
                line(("驱动统计为累计值，观察变化量判断近期限制。", MUTED)),
            ],
        ),
        boxgroup(
            "资源",
            [
                machine(s),
                line(
                    "sing-box ",
                    amount(ram.get("sing-box")),
                    "   HAProxy ",
                    amount(ram.get("haproxy")),
                    "   TLS ",
                    amount(ram.get("edge-tls")),
                    "   计量 ",
                    amount(ram.get("edge-meter")),
                ),
                line(
                    "磁盘可用 ",
                    amount(sysinfo.get("disk_available")),
                    "   运行 ",
                    round(sysinfo.get("uptime", 0) / 3600, 1),
                    " h",
                ),
            ],
        ),
        boxgroup(
            "防火墙  /  当前计量表",
            [
                line(
                    "限流 ",
                    m.get("rate_drop", "—"),
                    "   无效包 ",
                    m.get("invalid", "—"),
                    "   内网拦截 ",
                    m.get("private_block", "—"),
                    "   超额 ",
                    m.get("refused", "—"),
                )
            ],
        ),
    ]


def maintenance(cfg, s):
    cert = s.get("certificate")
    rows = [line(cfg["domain"]), unit_line(s)]
    if cert:
        rows += [
            line("有效期至 ", cert["expires"], "   剩 ", cert["days"], " 天"),
            line("本机 TCP 443  ", {
                "match": ("证书匹配", MINT),
                "mismatch": ("证书不匹配", BAD),
                "invalid": ("证书验证失败", BAD),
                "unavailable": ("监听不可用", WARM),
            }.get(cert.get("tcp_tls"), ("尚未检测", WARM))),
            line(
                cert["managed_by"],
                "  ",
                ("自动续期已启用", MINT) if cert["renewal"] else ("核对续期任务", WARM),
                "   ",
                ("证书已同步", MINT) if cert["synchronized"] else ("需要同步", BAD),
            ),
        ]
    else:
        rows.append(line(("无法读取证书", BAD)))
    return [
        boxgroup("服务与证书", rows),
        boxgroup(
            "操作  /  变更需二次确认",
            [
                line(
                    ("C ", BRIGHT),
                    "健康检查     ",
                    ("U ", BRIGHT),
                    "到期续签检查     ",
                    ("F ", BRIGHT),
                    "重新加载证书",
                ),
                line(("B ", BRIGHT), "重启协议     ", ("K ", BRIGHT), "轮换全部订阅和密码"),
                line(
                    ("I ", BRIGHT),
                    "查看安装命令   ",
                    ("D ", BRIGHT),
                    "开关分发   当前 ",
                    ("已开启", MINT) if s.get("distribution") else "已关闭",
                ),
                line(("G ", BRIGHT), "更换安装地址   ", ("L ", BRIGHT), "查看主订阅"),
                line(("P ", BRIGHT), "仅刷新订阅与安装包，TCP 连接活跃时取消"),
                line(("T ", BRIGHT), "检查服务器到 ChatGPT 的 HTTPS 证书"),
            ],
        ),
        line(("TLS 1.3 + ECH 适用于兼容客户端。外部仍可见公网域名与流量规模。", MUTED)),
    ]


def render(cfg, s, hist, page, index, w, h, note=""):
    items = top(cfg, s, page, w)
    if page == 1:
        items += summary(cfg, s, hist, w, h)
    elif page == 2:
        items += device_page(s, index, h, w)
    elif page == 3:
        items += network_page(s, h, w)
    else:
        items += maintenance(cfg, s)
    if s["unavailable"]:
        items.append(line(("暂不可用  " + ", ".join(s["unavailable"]), WARM)))
    if note:
        items.append(line((note, BRIGHT)))
    items.append(line((" 1–4 切换   L 订阅   C 检查   R 刷新   Q 退出", MUTED)))
    return Group(*items)


def keypress(timeout):
    fd = sys.stdin.fileno()
    saved = termios.tcgetattr(fd)
    try:
        tty.setcbreak(fd)
        if not select.select([fd], [], [], max(0, timeout))[0]:
            return ""
        raw = os.read(fd, 10)
        if raw in (b"\x03", b"\x04", b""):
            return "q"
        return {
            b"\x1b[A": "up",
            b"\x1b[B": "down",
            b"\x1b[C": "right",
            b"\x1b[D": "left",
            b"\x1b": "q",
            b"\t": "right",
        }.get(raw, raw.decode(errors="ignore").lower()[:1])
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, saved)


def operation(c, key, who, s):
    c.clear()
    c.show_cursor(True)
    c.print(Text("EDGE PROXY  /  运维", style=BRIGHT))

    def ask(message):
        return c.input(Text(message + "  ", style="bold")).strip()

    def confirm(message):
        return ask(message + "  输入 yes 确认，回车取消") == "yes"

    def run(*args, private=False, answer=""):
        p = sp.run([CLI, *args], input=answer, text=True, capture_output=True, timeout=340)
        if p.returncode != 0 and args[0] == "tls-check" and p.stdout.strip():
            c.print(Text(p.stdout.rstrip()))
            return False
        if p.returncode != 0:
            msg = re.sub(r"[a-zA-Z0-9_-]{36,}", "[hidden]", p.stderr.strip())[:280]
            c.print(Text(msg or "操作未完成，请执行 sudo proxyctl check", style=BAD))
            return False
        if private:
            c.print(Text("下方是私人链接或命令，离开本页后清屏。", style=WARM))
        c.print(Text(p.stdout.rstrip(), style="bold" if private else "green"), soft_wrap=True)
        return True

    def link(name):
        options = {
            "1": "auto",
            "2": "clash",
            "3": "lite",
            "4": "singbox",
            "5": "mixed",
            "6": "uri",
            "7": "private",
            "8": "private-lite",
            "": "auto",
        }
        c.print(Text("1 自动  2 Mihomo  3 轻量  4 sing-box TUN  5 本机代理  6 节点"))
        c.print(Text("7 Mihomo 隐私 DNS  8 轻量隐私 DNS（未分类域名通过网关解析）"))
        val = ask("身份 " + name + "    格式 [1]   Q 取消")
        if val in options:
            args = ["link"] if name == "owner" else ["device", "link", name]
            run(*args, options[val], private=True)

    if key == "l":
        link(who)
    elif key == "c":
        run("check")
    elif key == "t":
        if confirm("通过当前服务器对 8 个 ChatGPT 公开地址做 TLS 握手，不发送账号信息。"):
            run("tls-check")
    elif key == "a":
        name = ask("新设备别名，使用小写英文字母、数字、- 或 _，最多 24 位")
        if name and confirm("新增 " + name + " 将重载服务，活动连接可能重连。"):
            if run("device", "add", name):
                link(name)
    elif key == "x":
        if who == "owner":
            c.print("主订阅不能单独删除。请在维护页管理凭据。")
        elif ask("撤销 " + who + " 将重启两种协议。输入完整别名确认") == who:
            run("device", "revoke", who, answer="REVOKE\n")
    elif key == "i":
        c.print("安装命令只包含发布包。请在新的独立服务器上执行。")
        run("installer", "verified", private=True)
    elif key in ("d", "g"):
        action = "rotate" if key == "g" else ("disable" if s["distribution"] else "enable")
        words = {"rotate": "换新安装地址", "enable": "开启私有分发", "disable": "关闭私有分发"}
        if confirm(words[action] + " 将重载服务。"):
            run("installer", action)
    elif key == "k":
        if ask("所有旧链接及密码将作废，所有设备须重新导入。输入 ROTATE 确认") == "ROTATE":
            run("rotate", answer="ROTATE\n")
    else:
        commands = {
            "u": ("renew", "仅在需要时签发及加载证书"),
            "f": ("cert", "从证书源重新加载 TLS"),
            "p": ("refresh", "只重载订阅前端，保留代理凭据与流量额度"),
            "b": ("restart", "重启两种协议并断开现有连接"),
        }
        if key in commands:
            cmd, note = commands[key]
            if confirm(note + "。"):
                run(cmd)
    ask("按回车返回面板")
    c.clear()
    c.show_cursor(False)


def main(cfg, argv, snapshot=False):
    p = argparse.ArgumentParser(prog="proxyctl panel")
    p.add_argument("--once", action="store_true", help="Print a single snapshot.")
    p.add_argument(
        "--json",
        action="store_true",
        help="Safe aggregate JSON without addresses, secrets or destinations.",
    )
    p.add_argument("--page", type=int, default=1, choices=[1, 2, 3, 4])
    p.add_argument("--interval", type=float, default=1, choices=[0.5, 1, 2, 5])
    args = p.parse_args(argv)
    c = Console(highlight=False)
    telemetry = Sample(cfg)
    hist = {"down": collections.deque(maxlen=80)}
    page = args.page
    index = 0

    def sample(force=False):
        s = telemetry.refresh(time.monotonic(), force)
        hist["down"].append(s["rates_Bps"]["down"] or 0)
        return s

    first = sample()
    if snapshot or args.json or args.once or not (sys.stdin.isatty() and c.is_terminal):
        time.sleep(0.5)
        s = sample()
        if args.json:
            print(json.dumps(s, ensure_ascii=False))
        else:
            c.print(render(cfg, s, hist, page, index, c.width, max(26, c.height)))
        return
    try:
        with c.screen(hide_cursor=True) as screen:
            s = first
            tick = time.monotonic() + args.interval
            while True:
                roster = s["roster"] or ["owner"]
                index = min(max(index, 0), len(roster) - 1)
                view = render(cfg, s, hist, page, index, c.width, c.height)
                if c.height < 18 or c.width < 48:
                    view = Group(
                        line(("Edge Proxy", BRIGHT), "  ", badge(s)),
                        line(
                            "↑ ", rate(s["rates_Bps"]["up"]), "   ↓ ", rate(s["rates_Bps"]["down"])
                        ),
                        line("请放大终端至 48 列 × 18 行以上。"),
                        line("Q 退出，单次查看用 proxyctl stats"),
                    )
                screen.update(view)
                key = keypress(tick - time.monotonic())
                if key == "q":
                    break
                if key in ("1", "2", "3", "4"):
                    page = int(key)
                if key in ("right", "left"):
                    page = (page - 1 + (1 if key == "right" else -1)) % 4 + 1
                if page == 2 and key in ("up", "down"):
                    index = (index + (-1 if key == "up" else 1)) % len(roster)
                if (
                    key in ("c", "l")
                    or (page == 2 and key in ("x", "a"))
                    or (page == 4 and key in ("u", "f", "b", "k", "i", "d", "g", "p", "t"))
                ):
                    who = roster[index] if page == 2 else "owner"
                    try:
                        operation(c, key, who, s)
                    finally:
                        c.show_cursor(False)
                    key = "r"
                if key == "r" or time.monotonic() >= tick:
                    s = sample(key == "r")
                    tick = time.monotonic() + args.interval
    except (KeyboardInterrupt, EOFError):
        pass
    finally:
        c.show_cursor(True)
