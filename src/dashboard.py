"""SSH-only terminal console. Sampling stops when the operator exits."""

import argparse
import collections
import datetime as dt
import errno
import json
import os
import re
import select
import subprocess as sp
import sys
import time

from rich.console import Console, Group
from rich.segment import Segment
from rich.text import Text

from telemetry import Sample, UNITS

BRIGHT = "bold bright_cyan"
MINT = "bold green"
WARM = "bold yellow"
BAD = "bold red"
MUTED = "dim"
CLI = "/usr/local/sbin/proxyctl"
METERS = {"client": "客户端", "wire": "公网口"}
SOURCES = {
    "sessions": "连接",
    "usage": "计量",
    "nic": "网卡",
    "cpu": "CPU",
    "system": "系统",
    "units": "服务",
    "service_memory": "服务内存",
    "certificate": "证书",
    "roster": "身份列表",
    "queue": "队列",
    "ena": "ENA",
    "distribution": "分发",
}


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


def heading(title, w, hint=""):
    label = line((title, "bold"))
    tail = line((" " + hint, MUTED)) if hint else line()
    size = w - label.cell_len - tail.cell_len - 1
    if size < 1:
        return line(label, " ", tail)
    return line(label, (" " + "─" * size, MUTED), tail)


def sections(h, *groups):
    """Separate sections when there is room, keeping every data row first."""
    extra = h - sum(map(len, groups))
    rows = []
    for group in groups:
        if rows and extra > 0:
            rows.append(line())
            extra -= 1
        rows.extend(group)
    return rows


def amount(n):
    if n is None:
        return "—"
    for step in ("B", "KiB", "MiB", "GiB", "TiB"):
        if n < 1024 or step == "TiB":
            return f"{n:.1f} {step}"
        n /= 1024


def rate(n, *, as_bytes=False):
    """Format measured bytes per second in decimal units, independent of quotas."""
    if n is None:
        return "采样中"
    value = n if as_bytes else n * 8
    unit = "B/s" if as_bytes else "bps"
    # Promote rounded boundaries too, keeping each unit below 1000.
    if round(value / 1e6, 2) >= 1000:
        return f"{value / 1e9:.2f} G{unit}"
    if round(value / 1000, 1) >= 1000:
        return f"{value / 1e6:.2f} M{unit}"
    if value >= 1000:
        return f"{value / 1000:.1f} {'k' if as_bytes else 'K'}{unit}"
    return f"{value:g} {unit}"


def traffic(n):
    # Decimal units follow the billing counters. Never round a positive balance
    # down to zero or round a near-limit value up to the full quota.
    if not n:
        return "0 GB"
    for scale, suffix in ((10**9, "GB"), (10**6, "MB"), (1000, "kB"), (1, "B")):
        if n >= scale:
            whole, rest = divmod(n, scale)
            tail = f"{rest * 1000 // scale:03d}".rstrip("0")
            return str(whole) + ("." + tail if tail else "") + " " + suffix


def compact_pair(title, first, second, w):
    """Keep both directions and their units together on a small terminal."""
    left, right = first.replace(" ", ""), second.replace(" ", "")
    row = line(title, left, " ", right)
    if row.cell_len <= w:
        return row
    row = line(left, " ", right)
    return row if row.cell_len <= w else line(left, right)


def gauge(title, n, total, width):
    color = BAD if n >= total else WARM if 10 * n >= 9 * total else BRIGHT
    # Keep the full bar and 100% reserved for actual exhaustion.
    tenths = 1000 if n >= total else min(999, (1000 * n + total // 2) // total)
    used = f"{tenths / 10:5.1f}%"
    left = traffic(max(0, total - n))
    limit = traffic(total)
    prefix = line(title, "  ", ("剩余 " + left.ljust(12), color))
    suffix = line("  限额 ", limit.ljust(10), "  已用 ", traffic(n).rjust(12))
    size = min(38, width - prefix.cell_len - suffix.cell_len - 10)
    if size >= 4:
        fill = min(size, n * size // total)
        return line(
            prefix,
            suffix,
            "  ",
            ("━" * fill, color),
            ("─" * (size - fill), MUTED),
            "  ",
            (used, color),
        )
    if size >= 0:
        return line(prefix, suffix, "    ", (used, color))
    row = line(title, "  ", ("剩余 " + left, color), "  限额 ", limit)
    if row.cell_len + 9 <= width:
        return line(row, "   ", (used, color))
    if row.cell_len <= width:
        return row
    if left.endswith(" GB") and limit.endswith(" GB"):
        left = left[:-3]
    if width < 28:
        title = title[:2]
        limit = limit.replace(" ", "")
    return line(title, (" 剩" + left.replace(" ", ""), color), "/限", limit)


def spark(points, size):
    values = list(points)[-size:]
    maximum = max([v for v in values if v is not None] + [1])
    return "".join(" " if v is None else "▁▂▃▄▅▆▇█"[round(7 * v / maximum)] for v in values)


def unit_line(s, w):
    units = s.get("units") or {}
    problems = [name for name in UNITS if units.get(name) != "active"]
    if not units:
        return line(("服务状态未知", WARM), "  C 检查")
    if problems:
        details = [f"{name}/{units.get(name, '?')}" for name in problems]
        return line(("服务异常  ", BAD), "  ".join(details))
    label = line(("服务全部运行", MINT))
    names = "  ".join(UNITS)
    return line(label, "  ", names) if label.cell_len + len(names) + 2 <= w else label


def badge(s):
    units = s.get("units") or {}
    m = s.get("usage")
    cert = s.get("certificate")
    if not m:
        return "计量不可用", BAD
    for k, name in METERS.items():
        if m[k] >= m["caps"][k]:
            return name + "额度已用尽", BAD
    if not units:
        return "服务状态未知", WARM
    for name in UNITS:
        if name != "vnstat" and units.get(name) != "active":
            return name + " 异常", BAD
    if not cert:
        return "证书未知", WARM
    if cert.get("tcp_tls") in ("invalid", "mismatch"):
        return "TCP 证书异常", BAD
    if cert["days"] < 0:
        return "证书已过期", BAD
    if cert["days"] <= 7:
        return "证书即将过期", BAD
    for k, name in METERS.items():
        if 10 * m[k] >= 9 * m["caps"][k]:
            return name + "余量≤10%", WARM
    if cert.get("tcp_tls") != "match":
        return "TCP 待检查", WARM
    if not cert["synchronized"]:
        return "证书未同步", WARM
    if cert["days"] <= 21 or not cert["renewal"]:
        return "检查续期", WARM
    if units.get("vnstat") != "active":
        return "vnstat 异常", WARM
    if s["unavailable"]:
        return "部分采样缺失", WARM
    return "运行正常", MINT


def top(cfg, snap, page, w):
    moment = dt.datetime.fromtimestamp(snap["sampled_at"], dt.timezone.utc)
    when = moment.strftime("%m-%d %H:%M:%S UTC" if w >= 64 else "%H:%M:%S UTC")
    status = line(badge(snap))
    name = line(("EDGE PROXY  ", BRIGHT), (cfg["label"], "bold"), "    ")
    if name.cell_len + status.cell_len + len(when) + 2 > w:
        name = line((cfg["label"], BRIGHT), "  ")
    if name.cell_len + status.cell_len + len(when) + 2 > w:
        name = line()
    title = line(name, status)
    gap = w - title.cell_len - len(when)
    if gap > 0:
        title.append(" " * gap + when)
    tabs = []
    for i, label in enumerate(["总览", "设备", "网络", "维护"], 1):
        item = str(i) + (" " if w >= 32 else "") + label
        if w < 28:
            tabs.append((">" + item, "bold reverse") if page == i else item)
            if i != 4:
                tabs.append(" ")
            continue
        active = ("[" + item + "]", "bold reverse") if page == i else (" " + item + " ", "bold")
        tabs.append(active)
        if i < 4 and w >= 38:
            tabs.append("    " if w >= 44 else "  ")
    return [title, line(*tabs)]


def machine(s, w):
    sysinfo = s.get("system") or {}
    if not sysinfo:
        return line(("系统采样不可用", WARM))
    cpu = "—" if s.get("cpu_percent") is None else f"{s['cpu_percent']:.1f}%"
    used = amount(sysinfo["used"])
    if w < 28:
        return line("CPU ", (cpu, BRIGHT), " 内存", (used.replace(" ", ""), BRIGHT))
    resources = line("CPU ", (cpu, BRIGHT), "  内存 ", (used, BRIGHT))
    if w >= 48:
        resources.append(" / " + amount(sysinfo["memory"]))
    if w >= 64:
        resources.append(f"   {sysinfo['cores']} 核   负载 {sysinfo['load1']}")
    return resources


def session_line(s, w):
    a = s.get("sessions")
    roster = s.get("roster")
    if not a:
        return line(("应用连接统计不可用", WARM))
    count = a["hysteria2"] + a["anytls"]
    total = str(len(roster)) if roster else "?"
    row = line("在线身份 ", (len(a["accounts"]), BRIGHT), "/", total, "  连接 ", (count, BRIGHT))
    if w >= 48:
        row.append(f"  HY2 {a['hysteria2']}  AnyTLS {a['anytls']}")
    if a["unknown"] and w >= 56:
        row.append(f"  未归属 {a['unknown']}", style=WARM)
    return row


def cert_line(cert, w):
    if not cert:
        return line(("证书状态未知", WARM), "  4 维护")
    days = cert["days"]
    text = "已过期" if days < 0 else "不足 1 天" if days == 0 else f"剩 {days} 天"
    row = line("TLS ", (text, BAD if days <= 7 else WARM if days <= 21 else MINT))
    if w >= 60:
        row.append("  有效至 " + cert["expires"][:10])
    if w >= 76:
        row.append("  " + cert["managed_by"])
    row.append(
        "  续期已启用" if cert["renewal"] else "  检查续期", style="" if cert["renewal"] else WARM
    )
    return row


def summary(cfg, s, hist, w, h):
    m = s.get("usage")
    r = s["rates_Bps"]
    quota = []
    if m:
        title = "月度流量" + (" · 调试" if m["phase"] == "trial" else "")
        hint = m["month"] + " UTC" + ("  每月 1 日重置" if w >= 44 else "")
        if h >= 8:
            quota.append(heading(title, w, hint))
        for k, name in METERS.items():
            quota.append(gauge(name, m[k], m["caps"][k], w))
        if h >= 10:
            label = "客户端累计  上传 " if w >= 46 else "累计上传 "
            up, down = traffic(m["up"]), traffic(m["down"])
            row = line(label, up, "  下载 ", down)
            if row.cell_len > w:
                row = compact_pair("累计", "↑" + up, "↓" + down, w)
            if row.cell_len <= w:
                quota.append(row)
    else:
        quota.append(line(("计量不可用", BAD), "  按 C 检查"))
    speeds = []
    chart = bool(m) and any(sum(v is not None for v in points) > 1 for points in hist.values())
    if h >= 12:
        hint = "客户端  ·  趋势按各自峰值缩放" if chart and w >= 48 else "客户端"
        speeds.append(heading("实时速率", w, hint))
    if not m:
        speeds.append(line(("上传与下载速率不可用", WARM)))
    elif h >= 9 or w < 36:
        for k, name, color in (("up", "上传", BRIGHT), ("down", "下载", MINT)):
            value = line((rate(r[k]), color))
            speed = line(name, "  ", " " * max(0, 12 - value.cell_len), value)
            if w >= 48:
                other = rate(r[k], as_bytes=True) if r[k] is not None else ""
                speed.append(other.rjust(14))
            size = min(72, w - speed.cell_len - 3)
            if size > 3 and chart:
                speed.append("   " + spark(hist.get(k, ()), size), style=color)
            speeds.append(speed)
    else:
        speeds.append(line("上传 ", (rate(r["up"]), BRIGHT), " 下载 ", (rate(r["down"]), MINT)))
    if h >= 13 and not s.get("nic"):
        speeds.append(line(("网卡统计不可用", WARM)))
    elif h >= 13:
        dev = s["interface"] if w >= 56 else "网卡"
        rx, tx = rate(r["rx_bytes"]), rate(r["tx_bytes"])
        row = line(dev, "  收 ", rx, "  发 ", tx)
        if row.cell_len > w:
            row = compact_pair("网卡", "收" + rx, "发" + tx, w)
        speeds.append(row)
    sessions = []
    if h >= 15:
        sessions.append(heading("应用连接", w, "2 查看设备"))
    sessions.append(session_line(s, w))
    if h >= 11 and w < 48 and s.get("sessions"):
        a = s["sessions"]
        sessions.append(
            line("HY2 ", a["hysteria2"], " AnyTLS ", a["anytls"], " 未归属 ", a["unknown"])
        )
    health = [unit_line(s, w), cert_line(s.get("certificate"), w), machine(s, w)]
    if h > sum(map(len, (quota, speeds, sessions, health))):
        health.insert(0, heading("健康", w, "4 维护"))
    return sections(h, quota, speeds, sessions, health)


def device_page(s, index, h, w):
    entries = s.get("roster")
    active = s.get("sessions")
    rows = [session_line(s, w)]
    if not entries:
        return rows + [line(("身份列表不可用", WARM), "  R 重试")]
    index = min(max(0, index), len(entries) - 1)
    tight = w < 30
    status_width = 6 if tight else 10
    hy, tls = (4, 7) if tight else (6, 8)
    name_width = max(5, w - status_width - hy - tls)
    title = "身份 " if name_width >= 10 else ""
    label = line((f"{title}{index + 1}/{len(entries)}", "bold"))
    label.truncate(name_width, pad=True)
    rows.append(line(label, " HY2 AnyTLS  状态" if tight else "   HY2  AnyTLS      状态"))
    actions = "↑↓选 L查 A增 X撤" if tight else "↑↓ 选择  L 订阅  A 新增  X 撤销"
    foot = [line((actions, BRIGHT))]
    if name_width < 26:
        foot.insert(0, line("" if tight else "选中 ", (entries[index], "bold")))
    if active and active["unknown"] and w < 56:
        foot.insert(0, line(("未归属的连接 ", WARM), active["unknown"]))
    if h >= 9:
        tip = "按订阅身份计数，所有身份共享额度。最近状态仅限面板打开期间。"
        foot.append(line((tip if w >= 64 else "按订阅计数，共享额度。", MUTED)))
    shown = max(1, h - len(rows) - len(foot))
    start = index // shown * shown
    for i in range(start, min(start + shown, len(entries))):
        name = entries[i]
        current = active["accounts"].get(name) if active else None
        last = s["recent_seconds"].get(name)
        seen = str(last) + ("s" if tight else " 秒前")
        state = "在线" if current else (seen if last is not None else "无连接")
        if not active:
            state = "未知"
        label = line(("> " if i == index else "  ") + name)
        label.truncate(name_width, pad=True)
        for protocol, cols in (("hysteria2", hy), ("anytls", tls)):
            label.append(str(current[protocol] if current else "—").rjust(cols))
        label.append(" " * (status_width - line(state).cell_len) + state)
        label.stylize("bold reverse" if i == index else "green" if current else "")
        rows.append(label)
    return rows + foot


def network_page(s, h, w):
    nic = s.get("nic") or {}
    r = s["rates_Bps"]
    q = s.get("queue") or {}
    info = s.get("system") or {}
    m = s.get("usage") or {}
    ena = s.get("ena") or {}
    ram = s.get("service_memory") or {}
    rows = [heading("网卡  " + s["interface"], w, "速率 / 累计" if w < 36 else "")]
    for key, label, color in (("rx", "接收", BRIGHT), ("tx", "发送", MINT)):
        k = key + "_bytes"
        total = amount(nic.get(k))
        if w < 32:
            total = total.replace(".0 ", " ").replace(" ", "")
        value = (rate(r[k]), color) if nic else ("不可用", WARM)
        row = line(label, " ", value, "  累计 " if w >= 36 else "  ", total)
        if row.cell_len > w:
            row = line(label, " ", (value[0].replace(" ", ""), value[1]), " ", total)
        if w >= 60:
            row.append(
                f"  丢弃 {nic.get(key + '_dropped', '—')}  错误 {nic.get(key + '_errors', '—')}"
            )
        rows.append(row)
    if w < 60:
        rows.append(
            line("丢弃  收 ", nic.get("rx_dropped", "—"), "   发 ", nic.get("tx_dropped", "—"))
        )
    pace_mbps = q.get("rate_mbps")
    pace = f"  {pace_mbps:g} Mbps" if isinstance(pace_mbps, (int, float)) and pace_mbps > 0 else ""
    rows.append(line("TCP ", info.get("cc", "—"), "  根队列 ", q.get("root", "—"), pace))
    rows.append(line("FQ-CoDel × ", q.get("fq_codel", "—"), "   队列丢包 ", q.get("drops", "—")))
    compact = h < 16
    limits = line(
        "ENA 累计 " if compact else "",
        "入 ",
        ena.get("bw_in_allowance_exceeded", "—"),
        "  出 ",
        ena.get("bw_out_allowance_exceeded", "—"),
        "  PPS ",
        ena.get("pps_allowance_exceeded", "—"),
    )
    if compact:
        rows.append(limits)
    else:
        rows.extend([heading("ENA 限制计数", w, "累计值，观察增量" if w >= 36 else "累计"), limits])
    change = s.get("ena_change")
    if change and h >= 10:
        inc = change["counts"]
        delta = line(
            f"{change['seconds']:.0f}s 增量  入 ", inc.get("bw_in_allowance_exceeded", "—"),
            "  出 ", inc.get("bw_out_allowance_exceeded", "—"),
            "  PPS ", inc.get("pps_allowance_exceeded", "—"),
        )
        if delta.cell_len <= w:
            if any(inc.get(k + "_allowance_exceeded", 0) for k in ("bw_in", "bw_out", "pps")):
                delta.stylize(WARM)
            rows.append(delta)
    resources = [] if compact else [heading("资源", w)]
    resources.append(machine(s, w))
    uptime = f"{info['uptime'] / 3600:.1f} h" if "uptime" in info else "—"
    resources.append(line("磁盘可用 ", amount(info.get("disk_available")), "  运行 ", uptime))
    for a, b in (("sing-box", "haproxy"), ("edge-tls", "edge-meter")):
        pair = line(a, " ", amount(ram.get(a)), "  ", b, " ", amount(ram.get(b)))
        if pair.cell_len <= w:
            resources.append(pair)
        else:
            resources.extend([line(a, " ", amount(ram.get(a))), line(b, " ", amount(ram.get(b)))])
    firewall = [] if compact else [heading("防火墙", w, "当前计量表 · 包")]
    firewall += [
        line("限流 ", m.get("rate_drop", "—"), "   无效包 ", m.get("invalid", "—")),
        line("内网拦截 ", m.get("private_block", "—"), "   超额 ", m.get("refused", "—")),
    ]
    return sections(h, rows, resources, firewall)


def maintenance(cfg, s, h, w):
    cert = s.get("certificate")
    rows = [heading("服务与证书", w)] if h >= 14 else []
    rows.extend([line(cfg["domain"]), unit_line(s, w)])
    if cert:
        rows += [
            line("有效至 ", cert["expires"]),
            line(
                "TCP 443  ",
                {
                    "match": ("证书匹配", MINT),
                    "mismatch": ("证书不匹配", BAD),
                    "invalid": ("证书验证失败", BAD),
                    "unavailable": ("监听不可用", WARM),
                }.get(cert.get("tcp_tls"), ("尚未检测", WARM)),
                "  ",
                ("已同步", MINT) if cert["synchronized"] else ("需要同步", BAD),
            ),
            line(cert["managed_by"], "  ", cert_line(cert, 40)) if w >= 36 else cert_line(cert, w),
        ]
    else:
        rows.append(line(("无法读取证书", BAD)))
    state = {True: "已开启", False: "已关闭", None: "未知"}[s.get("distribution")]
    actions = [
        heading("操作", w, "变更需二次确认"),
        line(("C ", BRIGHT), "健康检查    ", ("T ", BRIGHT), "ChatGPT 证书"),
        line(("U ", BRIGHT), "到期续签    ", ("F ", BRIGHT), "重载证书"),
        line(("B ", BRIGHT), "重启协议    ", ("K ", WARM), "轮换全部凭据"),
        line(("I ", BRIGHT), "安装命令    ", ("L ", BRIGHT), "主订阅"),
        line(("D ", BRIGHT), "切换分发 ", (state, "bold"), "  ", ("G ", BRIGHT), "换安装地址"),
        line(
            ("P ", BRIGHT),
            "刷新订阅与安装包，TCP 活跃时取消" if w >= 36 else "空闲时刷新订阅与安装包",
        ),
    ]
    if w >= 64 and h >= 14:
        actions.append(
            line(("TLS 1.3 + ECH 适用于兼容客户端。外部仍可见公网域名与流量规模。", MUTED))
        )
    return sections(h, rows, actions)


def render(cfg, s, hist, page, index, w, h, note="", offset=0):
    w = min(116, w)
    head = top(cfg, s, page, w)
    foot = []
    if s["unavailable"]:
        missing = "、".join(SOURCES.get(k, k) for k in s["unavailable"])
        foot.append(line(("暂不可用  " + missing, WARM)))
    if note:
        foot.append(line((note, BRIGHT)))
    keys = "L 订阅  C 检查  R 刷新  Q 退出"
    if w >= 48:
        keys = "1–4 切换页面    " + keys
    elif w < 30:
        keys = "L订阅 C检查 R刷新 Q 退出" if w >= 24 else "Q 退出"
    foot.append(line((keys, "bold")))
    room = max(0, h - len(head) - len(foot))
    if page == 1:
        rows = summary(cfg, s, hist, w, room)
    elif page == 2:
        rows = device_page(s, index, room, w)
    elif page == 3:
        rows = network_page(s, room, w)
    else:
        rows = maintenance(cfg, s, room, w)
    if page in (3, 4) and len(rows) > room >= 2:
        size = room - 1
        pages = (len(rows) + size - 1) // size
        current = offset % pages
        rows = rows[current * size : (current + 1) * size]
        rows.append(line(("↑↓ 翻页  ", BRIGHT), f"{current + 1}/{pages}"))
    if len(rows) + 1 < room:
        rows.insert(0, line())
    if len(rows) < room:
        rows.append(line())
    body = head + rows[:room]
    return Group(*body[: max(0, h - len(foot))], *foot[-h:])


def paint(c, view, before, w, h):
    """Send only changed rows in one flush, erasing leftovers after a shorter page."""
    frame = c.render_lines(view, c.options.update(width=w), pad=True)[:h]
    frame[-1:-1] = [[Segment(" " * w)]] * (h - len(frame))
    previous = before[2] if before and before[:2] == (w, h) else []
    with c:
        if not previous:
            c.clear()
        for i, row in enumerate(frame):
            if i >= len(previous) or row != previous[i]:
                c.update_screen_lines([row], y=i)
    return w, h, frame


def keypress(timeout):
    import termios
    import tty

    fd = sys.stdin.fileno()
    try:
        saved = termios.tcgetattr(fd)
        try:
            # TCSAFLUSH would discard keys typed during a slow sample.
            tty.setcbreak(fd, termios.TCSANOW)
            if not select.select([fd], [], [], max(0, timeout))[0]:
                return ""
            raw = os.read(fd, 10)
        finally:
            termios.tcsetattr(fd, termios.TCSADRAIN, saved)
    except termios.error:
        # SSH can close the PTY even while restoring its attributes.
        return "q"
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


def operation(c, key, who, s):
    c.clear()
    c.show_cursor(True)
    c.print(Text("EDGE PROXY  /  运维", style=BRIGHT))

    def ask(message):
        return c.input(Text(message + "  ", style="bold")).strip()

    def confirm(message):
        return ask(message + "  输入 yes 确认，回车取消") == "yes"

    def run(*args, private=False, answer=""):
        try:
            p = sp.run([CLI, *args], input=answer, text=True, capture_output=True, timeout=340)
        except (OSError, sp.TimeoutExpired):
            c.print(Text("操作中断或超时，请先按 C 检查状态。", style=BAD))
            return False
        if p.returncode != 0 and args[0] == "tls-check" and p.stdout.strip():
            c.print(Text(p.stdout.rstrip()))
            return False
        if p.returncode != 0:
            msg = re.sub(r"https?://\S+|[a-zA-Z0-9_-]{32,}", "[hidden]", p.stderr.strip())[:280]
            msg = re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", msg)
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

    if who is None and key in ("l", "a", "x"):
        c.print(Text("无法读取设备列表，请返回后按 R 刷新。", style=WARM))
    elif key == "l":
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
    elif key == "d" and s.get("distribution") is None:
        c.print(Text("无法读取分发状态，请返回后按 R 刷新。", style=WARM))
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
    hist = {k: collections.deque(maxlen=80) for k in ("up", "down")}
    page = args.page
    index = 0
    offset = 0

    def sample(force=False):
        started = time.monotonic()
        s = telemetry.refresh(started, force)
        for k, points in hist.items():
            points.append(s["rates_Bps"][k])
        # Include probe latency in the interval. After an overrun the next
        # sample starts a fresh interval, with no backlog of missed polls.
        return s, started + args.interval

    s, tick = sample()
    if (
        snapshot
        or args.json
        or args.once
        or c.is_dumb_terminal
        or not (sys.stdin.isatty() and c.is_terminal)
    ):
        time.sleep(0.5)
        s, _ = sample()
        if args.json:
            print(json.dumps(s, ensure_ascii=False))
        else:
            height = max(26, c.height, len(s.get("roster") or []) + 12 if page == 2 else 0)
            c.print(render(cfg, s, hist, page, index, c.width, height))
        return
    try:
        with c.screen(hide_cursor=True):
            before = None
            while True:
                roster = s.get("roster") or [None]
                w, h = c.size
                view = render(cfg, s, hist, page, index, w, h, offset=offset)
                before = paint(c, view, before, w, h)
                key = keypress(max(0, tick - time.monotonic()))
                if key == "q":
                    break
                if key in ("1", "2", "3", "4", "right", "left"):
                    offset = 0
                if key in ("1", "2", "3", "4"):
                    page = int(key)
                if key in ("right", "left"):
                    page = (page - 1 + (1 if key == "right" else -1)) % 4 + 1
                if page == 2 and key in ("up", "down"):
                    index = (index + (-1 if key == "up" else 1)) % len(roster)
                if page in (3, 4) and key in ("up", "down"):
                    offset += -1 if key == "up" else 1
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
                    before = None
                    key = "r"
                if key == "r" or time.monotonic() >= tick:
                    selected = roster[index]
                    s, tick = sample(key == "r")
                    updated = s.get("roster") or []
                    index = updated.index(selected) if selected in updated else 0
    except (KeyboardInterrupt, EOFError, BrokenPipeError):
        pass
    except OSError as exc:
        # The screen context restores the cursor on normal exit. Don't write
        # to a disconnected terminal again if reading or teardown failed.
        if exc.errno not in (errno.EIO, errno.EPIPE, errno.EBADF, errno.ENXIO):
            raise
