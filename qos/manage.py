#!/usr/bin/python3 -I
"""Manage only the independent scheduling service, never the gateway."""

import fcntl
import hashlib
import json
import os
import shutil
import subprocess as sp
import sys
import time
from pathlib import Path

sys.dont_write_bytecode = True
os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from control import installed, validate_device  # noqa: E402
from flow import DEFAULT_IFB, check, output  # noqa: E402

VERSION = "1.8.0"
DEST = Path("/opt/edge-flow")
CMD = Path("/usr/local/sbin/edge-flow")
SERVICE = "edge-flow.service"
UNIT = Path("/etc/systemd/system") / SERVICE
STATUS = Path("/run/edge-flow/stats.json")
NAMES = (
    "control.py",
    "preflight.py",
    "flow.py",
    "flow.bpf.c",
    "flow.o",
    "manage.py",
    SERVICE,
    "lab.py",
    "build.sh",
)
DEFAULTS = ("sing-box", "edge-tls", "edge-meter", "haproxy")
LOCK = Path("/etc/edge-proxy/admin.lock")


def digest(f):
    check(f.is_file() and not f.is_symlink(), "Expected a regular file")
    return hashlib.sha256(f.read_bytes()).hexdigest()


def verify(base):
    manifest = base / "SHA256SUMS"
    check(not manifest.is_symlink() and manifest.is_file(), "Manifest missing")
    expected = {}
    for line in manifest.read_text(encoding="ascii").splitlines():
        sha, name = line.split("  ", 1)
        check(name in NAMES and name not in expected, "Unexpected manifest entry")
        expected[name] = sha
    check(len(expected) == len(NAMES), "Incomplete manifest")
    for name in NAMES:
        check(digest(base / name) == expected[name], "Mismatch in " + name)


def state():
    data = json.loads(STATUS.read_text())
    p = int(output("systemctl", "show", "-p", "MainPID", "--value", SERVICE))
    check(
        p and data["pid"] == p and -2 <= time.time() - data["ts"] < 7,
        "调度器未运行或统计已过期",
    )
    check(data["mode"] == "active", "非调度模式")
    return data


def present():
    check(
        HERE == DEST
        and CMD.is_symlink()
        and CMD.resolve() == DEST / "manage.py"
        and digest(UNIT) == digest(DEST / SERVICE),
        "Installed files differ",
    )
    verify(DEST)


def status(raw=False):
    print(view(state(), raw))


def view(z, raw=False):
    if raw:
        return json.dumps(z, sort_keys=True, separators=(",", ":"))
    delay = z["time_ns"] / max(1, z["timed"]) / 1e6
    lines = [
        f"Edge Flow {VERSION}   自动调度运行中   新建 HTTPS TCP 回包",
        f"参考速率 {z['rate']} Mbps   单次计划等待上限 {z['hold_us'] / 1000:.2f} ms",
        f"新连接 {z['new_tcp']}   持续下载识别 {z['bulk']} 次   触发调度 {z['protected_flows']} 次",
        f"轻量响应 {z['light_bytes'] / 1e6:.2f} MB   连续分段 {z['stream_bytes'] / 1e6:.2f} MB",
        f"持续下载 {z['bulk_bytes'] / 1e6:.2f} MB   无竞争直接通过 {z['unopposed'] / 1e6:.2f} MB",
        f"让行计数  小响应 {z['grant_light']}   分段 {z['grant_stream']}",
        f"计划延后 {z['timed']} 批   平均 {delay:.3f} ms   内核等待 {z['fq_wait']} 次",
        f"当前积压 {z['queue_bytes']} B   队列丢弃 {z['qdrops']}   接口丢弃 {z['rx_dropped'] + z['tx_dropped']}",
        "以上为本次服务启动以来的分类记录，含合并的网络包。月度流量以 proxyctl 为准。",
    ]
    return "\n".join(lines)


def ctl(*args):
    sp.run(("systemctl", *args), check=True, timeout=30)


def pids():
    result = tuple(
        int(output("systemctl", "show", "--value", "-p", "MainPID", unit))
        for unit in DEFAULTS
    )
    check(all(n > 0 for n in result), "Base gateway is not ready")
    return result


def guarded():
    dev, rate = installed()
    validate_device(dev)
    check(not Path("/sys/class/net", DEFAULT_IFB).exists(), "Unexpected IFB")
    check(
        all(
            shutil.which(s)
            for s in ["nft", "tc", "bpftool", "ip", "unshare", "systemctl"]
        ),
        "Missing kernel tools",
    )
    return dev, rate


def selftest():
    verify(HERE)
    proc = sp.run(
        ["unshare", "--net", "/usr/bin/python3", "-IBu", str(HERE / "lab.py")],
        cwd=HERE,
        capture_output=True,
        text=True,
        timeout=50,
    )
    check(
        proc.returncode == 0 and "detached " in proc.stdout,
        "Private network self-test failed. No live activation. Run unshare --net python3 -IBu lab.py for details.",
    )


def healthy():
    until = time.monotonic() + 10
    while time.monotonic() < until:
        try:
            z = state()
            if z["ts"] > 0:
                dev, _ = installed()
                validate_device(dev, True)
                return
        except (OSError, RuntimeError, ValueError, sp.CalledProcessError):
            pass
        time.sleep(0.3)
    raise RuntimeError("Scheduler health check failed")


def start():
    if (
        output("systemctl", "show", "--value", "-p", "ActiveState", SERVICE).strip()
        == "active"
    ):
        healthy()
        return
    guarded()
    ctl("start", SERVICE)
    healthy()
    # Wait for at least one guarded sampling interval before enabling at boot.
    time.sleep(2.5)
    healthy()
    ctl("enable", SERVICE)


def stop():
    ctl("disable", "--now", SERVICE)
    check(
        not Path("/sys/class/net", DEFAULT_IFB).exists(),
        "Check leftover IFB before removing the scheduler",
    )


def protected_parent(p):
    info = p.stat()
    check(
        p == p.resolve()
        and p.is_dir()
        and info.st_uid == 0
        and not info.st_mode & 0o022,
        "Untrusted install directory",
    )


def remove_owned():
    # Deliberately non-recursive. Never remove unexpected files or links.
    protected_parent(DEST)
    known = {*NAMES, "SHA256SUMS"}
    check({x.name for x in DEST.iterdir()} == known, "Unknown installed assets")
    verify(DEST)
    check(
        CMD.is_symlink()
        and CMD.resolve() == DEST / "manage.py"
        and digest(UNIT) == digest(DEST / SERVICE),
        "Modified entry points",
    )
    CMD.unlink()
    UNIT.unlink()
    for k in known:
        (DEST / k).unlink()
    DEST.rmdir()
    ctl("daemon-reload")


def setup(test=False):
    check(sys.byteorder == "little", "Little-endian Linux required")
    for p in (DEST, UNIT, CMD):
        protected_parent(p.parent)
        check(not p.is_symlink() and not p.exists(), "Already exists: " + p.name)
    check(
        not output(
            "systemctl", "show", "--value", "-p", "FragmentPath", SERVICE
        ).strip(),
        "Service name in use",
    )
    before = pids()
    dev, rate = guarded()
    selftest()
    print(f"网关检查和独立网络测试通过，参考速率 {rate} Mbps", flush=True)
    if test:
        return
    added = []
    created = False
    unit_added = False
    linked = False
    try:
        DEST.mkdir(mode=0o755)
        created = True
        for k in (*NAMES, "SHA256SUMS"):
            path = DEST / k
            with path.open("xb") as f:
                added.append(path)
                f.write((HERE / k).read_bytes())
            path.chmod(0o755 if k in ("manage.py", "build.sh") else 0o644)
        verify(DEST)
        with UNIT.open("xb") as f:
            unit_added = True
            f.write((DEST / SERVICE).read_bytes())
        UNIT.chmod(0o644)
        CMD.symlink_to(DEST / "manage.py")
        linked = True
        sp.run(["systemd-analyze", "verify", str(UNIT)], check=True, timeout=25)
        ctl("daemon-reload")
        check(
            Path(
                output(
                    "systemctl", "show", "--value", "-p", "FragmentPath", SERVICE
                ).strip()
            )
            == UNIT,
            "Unexpected unit path",
        )
        start()
        check(pids() == before, "Gateway processes changed")
        status()
    except BaseException:
        if unit_added:
            if output(
                "systemctl", "show", "--value", "-p", "FragmentPath", SERVICE
            ).strip() == str(UNIT):
                ctl("stop", SERVICE)
                ctl("disable", SERVICE)
        if linked and CMD.is_symlink() and CMD.resolve() == DEST / "manage.py":
            CMD.unlink()
        if unit_added:
            UNIT.unlink()
        for path in added:
            path.unlink()
        if created:
            DEST.rmdir()
        if unit_added:
            ctl("daemon-reload")
        raise


def main():
    os.umask(0o077)
    check(os.getuid() == 0, "请使用 sudo edge-flow")
    action = (
        sys.argv[1] if len(sys.argv) == 2 else "status" if len(sys.argv) == 1 else "?"
    )
    if action in ("status", "json"):
        if not STATUS.exists():
            print(
                '{"mode":"inactive"}'
                if action == "json"
                else "调度未运行，流量走原路径。"
            )
        else:
            status(action == "json")
        return
    if action == "test":
        return selftest()
    check(
        action in ("check", "install", "on", "off", "uninstall"),
        "edge-flow [status|json|test|check|install|on|off|uninstall]",
    )
    check(LOCK.exists() and LOCK.resolve() == LOCK, "Base gateway lock not found")
    with LOCK.open("r+") as fd:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if action in ("install", "check"):
            return setup(action == "check")
        present()
        if action == "on":
            try:
                start()
            except BaseException:
                ctl("stop", SERVICE)
                raise
            status()
        else:
            stop()
            if action == "uninstall":
                remove_owned()
            print("调度已停用，网关服务保持原状。")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, sp.SubprocessError) as exc:
        print("Edge Flow", type(exc).__name__, str(exc)[:180], file=sys.stderr)
        raise SystemExit(1)
