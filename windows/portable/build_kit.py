"""Build a private Windows launcher folder offline from a trusted source release."""

import argparse
import base64
import ctypes
import hashlib
import ipaddress
import os
from pathlib import Path, PureWindowsPath
import re
import stat
import subprocess
import sys
import tempfile


HERE = Path(__file__).absolute().parent
PROJECT = HERE.parents[1]
SMART = ("client/decisions.py", "client/smart.py", "src/base.py", "src/mihomo_rules.py",
         "src/privacy.py", "src/profiles.py")
CORE = SMART + ("client/fetch.py", "src/sitecheck.py")
REMOTE = {
    "打开管理面板": ("panel", "打开管理面板，按 Q 退出。", "正在连接管理面板。"),
    "查看订阅链接": ("link", "查看订阅链接。", "私人订阅，请先停止屏幕共享，勿转发链接。"),
    "连接服务器": ("", "打开 SSH 终端。", "输入 exit 并按回车即可断开。"),
}
LOCAL = {
    "手机扫码导入": ("mobile.py", "显示设备订阅二维码。", "通过 SSH 检查二维码生成，不显示订阅。"),
    "检查ChatGPT证书": ("diagnose.py", "通过 Verge 检查站点证书。", "只检查本机端口和校验器。"),
    "可选智能分流": ("smart_launch.py", "指定资源按需比速。", "只检查本机配置，不启动内核。"),
    "下载公开模型": ("hf.py", "粘贴 Hugging Face 公开模型文件链接。", "只检查本机下载环境。"),
    "下载公开数据集": ("hf.py", "粘贴 Hugging Face 公开数据集文件链接。", "只检查本机下载环境。"),
}
TOKEN = re.compile(r"@@([A-Z0-9_]+)@@")


class BuildError(ValueError):
    """Messages are safe to display without disclosing the input values."""


def address(value, version):
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        raise BuildError(f"IPv{version} 地址无效。") from None
    if (ip.version != version or "%" in value or ip.is_multicast or ip.is_unspecified
            or ip.is_loopback or ip.is_link_local or ip.is_reserved
            or (version == 6 and ip.ipv4_mapped is not None)):
        raise BuildError(f"需要可用于网关的 IPv{version} 单播地址，不支持作用域标识。")
    return str(ip)


def settings(ipv4, user, domain, ipv6="", python_dir=""):
    if not re.fullmatch("[a-z_][a-z0-9_-]{0,31}", user):
        raise BuildError("SSH 用户名应以小写字母或下划线开头，限 32 位字母、数字、下划线和短横线。")
    if not domain.isascii() or not re.fullmatch(
        r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
        r"[a-z][a-z0-9-]{0,61}[a-z0-9]", domain.lower()
    ):
        raise BuildError("请填写 ASCII 订阅域名，不含协议、端口、路径或末尾的点。")
    if python_dir:
        folder = PureWindowsPath(python_dir)
        if (not re.fullmatch(r"[A-Za-z]:\\[\w. ()\\-]{1,220}", python_dir)
                or any(part in (".", "..") or part.endswith((" ", "."))
                       for part in python_dir[3:].split("\\"))
                or any(re.fullmatch(r"(?:con|prn|nul|aux|com[1-9]|lpt[1-9])(?:\..*)?", p, re.I)
                       for p in folder.parts[1:])):
            raise BuildError("Python 目录须为盘符开头的本地路径，仅支持文字、数字、空格、点、括号、短横线和下划线。")
    return address(ipv4, 4), user, domain.lower(), address(ipv6, 6) if ipv6 else "", python_dir


def ordinary(path):
    """Reject UNC, mapped network drives and links before opening any input."""
    if str(path).startswith(("\\\\", "//")):
        raise BuildError("仅支持本机磁盘。")
    path = Path(os.path.abspath(path))
    if os.name == "nt":
        if (not re.fullmatch(r"[A-Za-z]:", path.drive)
                or ctypes.windll.kernel32.GetDriveTypeW(path.anchor) not in (2, 3, 6)
                or ":" in str(path)[2:]):
            raise BuildError("请使用本机普通磁盘路径。")
    for item in (*reversed(path.parents), path):
        info = item.lstat()
        if (stat.S_ISLNK(info.st_mode) or
                getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
            raise BuildError("构建路径包含链接或目录联接，已停止。")
    return path


def read(path, limit=262144):
    path = ordinary(path)
    info = path.stat()
    if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= limit:
        raise BuildError("输入文件类型或大小不符合要求。")
    return path.read_bytes()


def known_hosts(raw, ipv4):
    # Validate the SSH wire envelope, not ownership. The operator verifies
    # the host key through an independent trusted channel before building.
    match = re.fullmatch(
        re.escape(ipv4.encode("ascii")) + rb"[ \t]+ssh-ed25519[ \t]+([A-Za-z0-9+/]{68})(?:\r?\n)?", raw
    )
    if not match:
        raise BuildError("known_hosts 仅接受与 SSH IPv4 匹配的一行 ssh-ed25519 记录，不含注释。")
    wire = base64.b64decode(match[1], validate=True)
    if len(wire) != 51 or not wire.startswith(b"\0\0\0\x0bssh-ed25519\0\0\0\x20"):
        raise BuildError("OpenSSH ED25519 主机公钥格式异常。")
    return ipv4.encode("ascii") + b" ssh-ed25519 " + match[1] + b"\n"


def render(template, **values):
    text = read(HERE / "templates" / (template + ".in")).decode("utf-8").replace("\r\n", "\n")
    if set(TOKEN.findall(text)) != values.keys():
        raise BuildError("模板字段与构建程序不一致。")
    result = TOKEN.sub(lambda match: values[match[1]], text)
    if "@@" in result or "\0" in result or "\r" in result:
        raise BuildError("模板包含未替换字段或无效字符。")
    return result


def launchers(target, python_dir):
    for title in (*REMOTE, *LOCAL):
        if title in REMOTE:
            action, usage, opening = REMOTE[title]
            check = "通过 SSH 检查服务，不打开面板或显示订阅。" if action else "通过 SSH 确认登录用户。"
            body = render("ssh.cmd", ACTION=action, VERIFY="check" if action else "id -un",
                          TARGET=target, REMOTE='"sudo -n env LANG=C.UTF-8 /usr/local/sbin/proxyctl %ACTION%"'
                          if action else "%ACTION%")
            messages = (
                "::|EP_MISSING_CLIENT=请检查 Windows OpenSSH 客户端。\n"
                "::|EP_MISSING_KEY=缺少私钥 keys\\edge.pem。请由本人在本机安全配置。\n"
                "::|EP_BAD_FOLDER=无法进入工具包目录。请先完整解压。\n"
                "::|EP_MISSING_PINS=缺少随包主机公钥，请重新核实后构建。\n"
                "::|EP_FAILED=连接或操作失败。主机密钥告警时请先核实身份，勿跳过校验。\n"
                f"::|EP_OPENING={opening}"
            )
        else:
            script, usage, check = LOCAL[title]
            body = render("python.cmd", SCRIPT=script)
            messages = (
                f"::|EP_RUNTIME={python_dir}\n"
                "::|EP_MISSING_PYTHON=找不到本机 Python。请检查安装位置及构建参数。\n"
                "::|EP_MISSING_SCRIPT=缺少随包脚本，请重新构建。"
            )
        text = render("launcher.cmd", BODY=body.rstrip(), TITLE=title, USAGE=usage, CHECK=check,
                      PAUSE="" if title in ("检查ChatGPT证书", "查看订阅链接") else 'if "%STATUS%"=="0" goto :done',
                      CLEAN="cls" if title == "查看订阅链接" else "", MESSAGES=messages)
        if not text.partition("::|EP_NAV=")[0].isascii():
            raise BuildError("批处理指令必须使用 ASCII，中文消息请放在资源区。")
        yield title + ".cmd", text.replace("\n", "\r\n").encode("utf-8")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def package(project, pin, params):
    ipv4, user, domain, ipv6, python_dir = params
    target = f"{user}@{ipv4}"
    cores = {name: read(project / name) for name in CORE}
    pins = {name: digest(cores[name]) for name in SMART}
    hf = render("hf.py", FETCH=digest(cores["client/fetch.py"]), DOMAIN=domain).encode("utf-8")
    files = {
        **dict(launchers(target, python_dir)),
        **{"edge-proxy/" + name: data for name, data in cores.items()},
        "personal/known_hosts": pin,
        "personal/hf.py": hf,
        "personal/diagnose.py": render("diagnose.py", HF=digest(hf),
                                        SITES=digest(cores["src/sitecheck.py"])).encode("utf-8"),
        "personal/mobile.py": render(
            "mobile.py", HOSTS=digest(pin), DOMAIN=domain, TARGET=target,
            ADDRESS_HINT="网关支持 IPv4 和 IPv6，境内目标按规则直连。" if ipv6
            else "网关使用 IPv4，境内目标按规则直连。"
        ).encode("utf-8"),
        "personal/smart_launch.py": render("smart_launch.py", DOMAIN=domain, IPV4=ipv4,
                                            IPV6=ipv6, PINS=repr(pins)).encode("utf-8"),
        ".gitignore": b"*\n",
    }
    for name, data in files.items():
        if name.endswith(".py"):
            compile(data, name, "exec")
    return files


def compile_console(source, temp, dest):
    if os.name != "nt":
        raise BuildError("构建控制台需要 Windows .NET Framework，单独生成八个 CMD 可用 --no-console。")
    system = ctypes.create_unicode_buffer(32768)
    count = ctypes.windll.kernel32.GetWindowsDirectoryW(system, len(system))
    if not 0 < count < len(system):
        raise BuildError("无法定位 Windows 目录。")
    csc = Path(system.value) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
    if not csc.is_file():
        raise BuildError("找不到 .NET Framework C# 5 编译器，可用 --no-console 单独生成 CMD。")
    (temp / "EdgeConsole.cs").write_bytes(source)
    result = subprocess.run(
        [str(csc), "/nologo", "/noconfig", "/r:System.dll", "/target:exe", "/platform:anycpu",
         "/optimize+", "/warnaserror+", "/langversion:5", "/codepage:65001",
         "/out:kit/EdgeConsole.exe", "EdgeConsole.cs"],
        cwd=temp, env={**os.environ, "TEMP": str(temp), "TMP": str(temp)},
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60,
    )
    if result.returncode or not (dest / "EdgeConsole.exe").is_file():
        raise BuildError("编译失败，请检查 C# 5 编译器和本机目录权限。")


def build(output, hosts, *, ipv4, user, domain, project=PROJECT, ipv6="", python_dir="", console=True):
    params = settings(ipv4, user, domain, ipv6, python_dir)
    output, hosts = Path(output), Path(hosts)
    if not output.name or output.name in (".", "..") or any(c in output.name for c in '<>:"|?*\r\n'):
        raise BuildError("请指定新的本机文件夹。")
    output = ordinary(output.parent) / output.name
    if os.path.lexists(output):
        raise BuildError("输出路径已存在，请指定新目录。不会覆盖旧工具包或密钥。")
    if hosts.name.lower() not in ("known_hosts", "known_hosts.txt") and hosts.suffix.lower() != ".known_hosts":
        raise BuildError("请提供专用的 known_hosts、known_hosts.txt 或 *.known_hosts 主机公钥文件。")
    pin = known_hosts(read(hosts, 256), params[0])
    project = ordinary(project)
    source = read(project / "windows/EdgeConsole.cs")
    files = package(project, pin, params)
    names = re.findall(r'new Tool\("([^"]+\.cmd)"', source.decode("utf-8"))
    if len(names) != 8 or set(names) != {name for name in files if name.endswith(".cmd")}:
        raise BuildError("控制台快捷入口与当前模板不一致。")
    with tempfile.TemporaryDirectory(prefix=".edge-", dir=output.parent) as folder:
        temp = Path(folder)
        dest = temp / "kit"
        dest.mkdir(mode=0o700)
        (dest / "keys").mkdir(mode=0o700)
        for name, data in files.items():
            path = dest / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        if console:
            compile_console(source, temp, dest)
        if os.path.lexists(output):
            raise BuildError("输出路径已被占用。")
        dest.rename(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--project", type=Path, default=PROJECT, help="trusted project source root")
    parser.add_argument("--output", type=Path, required=True, help="new private directory")
    parser.add_argument("--known-hosts", type=Path, required=True, help="one independently verified SSH record")
    parser.add_argument("--ipv4", required=True, help="gateway and SSH address, port 22")
    parser.add_argument("--user", required=True, help="SSH login")
    parser.add_argument("--domain", required=True, help="subscription DNS name")
    parser.add_argument("--ipv6", default="", help="optional gateway IPv6")
    parser.add_argument("--python-dir", default="", help="Windows interpreter directory, defaults to user Anaconda")
    parser.add_argument("--no-console", action="store_true", help="generate all eight CMD launchers without compiling")
    args = parser.parse_args()
    try:
        build(args.output, args.known_hosts, ipv4=args.ipv4, user=args.user, domain=args.domain,
              ipv6=args.ipv6, project=args.project, python_dir=args.python_dir, console=not args.no_console)
    except BuildError as exc:
        sys.exit(str(exc))
    except (OSError, ValueError, SyntaxError, subprocess.SubprocessError):
        sys.exit("生成失败。请检查本机路径、主机公钥、源码版本和编译环境。")
    print("已离线生成 8 个 CMD 入口" + ("。" if args.no_console else "和 EdgeConsole.exe。"))
    print("keys 目录为空。请在本机安全配置 keys/edge.pem。生成目录仅供本人使用，请勿公开。")


if __name__ == "__main__":
    main()
