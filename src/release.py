"""Build a self-contained installer from a closed list of source files."""

import argparse
import base64
import gzip
import hashlib
import io
import re
import shlex
import sys
import tarfile
import textwrap
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from base import ETC, SOURCE

DIST = ETC / "distribution.json"
PART = 14400
FILES = (
    "install.sh",
    "LICENSE",
    "assets/haproxy.cfg.in",
    "assets/tls-front.cfg.in",
    "tlsfront/main.go",
    "units/edge-tls.service",
    "src/privacy.py",
    "src/mihomo_rules.py",
    "assets/index.html",
    "assets/network.conf",
    "assets/server.json",
    "units/edge-meter.service",
    "units/haproxy.conf",
    "units/sing-box.conf",
    "src/base.py",
    "src/firewall.py",
    "src/generate.py",
    "src/meter.py",
    "src/network.py",
    "src/profiles.py",
    "src/proxyctl.py",
    "src/setup.py",
    "src/release.py",
    "src/dashboard.py",
    "src/telemetry.py",
    "src/certificates.py",
    "src/sitecheck.py",
)


def source_files(source=SOURCE):
    files = {}
    for name in FILES:
        path = source
        for part in Path(name).parts:
            path = path / part
            if path.is_symlink():
                raise RuntimeError("Unsafe release input: " + name)
        if not path.is_file():
            raise RuntimeError("Missing release input: " + name)
        files[name] = path
    return files


def archive(source=SOURCE):
    files = source_files(source)
    buf = io.BytesIO()
    with gzip.GzipFile(filename="", fileobj=buf, mode="wb", mtime=0, compresslevel=9) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tf:
            for name, path in sorted(files.items()):
                b = path.read_bytes().replace(b"\r\n", b"\n")
                entry = tarfile.TarInfo(name)
                entry.size = len(b)
                entry.mode = 0o755 if name.endswith(".sh") else 0o644
                tf.addfile(entry, io.BytesIO(b))
    return buf.getvalue()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def installer(blob, base=None):
    encoded = base64.b64encode(blob).decode("ascii")
    chunks = [encoded[i : i + PART] for i in range(0, len(encoded), PART)]
    pre = """#!/usr/bin/env bash
# The final invocation is intentionally last so a partial pipe cannot install anything.
edge_install() (
    set -euo pipefail
    umask 077
    export PATH=/usr/sbin:/usr/bin:/sbin:/bin
    work=$(mktemp -d /tmp/edge-install.XXXXXXXXXX)
    readonly work
    trap 'rm -rf -- "$work"' EXIT
    cd "$work"
"""
    if base:
        url = base + "/p-" + sha(blob)[:16] + ".[0-" + str(len(chunks) - 1) + "]"
        fetch = (
            "    curl --proto '=https' --tlsv1.2 --fail-early -fsS --connect-timeout 12 --max-time 90 "
            + shlex.quote(url)
            + " | base64 -d >release.tar.gz\n"
        )
    else:
        fetch = (
            "    base64 -d >release.tar.gz <<'EDGE_PAYLOAD'\n"
            + "\n".join(textwrap.wrap(encoded, width=96))
            + "\nEDGE_PAYLOAD\n"
        )
    post = """    echo '@HASH@  release.tar.gz' | sha256sum -c -
    tar -xzf release.tar.gz --no-same-owner
    if [[ -t 0 ]]; then
        bash ./install.sh "$@"
    elif (exec </dev/tty) 2>/dev/null; then
        bash ./install.sh "$@" </dev/tty
    else
        bash ./install.sh "$@" </dev/null
    fi
)
edge_install "$@"
""".replace("@HASH@", sha(blob))
    return (pre + fetch + post).encode(), chunks


def share(cfg, key, source=SOURCE):
    if not re.fullmatch(r"[A-Za-z0-9_-]{43}", key):
        raise ValueError("Invalid release key")
    path = "/" + key
    base = "https://" + cfg["domain"] + path
    blob = archive(source)
    loader, chunks = installer(blob, base)
    files = {"release-install.sh": loader}
    paths = {"release-install.sh": path + "/install.sh"}
    for i, value in enumerate(chunks):
        filename = f"release-part-{i}"
        files[filename] = value.encode()
        paths[filename] = path + "/p-" + sha(blob)[:16] + "." + str(i)
    rules = []
    for filename, local in paths.items():
        if len(files[filename]) > 17000:
            raise ValueError("Release component unexpectedly large")
        rules.append(
            f"    http-request return status 200 content-type text/plain file {ETC}/{filename} "
            'hdr Cache-Control "private, no-store" hdr X-Robots-Tag "noindex, nofollow" '
            "if { path -m str " + local + " }"
        )
    return files, "\n".join(rules), base + "/install.sh"


def command(cfg, key, pinned=False):
    files, _, url = share(cfg, key)
    get = "curl --proto '=https' --tlsv1.2 -fsS " + shlex.quote(url)
    if not pinned:
        return get + " | sudo bash"
    digest = sha(files["release-install.sh"])
    return (
        """(set -eu; f=$(mktemp); trap 'rm -f -- "$f"' EXIT; """
        + get
        + """ -o "$f"; echo '"""
        + digest
        + """  '"$f" | sha256sum -c -; sudo bash "$f")"""
    )


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("output", type=Path)
    a = p.parse_args()
    script, _ = installer(archive())
    with a.output.open("xb") as fp:
        fp.write(script)
    a.output.chmod(0o755)
    print(sha(script), a.output.name)


if __name__ == "__main__":
    main()
