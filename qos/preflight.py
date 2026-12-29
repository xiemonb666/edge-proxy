#!/usr/bin/python3
"""Check global BPF link inventory once, before the restricted service starts."""

import json
import os
import subprocess
from pathlib import Path


def main():
    directory = Path("/run/edge-flow")
    if (
        directory.resolve() != directory
        or directory.stat().st_uid != 0
        or directory.stat().st_mode & 0o077
    ):
        raise RuntimeError("Untrusted runtime directory")
    (result,) = json.loads(
        subprocess.check_output(
            ["/usr/sbin/bpftool", "-j", "net", "list"],
            env={"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin"},
            timeout=5,
        )
    )
    if any(result.get(k) != [] for k in ("tc", "xdp", "netfilter")):
        raise RuntimeError("Unexpected BPF link inventory")
    marker = directory / "admission"
    # A fresh private file, consumed by the one process in this activation.
    with marker.open("x", encoding="ascii") as f:
        f.write(os.environ["INVOCATION_ID"])


if __name__ == "__main__":
    main()
