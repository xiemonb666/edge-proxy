"""Locations and durable updates shared by management tools."""

import json
import os
import tempfile
from pathlib import Path

ETC = Path("/etc/edge-proxy")
STATE = Path("/var/lib/edge-meter")
RUN = Path("/run/edge-meter")
CREDS = ETC / "credentials.json"
CONFIG = ETC / "settings.json"
SOURCE = Path(__file__).resolve().parent.parent
SOCK = "/run/haproxy/edge-meter.sock"


def dump(obj):
    return json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def put(path, data, mode=0o600, gid=None, durable=True):
    """Write and renormalize permissions before replacement. Persist directory entry."""
    path = Path(path)
    if isinstance(data, str):
        data = data.encode("utf-8")
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        tmp = Path(f.name)
        try:
            f.write(data)
            f.flush()
            if gid is not None:
                os.fchown(f.fileno(), 0, gid)
            os.fchmod(f.fileno(), mode)
            if durable:
                os.fsync(f.fileno())
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
    try:
        os.replace(tmp, path)
        if durable:
            dfd = os.open(path.parent, os.O_DIRECTORY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
    finally:
        tmp.unlink(missing_ok=True)
