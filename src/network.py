#!/usr/bin/python3 -I
"""Apply the same flow scheduler to each hardware transmit queue."""

import json
import subprocess as sp
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from base import CONFIG, load
from firewall import QUANTUM, valid_device


def apply(cfg):
    nic = valid_device(cfg["interface"])
    queues = json.loads(sp.check_output(["tc", "-j", "qdisc", "show", "dev", nic]))
    root = next(q for q in queues if q.get("root"))
    if root["kind"] not in {"mq", "fq", "fq_codel", "pfifo_fast"}:
        print("Preserving custom root queue discipline", root["kind"])
        return
    if root["kind"] == "mq":
        # A kernel-created mq root may have a zero major number. That
        # parent cannot reliably be addressed by tc on a fresh boot.
        if root.get("handle", "0:") in {"0:", ":"}:
            children = [
                q for q in queues if "parent" in q and q["kind"] not in {"clsact", "ingress"}
            ]
            if any(q["kind"] not in {"fq", "fq_codel", "pfifo_fast"} for q in children):
                print("Preserving custom child queues")
                return
            sp.run(["tc", "qdisc", "replace", "dev", nic, "root", "handle", "1:", "mq"], check=True)
            queues = json.loads(sp.check_output(["tc", "-j", "qdisc", "show", "dev", nic]))
        parents = [
            ["parent", q["parent"]]
            for q in queues
            if "parent" in q and q["kind"] in ("fq", "fq_codel", "pfifo_fast")
        ]
    else:
        parents = [["root"]]
    for p in parents:
        sp.run(
            [
                "tc",
                "qdisc",
                "replace",
                "dev",
                nic,
                *p,
                "fq_codel",
                "target",
                "5ms",
                "interval",
                "100ms",
                "quantum",
                str(QUANTUM),
                "memory_limit",
                "8mb",
            ],
            check=True,
        )
    sp.run(["tc", "qdisc", "show", "dev", nic], check=True)


if __name__ == "__main__":
    apply(load(CONFIG))
