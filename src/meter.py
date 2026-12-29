#!/usr/bin/python3 -I
"""Kernel byte accounting. Durable rolling grants prevent a reboot resetting the cap."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import datetime as dt
import json
import os
import pwd
import re
import socket
import subprocess as sp
import time
from threading import Thread

from base import CONFIG, ETC, RUN, SOCK, STATE, dump, load, put
from firewall import TABLE, rules, valid_device

LEDGER = STATE / "ledger.json"
LIVE = RUN / "status.json"
KEYS = ("client", "wire")
# A prior grant is booked in full only when the kernel state was lost abnormally.
STEP = {"client": 256 * 1024**2, "wire": 512 * 1024**2}


def month():
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m")


def nft(text, check=False):
    if text.startswith("list "):
        return sp.run(
            ["nft", "-j", text.replace("\n", ";")],
            text=True,
            capture_output=True,
            check=True,
            timeout=5,
        ).stdout
    return sp.run(
        ["nft"] + (["-c"] if check else []) + ["-f", "-"],
        input=text + "\n",
        text=True,
        capture_output=True,
        check=True,
        timeout=5,
    ).stdout


def existing():
    tables = nft("list tables").strip()
    if not tables:
        return False
    return any(
        x.get("table", {}).get("name") == TABLE and x["table"]["family"] == "inet"
        for x in json.loads(tables)["nftables"]
    )


def counters():
    req = "\n".join(
        f"list {obj} inet {TABLE} {key}"
        for obj, keys in (
            ("quota", KEYS),
            ("counter", ("up", "down", "refused", "invalid", "private_block", "rate_drop")),
        )
        for key in keys
    )
    text = nft(req).strip()
    dec = json.JSONDecoder()
    result, grants = {}, {}
    while text:
        data, n = dec.raw_decode(text)
        text = text[n:].lstrip()
        for item in data["nftables"]:
            if "quota" in item:
                q = item["quota"]
                if not q["inv"]:
                    raise RuntimeError("Unexpected quota direction")
                result[q["name"]] = q.get("used", 0)
                grants[q["name"]] = q["bytes"]
            if "counter" in item:
                c = item["counter"]
                result[c["name"]] = c["bytes" if c["name"] in ("up", "down") else "packets"]
    if not all(k in grants for k in KEYS) or not {"up", "down"} <= result.keys():
        raise RuntimeError("Incomplete counters")
    result["grants"] = grants
    return result


def limits(cfg, phase):
    return {
        "client": cfg["test_bytes"] if phase == "trial" else cfg["client_bytes"],
        "wire": cfg["wire_bytes"],
    }


def grant(used, caps):
    return {k: min(used[k] + STEP[k], caps[k]) for k in KEYS}


def needs_credit(used, caps):
    return any(
        used["grants"][k] < caps[k] and used["grants"][k] - used[k] <= STEP[k] // 2 for k in KEYS
    )


def adjusted(used):
    up = min(used["up"], used["client"])
    return {**used, "up": up, "down": used["client"] - up}


def prepare(phase, period, used, caps):
    g = grant(used, caps)
    return {
        "phase": phase,
        "month": period,
        "grants": g,
        "up": used["up"],
        "last": {k: used[k] for k in KEYS},
        "caps": caps,
    }


def reset(cfg, phase, period, used, present, *, pending_retry=False):
    caps = limits(cfg, phase)
    used = {k: min(int(used[k]), caps[k]) for k in KEYS} | {"up": int(used.get("up", 0))}
    used = adjusted(used)
    if min(used.values()) < 0:
        raise ValueError("Negative counter")
    record = prepare(phase, period, used, caps)
    if pending_retry:
        # A failed install may already have committed in the kernel. Book the
        # outstanding grant once, then rebuild at that exact bound. Only the
        # live polling loop may lend more after a successful durable rebuild.
        # Repeated rejected transactions cannot ratchet the monthly bill.
        record["grants"] = dict(record["last"])
    text = rules(
        cfg,
        pwd.getpwnam("sing-box").pw_uid,
        record["grants"],
        used,
        used["up"],
        used["down"],
        existing=present,
    )
    nft(text, check=True)
    # If the process dies between writes, recover from the pre-debited grant.
    put(LEDGER, dump({**record, "pending": True}))
    nft(text)
    put(LEDGER, dump(record))
    return record


def reserve(cfg, state, used):
    next_state = prepare(state["phase"], state["month"], used, state["caps"])
    put(LEDGER, dump(next_state))
    nft(
        "\n".join(
            f"add quota inet {TABLE} {k} {{ over {v} bytes; }}"
            for k, v in next_state["grants"].items()
        )
    )
    return next_state


def baseline(cfg):
    dev = valid_device(cfg["interface"])
    for line in Path("/proc/net/dev").read_text().splitlines()[2:]:
        iface, _, cols = line.rpartition(":")
        if iface.strip() == dev:
            fields = cols.split()
            return int(fields[0]) + int(fields[8])
    raise RuntimeError("No accounting interface")


def recover(record):
    # A clean poweroff seals the meter before saving. A sudden outage uses
    # the upper bound, never a stale sample that would mint extra credit.
    return {**record.get("sealed", record["grants"]), "up": record["up"]}


def validate_record(record):
    """Reject inconsistent checkpoints before a rollover or recovery."""
    if record["phase"] not in ("trial", "live") or not re.fullmatch(
        r"[0-9]{4}-(?:0[1-9]|1[0-2])", record["month"]
    ) or record["month"].startswith("0000-"):
        raise RuntimeError("Invalid accounting period or phase")
    sealed = record.get("sealed", record["last"])
    if "pending" in record and type(record["pending"]) is not bool:
        raise RuntimeError("Invalid pending flag")
    if "sealing" in record and record["sealing"] is not True:
        raise RuntimeError("Invalid seal intent")
    if sum((bool(record.get("pending")), "sealing" in record, "sealed" in record)) > 1:
        raise RuntimeError("Conflicting checkpoint states")
    for k in KEYS:
        last, bound, cap = record["last"][k], record["grants"][k], record["caps"][k]
        if any(type(n) is not int for n in (last, bound, cap, sealed[k])):
            raise RuntimeError("Invalid accounting counter")
        if not 0 <= last <= sealed[k] <= bound <= cap:
            raise RuntimeError("Inconsistent accounting bounds")
    if type(record["up"]) is not int or not 0 <= record["up"] <= sealed["client"]:
        raise RuntimeError("Invalid upload counter")


def bootstrap(cfg, trial=False, write=put):
    """Called only by the first installer, under its admin lock."""
    marker = STATE / "commissioned"
    if existing() or marker.exists() or LEDGER.exists():
        raise RuntimeError("Existing accounting state. Refusing to initialize")
    phase = "trial" if trial else "live"
    caps = limits(cfg, phase)
    used = dict(client=0, wire=min(baseline(cfg), caps["wire"]), up=0)
    record = prepare(phase, month(), used, caps)
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    write(LEDGER, dump({**record, "sealed": record["last"]}))
    write(marker, "1\n")


def initialize(cfg):
    # StateDirectory can be recreated empty after storage loss. A service
    # restart must never interpret that as permission to issue a new budget.
    if not LEDGER.is_file():
        raise RuntimeError("Missing ledger. Recovery required")
    old = load(LEDGER)
    validate_record(old)
    period = month()
    if old["month"] > period:
        raise RuntimeError("Clock went backwards")
    present = existing()
    if old["month"] != period:
        return reset(cfg, old["phase"], period, dict(client=0, wire=0), present)
    if old["caps"] != limits(cfg, old["phase"]):
        raise RuntimeError("Active month limits changed. Refusing to reset counters")
    used = recover(old)
    if present and not old.get("pending"):
        if old.get("sealing"):
            # The process could have stopped before or after the nft commit.
            # Finish blocking client traffic before trusting a live sample.
            block_clients(retry=True)
        live = adjusted(counters())
        if any(live["grants"][k] > old["grants"][k] for k in KEYS):
            # The journal is written before the kernel grant. A newer live
            # bound signals an inconsistent restore. Never write it down.
            raise RuntimeError("Kernel grant exceeds durable accounting state")
        if old.get("sealing"):
            # Never reuse a table that may still contain the temporary drops.
            # Retain the pre-debited bound for any rolled-back counter.
            for k in KEYS:
                if live[k] >= old["last"][k]:
                    used[k] = live[k]
            used["up"] = max(used["up"], live["up"])
        elif "sealed" in old:
            # SSH and maintenance traffic can advance wire after seal().
            # Both snapshots are cumulative, so never add them together.
            for key in (*KEYS, "up"):
                used[key] = max(used[key], live[key])
        elif all(
            old["last"][k] <= live[k] <= old["grants"][k] and live["grants"][k] <= old["grants"][k]
            for k in KEYS
        ):
            return old
    return reset(cfg, old["phase"], period, used, present,
                 pending_retry=bool(old.get("pending")))


def publish(used, state, update=True):
    data = adjusted(used)
    data.update(month=state["month"], phase=state["phase"], caps=state["caps"], at=int(time.time()))
    if update:
        put(LIVE, dump(data), durable=False)
    return data


def push(data):
    """Private administrative Unix socket. No listener, credentials or URLs in logs."""
    fields = {"up": data["up"], "down": data["down"], "total": data["caps"]["client"]}
    payload = ";".join(f"set map {ETC}/usage.map {k} {int(v)}" for k, v in fields.items()) + "\n"
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        s.connect(SOCK)
        s.sendall(payload.encode())
        s.shutdown(socket.SHUT_WR)
        resp = b"".join(iter(lambda: s.recv(2048), b""))
        if resp.strip():
            raise OSError("HAProxy refused map update")


def _push_status(data):
    try:
        push(data)
    except OSError:
        pass


def _poll_interval(used, caps, previous):
    # Shorten the interval before reaching the half-grant refill point.
    # A final monthly grant cannot be replenished, so ignore its margin.
    near = any(
        used["grants"][k] < caps[k] and used["grants"][k] - used[k] <= 3 * STEP[k] // 4
        for k in KEYS
    )
    if all(used[k] == previous.get(k) for k in KEYS):
        return 0.35 if near else 0.45
    return 0.25 if near else 0.35


def run(cfg):
    state = initialize(cfg)
    previous = {}
    next_publish = 0
    worker = None
    while True:
        started = time.monotonic()
        period = month()
        if period < state["month"]:
            raise RuntimeError("Clock went backwards")
        if period > state["month"]:
            state = reset(cfg, state["phase"], period, dict(client=0, wire=0), True)
        used = counters()
        if any(used["grants"][k] > state["grants"][k] or used[k] < state["last"][k] for k in KEYS):
            raise RuntimeError("Untrusted accounting state")
        if needs_credit(used, state["caps"]):
            state = reserve(cfg, state, adjusted(used))
            # Both grants have just been refreshed. The sampled margins are stale.
            interval = 0.35
        else:
            interval = _poll_interval(used, state["caps"], previous)
        now = time.monotonic()
        if now >= next_publish:
            try:
                data = publish(used, state)
            except OSError:
                # Only the volatile status file is optional. Ledger errors propagate.
                data = publish(used, state, False)
            # Never wait for HAProxy or queue stale updates behind a slow push.
            if worker is None or not worker.is_alive():
                worker = Thread(target=_push_status, args=(data,), daemon=True)
                try:
                    worker.start()
                except (OSError, RuntimeError):
                    worker = None
            next_publish = now + 3
        previous = used
        time.sleep(max(0, started + interval - time.monotonic()))


def block_clients(retry=False):
    # The comment and all four drops are installed in one nft transaction.
    # Repeated recovery attempts must not accumulate duplicate rules.
    marker = "edge-meter-seal"
    if retry:
        chain = json.loads(nft(f"list chain inet {TABLE} input"))["nftables"]
        if any(item.get("rule", {}).get("comment") == marker for item in chain):
            return
    nft(f"""insert rule inet {TABLE} input udp dport 443 drop comment "{marker}"
insert rule inet {TABLE} output udp sport 443 drop
insert rule inet {TABLE} output oifname "lo" tcp dport 16080 drop
insert rule inet {TABLE} output oifname "lo" tcp sport 16080 drop""")


def seal():
    # Stop serving the data plane before the final durable checkpoint.
    if not LEDGER.exists() or not existing():
        return
    state = load(LEDGER)
    validate_record(state)
    if state.get("pending") or "sealed" in state:
        return
    retry = state.get("sealing", False)
    if not retry:
        put(LEDGER, dump({**state, "sealing": True}))
    block_clients(retry)
    v = adjusted(counters())
    if any(v["grants"][k] > state["grants"][k] for k in KEYS):
        raise RuntimeError("Unexpected kernel grant while sealing")
    if any(v[k] < state["last"][k] for k in KEYS):
        raise RuntimeError("Counter rollback")
    state.pop("sealing", None)
    state.update(sealed={k: v[k] for k in KEYS}, up=v["up"])
    put(LEDGER, dump(state))


def main():
    if os.geteuid():
        sys.exit("root required")
    cfg = load(CONFIG)
    action = sys.argv[1] if len(sys.argv) > 1 else "status"
    if action == "status":
        print(dump(publish(counters(), load(LEDGER), False)))
        return
    if action == "serve":
        run(cfg)
    elif action == "seal":
        seal()
    elif action == "start":
        state = initialize(cfg)
        publish(counters(), state)
    elif action == "commission":
        state = load(LEDGER)
        validate_record(state)
        if state["phase"] != "trial" or "sealed" not in state:
            raise RuntimeError("Commission only once from a stopped test instance")
        period = month()
        if period < state["month"]:
            raise RuntimeError("Clock went backwards")
        present = existing()
        wire = 0
        if period == state["month"]:
            if state["caps"]["wire"] != cfg["wire_bytes"]:
                raise RuntimeError("Active month wire limit changed")
            wire = state["sealed"]["wire"]
            if present:
                live = counters()
                if any(live["grants"][k] > state["grants"][k] for k in KEYS):
                    raise RuntimeError("Unexpected kernel grant while commissioning")
                wire = max(wire, live["wire"])
        reset(cfg, "live", period, dict(client=0, wire=wire), present)
        (ETC / "trial").unlink(missing_ok=True)
    else:
        raise ValueError(action)


if __name__ == "__main__":
    try:
        main()
    except sp.CalledProcessError as e:
        print((e.stderr or "nft operation failed")[:1200], file=sys.stderr)
        sys.exit(1)
