#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
export PYTHONDONTWRITEBYTECODE=1
bash -n install.sh
python3 -B -m unittest discover -s tests -v
if [[ ${1:-} == --kernel ]]; then
    if [[ $EUID != 0 ]];then echo "Use sudo bash test.sh --kernel" >&2;exit 1;fi
    unshare --net python3 -IB tests/kernel.py
    unshare --net python3 -IB tests/frontend.py
    unshare --net python3 -IB tests/frontend.py --multi
    systemd-analyze verify "$PWD/units/edge-meter.service"
fi
