#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
export PYTHONDONTWRITEBYTECODE=1
bash -n install.sh
sh -n qos/build.sh
sh -n qos/install.sh
(cd qos && sha256sum --strict --check SHA256SUMS)
python3 -B -m unittest discover -s tests -v
if [[ ${1:-} == --kernel ]]; then
    if [[ $EUID != 0 ]];then echo "Use sudo bash test.sh --kernel" >&2;exit 1;fi
    unshare --net python3 -IB tests/kernel.py
    unshare --net python3 -IB tests/frontend.py
    unshare --net python3 -IB tests/frontend.py --multi
    export EDGE_TLS_BINARY="${EDGE_TLS_BINARY:-/usr/local/lib/edge-proxy/edge-tls}"
    test -x "$EDGE_TLS_BINARY" || { echo 'Set EDGE_TLS_BINARY to a trusted local build' >&2; exit 1; }
    unshare --net python3 -IB tests/frontend.py --multi --ech
    systemd-analyze verify "$PWD/units/edge-meter.service"
fi
