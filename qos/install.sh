#!/bin/sh
# Install only the Edge Proxy extension. Never call the base gateway installer.
set -eu
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
cd -- "$(dirname -- "$0")"
[ "$(id -u)" = 0 ] || { echo 'Use sudo sh install.sh' >&2; exit 1; }
sha256sum --strict --check SHA256SUMS
if [ -e /opt/edge-flow/SHA256SUMS ]; then
    cmp -s SHA256SUMS /opt/edge-flow/SHA256SUMS || {
        echo 'Another build is present. Never overwrite an active service.' >&2
        exit 1
    }
    (cd /opt/edge-flow && sha256sum --strict --check --status SHA256SUMS)
    echo 'Identical version present. Current enable/disable state preserved.'
    exec /usr/bin/python3 -IB /opt/edge-flow/manage.py status
fi
exec /usr/bin/python3 -IB ./manage.py install
