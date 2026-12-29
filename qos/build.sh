#!/bin/sh
# Optional reproducible rebuild of the bundled little-endian BPF object.
set -eu
umask 077
cd -- "$(dirname -- "$0")"
case "$(uname -m)" in x86_64|aarch64) ;; *) echo "Requires a little-endian Linux target" >&2; exit 1;; esac
headers=${BPF_HEADERS:-/usr/include}
cc=${BPF_CC:-clang}
multi=$(dpkg-architecture -qDEB_HOST_MULTIARCH 2>/dev/null || gcc -print-multiarch 2>/dev/null || printf '%s-linux-gnu' "$(uname -m)")
temp=$(mktemp ./.flow.XXXXXX)
trap 'rm -f -- "$temp"' EXIT
"$cc" -O2 -g -fdebug-compilation-dir=. -ffile-prefix-map="$PWD"=. \
  -ffile-prefix-map="$headers"=/usr/include -Wall -Werror -target bpfel \
  -I"$headers" -I"$headers/$multi" -c flow.bpf.c -o "$temp"
chmod 0644 "$temp"
mv -f -- "$temp" ./flow.o
sha256sum flow.o

