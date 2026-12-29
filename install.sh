#!/usr/bin/env bash
# Install on a dedicated Ubuntu Server 24.04 guest with systemd.
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
cd -- "$(dirname -- "$0")"
if [[ "${1:-}" == --help || "${1:-}" == -h ]];then
    echo 'sudo bash install.sh     # guided install or update'
    echo 'sudo bash install.sh example.org --email admin@example.org --agree-tos'
    echo 'sudo bash install.sh example.org --cert-chain /path/fullchain.pem --cert-key /path/privkey.pem'
    echo '--label Gateway --interface eth0 --ssh-port 22 --ipv4 ADDRESS --ipv6 ADDRESS'
    echo '--cap-gb 800 --wire-gb 1800 --lane-mbps 153'
    echo 'Optional measured budgets for new hosts: --queue-mbps TOTAL or --pool-lanes COUNT --pool-mbps EACH'
    echo 'Download lanes adapt to CPU, memory and TX queues. Optional override: --lanes 2..10.'
    exit 0
fi
[[ $EUID == 0 ]] || { echo 'Use sudo bash install.sh' >&2; exit 1; }
source /etc/os-release
[[ "$ID" == ubuntu && "$VERSION_ID" == 24.04 && -d /run/systemd/system ]] || {
    echo 'Requires a dedicated Ubuntu 24.04 systemd host.' >&2; exit 1;
}
domain=""
email=""
terms=no
chain=""
key=""
args=()
while (($#)); do
    case "$1" in
        --email) email=${2:?missing email}; shift 2 ;;
        --agree-tos) terms=yes; shift ;;
        --cert-chain) chain=${2:?missing certificate}; args+=("$1" "$2"); shift 2 ;;
        --cert-key) key=${2:?missing private key}; args+=("$1" "$2"); shift 2 ;;
        --ipv4|--ipv6|--interface|--ssh-port|--label|--lanes|--lane-mbps|--pool-lanes|--pool-mbps|--queue-mbps|--cap-gb|--wire-gb)
            args+=("$1" "${2?missing option value}"); shift 2 ;;
        --help|-h)
            echo 'sudo bash install.sh <domain> --email <address> --agree-tos'
            echo 'sudo bash install.sh <domain> --cert-chain /path/fullchain.pem --cert-key /path/privkey.pem'
            echo 'sudo bash install.sh  # update an existing installation'
            exit 0 ;;
        -*) echo "Unrecognized option $1" >&2; exit 1 ;;
        *) [[ -z $domain ]] || { echo 'Only one domain per host' >&2;exit 1; }; domain=$1;shift ;;
    esac
done
first=no
if [[ ! -e /etc/edge-proxy/settings.json ]]; then
    first=yes
    echo '━━ Edge Proxy    1/4  域名与访问条件 ━━'
    echo '请使用独立的 Ubuntu 24.04 服务器，保留 SSH 和云控制台。'
    echo '本机将启用防火墙、流量上限与网络调优，其他入站服务会受限。'
    echo '把域名的 A 记录直接指向本机公网 IPv4。可选的 AAAA 应指向本机 IPv6。'
    if [[ -z $domain && -t 0 ]];then read -r -p '输入域名，不加 https:// 或路径  ' domain;fi
else
    echo '━━ Edge Proxy    更新现有服务，保留凭据与本月账本 ━━'
    [[ ${#args[@]} == 0 && -z $email && $terms == no ]] || { echo 'Updates preserve the original settings. Omit first-install flags.' >&2;exit 1; }
fi
# Validate using the deployment parser before ACME requests or package changes.
# Recheck the same inputs under the admin lock at deployment.
domain=$(timeout 30 /usr/bin/python3 -IB src/setup.py --preflight "${args[@]}" -- "$domain")
if [[ $first == yes ]]; then
    if [[ -n $chain || -n $key ]];then
        [[ -f $chain && -f $key && -r $chain && -r $key && $chain == /* && $key == /* ]] || { echo 'Absolute path to both certificate files required' >&2;exit 1; }
        openssl verify -verify_hostname "$domain" -untrusted "$chain" "$chain" >/dev/null
        openssl x509 -in "$chain" -checkend 3600 -noout >/dev/null
        pub_cert=$(openssl x509 -in "$chain" -pubkey -noout)
        pub_key=$(openssl pkey -in "$key" -pubout -passin pass:)
        [[ $pub_key == "$pub_cert" ]] || { echo 'Key mismatch' >&2; exit 1; }
    else
        timeout 18 /usr/bin/python3 -IB src/certificates.py "$domain"
        if [[ -z $email && -t 0 ]];then read -r -p '输入证书账户邮箱  ' email;fi
        if [[ $terms != yes && -t 0 ]];then
            read -r -p '请阅读 https://letsencrypt.org/repository/ ，同意条款后输入 yes  ' terms
        fi
        [[ "$terms" == yes && $email == *@* ]] || { echo 'Provide existing certificates or --email and --agree-tos after reviewing the subscriber agreement.' >&2;exit 1; }
    fi
    if [[ -e /etc/sing-box/config.json || -e /etc/haproxy/haproxy.cfg || -e /usr/local/sbin/proxyctl ]] ||
       [[ -n $(ss -Hlnut '( sport = :443 or sport = :16080 or sport = :16081 or sport = :16082 or sport = :16083 )') ]]; then
        echo 'Use a dedicated fresh guest. Existing gateway or port conflict detected.' >&2; exit 1
    fi
    if [[ -z $chain && -n $(ss -Hlnt '( sport = :80 )') ]]; then
        echo 'Port 80 is in use. Pass a certificate pair if you manage your own renewal.' >&2;exit 1
    fi
fi
case "$(dpkg --print-architecture)" in
    amd64) arch=amd64; digest=10e833d93a3ba22dceb1d2c20568f4e8f018c974cf48440519decf1a7431ef92 ;;
    arm64) arch=arm64; digest=654cbb2a466e763a7fcaab3684b4198935aa7e9569bd1560ad220b837f1a5a20 ;;
    *) echo 'Supported architectures: amd64, arm64' >&2;exit 1 ;;
esac
export DEBIAN_FRONTEND=noninteractive
version=1.14.12
if [[ $first == yes ]];then
    echo '━━ 2/4  安装依赖并准备 TLS 证书 ━━'
    packages=(ca-certificates openssl curl iproute2 nftables procps kmod ethtool vnstat python3 python3-yaml python3-requests python3-rich util-linux)
    if [[ -z $chain ]];then packages+=(certbot); fi
    (umask 022; apt-get update; apt-get install -y --no-install-recommends "${packages[@]}")
    if [[ -z $chain ]]; then
        certbot certonly --standalone --preferred-challenges http --agree-tos --email "$email" \
            --non-interactive --keep-until-expiring --key-type ecdsa --cert-name "$domain" -d "$domain"
    fi
fi
if [[ $first == no ]] && ! python3 -I -c 'import rich' 2>/dev/null; then
    (umask 022; apt-get update; apt-get install -y --no-install-recommends python3-rich)
fi
echo '━━ 3/4  验证转发内核并应用配置 ━━'
tmp=$(mktemp -d /tmp/edge-build.XXXXXXXXXX)
readonly tmp
trap 'rm -rf -- "$tmp"' EXIT
case "$arch" in
    amd64) gohash=174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91 ;;
    arm64) gohash=6646f0fca41f88090aef3ebbfc2b93a80b33c329f16f8a140302809eea0ebbdb ;;
esac
curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL --retry 3 --max-time 300 \
    "https://go.dev/dl/go1.27.5.linux-$arch.tar.gz" -o "$tmp/go.tar.gz"
printf '%s  %s\n' "$gohash" "$tmp/go.tar.gz" | sha256sum -c -
tar -xzf "$tmp/go.tar.gz" -C "$tmp" --no-same-owner
env -i PATH="$PATH" GOTOOLCHAIN=local GOENV=off GOCACHE="$tmp/cache" GOPATH="$tmp/path" \
    CGO_ENABLED=0 GOMAXPROCS=2 "$tmp/go/bin/go" build -trimpath -buildvcs=false \
    -ldflags="-s -w" -o "$tmp/edge-tls" ./tlsfront/main.go
if ! command -v sing-box >/dev/null || [[ $(sing-box version | head -n 1) != "sing-box version $version" ]];then
    curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL --retry 3 --max-time 180 \
        "https://github.com/SagerNet/sing-box/releases/download/v$version/sing-box_${version}_linux_${arch}.deb" -o "$tmp/sing-box.deb"
    printf '%s  %s\n' "$digest" "$tmp/sing-box.deb" | sha256sum -c -
    (umask 022; dpkg -i "$tmp/sing-box.deb")
fi
if [[ $first == yes ]];then (umask 022; apt-get install -y --no-install-recommends haproxy); fi
if [[ ! -e /etc/sing-box ]];then install -d -m 0755 /etc/sing-box;fi
if [[ -n $domain ]];then args=("$domain" "${args[@]}");fi
/usr/bin/python3 -I -B src/setup.py --front-binary "$tmp/edge-tls" "${args[@]}"
echo '━━ 4/4  服务与流量保护检查 ━━'
/usr/local/sbin/proxyctl check
if [[ $first == yes && -z $chain ]];then systemctl enable --now certbot.timer;fi
/usr/local/sbin/proxyctl status
echo '安装完成。用 sudo proxyctl 打开实时面板，按 L 查看私人订阅。'
echo '加入新设备用 sudo proxyctl device add phone，独立凭据便于撤销与统计。'
