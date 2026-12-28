# Edge Proxy

[简体中文](README.md) · [Release v1.2.1](https://github.com/xiemonb666/edge-proxy/releases/tag/v1.2.1) · [Security](SECURITY.md) · [Privacy](docs/privacy.md)

A self-hosted, dual-stack personal gateway for dedicated Ubuntu 24.04 servers. It serves Hysteria 2 over UDP and AnyTLS over TCP on port 443. The console runs over SSH. Each device can receive its own revocable subscription and both transports share a monthly data budget.

- **Forwarding** uses sing-box, HAProxy and an isolated Go TLS service. Linux handles queues and quota enforcement. Python is used for provisioning, accounting, administration and optional client utilities.
- **Routing** uses four MRS rule providers cached by the client and refreshed weekly. The included regional policy sends local networks and identified mainland China destinations directly. A list of application-specific routes takes priority for some services.
- **Clients** include [Clash Verge Rev and Clash Mi](docs/clients.md) profiles, a lightweight preset, sing-box 1.14 TUN and loopback configurations, and URI lists. Some apps replace DNS or routing settings. Importing just the URI list does not install the routing policy.
- **Limits** default to 800 decimal GB of client traffic and a separate 1,800 GB interface guard per UTC calendar month. Metering includes overhead. Provider accounting can differ.

Modern profiles enable TLS 1.3 with ECH. The outer hostname is the same public service name. It remains visible along with the IP, packet lengths and timing. Plain URI lists and older profiles do not carry these ECH settings. Refresh an existing subscription after upgrading.

## Changes in v1.2.1

- The Download selector defaults to an independent adaptive path. Fast transfer keeps the earlier parallel pool for high-capacity networks. A low-bandwidth Hysteria 2 option targets 3 Mbps on constrained links. Keep certificate verification enabled. Verify the current selection after updating.
- The file client backs off after repeated transport failures, respects partial progress with a new worker count and uses throughput from the same file to assess slow ranges. This does not change browser download behavior.

## Changes in v1.2

- Standard and lite Mihomo profiles try regional encrypted DNS for unclassified domains. If you prefer that these queries go through the gateway, use `sudo proxyctl link private` or `sudo proxyctl link private-lite`. Identified local networks and mainland destinations still use direct routes. Check client overrides and cached rules after refreshing.
- `sudo proxyctl tls-check` verifies eight public service endpoints from the gateway without sending account data. The result does not establish whether a phone's TLS checks succeeded.
- `sudo proxyctl refresh` regenerates profiles from the installed code when the TCP frontend is idle. A full software upgrade still requires the installer. `sudo proxyctl installer` now prints a checksum-verifying command by default if distribution is enabled.
- Optional local tools support partial range recovery and opt-in background HTTPS comparisons with `--active-only`. The latter works only for explicitly selected sites and applications configured to use the separate local listener.

## Install

The installer builds the standard-library TLS service using a SHA-256 checked Go 1.27.5 toolchain in a temporary directory. Use a dedicated Ubuntu Server 24.04 machine with systemd and a domain pointing directly to its public IPv4 address. An optional AAAA record must lead to a working IPv6 address on the same server. Retain SSH and console recovery access. Allow TCP 80 for HTTP-01 renewal, TCP 443 and UDP 443 in the cloud firewall. The installer changes local firewall rules and network settings. Take a snapshot before installation. Existing public services may become inaccessible.

The command below downloads the v1.2.1 installer, checks its SHA-256 digest and runs the interactive installer. Review the project before granting root privileges. A hash in the same repository does not protect against a compromised publisher.

```bash
(set -eu; f=$(mktemp); trap 'rm -f -- "$f"' EXIT; curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL --retry 3 --connect-timeout 15 --max-time 180 'https://github.com/xiemonb666/edge-proxy/releases/download/v1.2.1/edge-proxy-install.sh' -o "$f"; echo 'a9eaf6c6f8f0e44bc8936e97cbddbaa931d6982d1d56c1a85385f79b128a47a8  '"$f" | sha256sum -c -; sudo bash "$f")
```

Alternatively, unpack the source archive and run `sudo bash install.sh`. For an existing installation the installer preserves credentials, settings and the monthly ledger and briefly restarts services. New installations use Certbot with a deployment hook. A certificate supplied using `--cert-chain` and `--cert-key` requires a separate renewal job maintained by the operator.

## Operate

```bash
sudo proxyctl check
sudo proxyctl
sudo proxyctl traffic
sudo proxyctl device add phone
sudo proxyctl device link phone lite
```

The live console currently uses Chinese labels. Press **1** for the overview, **2** for active identities, **3** for network and system metrics, **4** for maintenance and **Q** to quit. `sudo proxyctl stats --json` returns an aggregate snapshot. Active identities count distinct credentials attached to observed connections. Several physical devices can share a credential. Adding or revoking identities can interrupt sessions.

Treat subscription URLs as passwords. Keep them out of issues, screenshots and online converters. The public landing page has no administration controls. Visitors can see the service and a network observer can still see addresses, packet sizes, timing and some handshake metadata. This project does not promise anonymity, immunity to scanning or a minimum throughput. The gateway does not install a client root CA or decrypt end-to-end site HTTPS.

## Test and build

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
bash test.sh
python3 -B src/release.py ../edge-proxy-install.sh
```

On a dedicated Ubuntu test host with server dependencies installed, `sudo bash test.sh --kernel` runs additional tests in network namespaces. See [validation notes](docs/validation.md), [architecture](docs/architecture.md) and [contribution guidelines](CONTRIBUTING.md). Public docs are primarily in Chinese.

[MIT](LICENSE) applies to this project's original code. Upstream packages, certificates and routing data are distributed by their own providers under their respective terms.
