# Edge Proxy

[简体中文](README.md) · [Release v1.4.0](https://github.com/xiemonb666/edge-proxy/releases/tag/v1.4.0) · [Security](SECURITY.md) · [Privacy](docs/privacy.md)

A self-hosted, dual-stack personal gateway for dedicated Ubuntu 24.04 servers. It serves Hysteria 2 over UDP and AnyTLS over TCP on port 443. The console runs over SSH. Each device can receive its own revocable subscription and both transports share a monthly data budget.

- **Forwarding** uses sing-box, HAProxy and an isolated Go TLS service. Linux handles queues and quota enforcement. Python is used for provisioning, accounting, administration and optional client utilities.
- **Routing** uses four MRS rule providers cached by the client and refreshed weekly. The included regional policy sends local networks and identified mainland China destinations directly. A list of application-specific routes takes priority for some services.
- **Clients** include [Clash Verge Rev and Clash Mi](docs/clients.md) profiles, a lightweight preset, sing-box 1.14 TUN and loopback configurations, and URI lists. Some apps replace DNS or routing settings. Importing just the URI list does not install the routing policy.
- **Limits** default to 800 decimal GB of client traffic and a separate 1,800 GB interface guard per UTC calendar month. Metering includes overhead. Provider accounting can differ.

Modern profiles enable TLS 1.3 with ECH. The outer hostname is the same public service name. It remains visible along with the IP, packet lengths and timing. Plain URI lists and older profiles do not carry these ECH settings. Refresh an existing subscription after upgrading.

## Changes in v1.4.0

- Refresh the existing full subscription. In rule mode use `Auto`, `Download → Adaptive transfer` and `Transfer mode → On demand`. Recognized payload hosts use the download pool automatically. Each ordinary HTTPS connection stays intact. The optional verified file client can redistribute an unread suffix when spare workers are available.
- Interactive and download groups check the active path every five seconds when in use. Hysteria 2 gets priority, with two shared AnyTLS backups. A failed request may still need a retry. Both address families are preferred in turn on dual-stack gateways.
- Keep the default adaptive pool on unmeasured paths. On a dedicated host with measured capacity, `sudo proxyctl queue` reports the optional aggregate egress budget. Use `sudo proxyctl pool` to inspect the separate per-session settings for full subscriptions. Use `sudo proxyctl queue off` and `sudo proxyctl pool auto --drain` to restore defaults, then refresh. Lite always uses two adaptive download sessions. Check [the validation notes](docs/validation.md) for limitations.

## Changes in v1.3.1

- This release introduced separate TCP backup checks for active browsing and download groups. Dual-stack gateways use an IPv6-preferred connection followed by a literal IPv4 endpoint. The normal latency selector keeps its dual-stack connection.
- Active fallback groups check every 12 seconds when used. The full latency ranking runs on a 90-second interval. Idle checks can be skipped. Detection takes time and interrupted requests can still need a retry. [Failover tests](docs/validation.md#v131-故障回退) include a loopback test with synthetic transports.
- The SSH network panel shows recent ENA counter changes next to cumulative totals when the driver has comparable samples.

## Changes in v1.3.0

- Keep the default Download selector. Identified downloads, package distribution and video segments use an independent pool of adaptive sessions. The full profile supports two to ten lanes. Lite uses two lanes. Separate connections can share the available capacity. A single encrypted request stays intact. TCP is available as a fallback when UDP fails.
- Dual-stack Mihomo profiles use address preferences and a local gateway host mapping, with a separate IPv4 TCP endpoint. Regional domain and IP rules remain in place. Update the existing remote profile after upgrading. Check application overrides if a mobile client still shows old entries.
- Installation sizes the session pools, socket buffers and per-queue budgets using visible CPU, memory, cgroup limits and TX queues. The advertised NIC speed does not set the WAN rate. Existing manual lane counts are retained on upgrade.
- A [Windows console builder](windows/portable/README.md) prepares eight local tools from public source using a previously verified SSH host key. It compiles the C# menu locally and leaves the key directory empty. Keep generated kits private.
- Additional changes cover TLS half-close handling, DNS failover, bounded retry admission for the range client and batched SQLite reads for optional routing checks. See the [measurement conditions](docs/validation.md) for limitations.

## Changes in v1.2

- Standard and lite Mihomo profiles try regional encrypted DNS for unclassified domains. If you prefer that these queries go through the gateway, use `sudo proxyctl link private` or `sudo proxyctl link private-lite`. Identified local networks and mainland destinations still use direct routes. Check client overrides and cached rules after refreshing.
- `sudo proxyctl tls-check` verifies eight public service endpoints from the gateway without sending account data. The result does not establish whether a phone's TLS checks succeeded.
- `sudo proxyctl refresh` regenerates profiles from the installed code when the TCP frontend is idle. A full software upgrade still requires the installer. `sudo proxyctl installer` now prints a checksum-verifying command by default if distribution is enabled.
- Optional local tools support partial range recovery and opt-in background HTTPS comparisons with `--active-only`. The latter works only for explicitly selected sites and applications configured to use the separate local listener.

## Install

The installer builds the standard-library TLS service using a SHA-256 checked Go 1.27.5 toolchain in a temporary directory. Use a dedicated Ubuntu Server 24.04 machine with systemd and a domain pointing directly to its public IPv4 address. An optional AAAA record must lead to a working IPv6 address on the same server. Retain SSH and console recovery access. Allow TCP 80 for HTTP-01 renewal, TCP 443 and UDP 443 in the cloud firewall. The installer changes local firewall rules and network settings. Take a snapshot before installation. Existing public services may become inaccessible.

The command below downloads the v1.4.0 installer, checks its SHA-256 digest and runs the interactive installer. Review the project before granting root privileges. A hash in the same repository does not protect against a compromised publisher.

```bash
(set -eu; f=$(mktemp); trap 'rm -f -- "$f"' EXIT; curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL --retry 3 --connect-timeout 15 --max-time 180 'https://github.com/xiemonb666/edge-proxy/releases/download/v1.4.0/edge-proxy-install.sh' -o "$f"; echo '575fbdac5f0952a8829316e55314d08615aba098d8e84ce47c5b1368542dfaac  '"$f" | sha256sum -c -; sudo bash "$f")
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
