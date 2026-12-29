# Edge Proxy

**Manage routing, subscriptions and traffic budgets for multiple devices on one Ubuntu server.**

[简体中文](README.md) · [Quick start](#quick-start) · [Client profiles](#client-profiles) · [Measurements](#measurements) · [Upgrades](#upgrades)

[![Ubuntu Server 24.04](https://img.shields.io/badge/Ubuntu_Server-24.04-E95420?style=flat-square)](docs/operations.md)
[![IPv4 and IPv6](https://img.shields.io/badge/Network-IPv4_%2B_IPv6-167D9B?style=flat-square)](docs/architecture.md)
[![Edge Flow v1.8.0](https://img.shields.io/badge/Edge_Flow-v1.8.0-13795B?style=flat-square)](qos/README.md)
[![License details](https://img.shields.io/badge/License-MIT_%C2%B7_GPL--2.0--only-475569?style=flat-square)](#license)

Edge Proxy generates Mihomo and sing-box profiles for individuals and small teams. Devices can reach local destinations directly, use a shared gateway for everyday traffic and spread downloads across multiple connections. Administration stays on SSH.

For example, browsing a GitHub repository and calling its API use the everyday route. When a release download redirects to a dedicated file host, the new connection enters the download pool. **New in v1.8**, the optional [Edge Flow scheduler](qos/README.md) uses live traffic to decide when a long transfer should briefly yield to another connection.

[![SSH overview showing two active identities, monthly usage, transfer rates, service health and certificate status](docs/images/dashboard.png)](docs/operations.md#面板与设备)

*The console uses Chinese labels. This preview uses synthetic data. Press `2` for devices, `3` for network metrics and `4` for maintenance.*

## Quick start

> [!WARNING]
> Use a **dedicated Ubuntu Server 24.04 host**. The installer manages inbound firewall rules, adjusts kernel networking settings and installs system services. Take a snapshot and verify console access first. For an existing gateway, see [Upgrades](#upgrades).

| Requirement | What to prepare |
| --- | --- |
| Host | systemd, curl and sudo access. Tested on amd64. The arm64 installation path has not been verified on hardware. |
| DNS | Point one A record at the server's public IPv4 address. Add AAAA only if the same host has working IPv6. |
| Inbound | Keep SSH accessible. Allow UDP 443 for Hysteria 2 and TCP 443 for AnyTLS and subscriptions. Automatic certificate issuance and renewal also need TCP 80. |

### Install v1.8.0

[v1.8.0 release](https://github.com/xiemonb666/edge-proxy/releases/tag/v1.8.0) · [Changelog](CHANGELOG.md) · [Full source](https://github.com/xiemonb666/edge-proxy/releases/download/v1.8.0/edge-proxy-1.8.0.zip) · [SHA-256 checksums](https://github.com/xiemonb666/edge-proxy/releases/download/v1.8.0/SHA256SUMS)

Run this line in an SSH terminal. It downloads the [base installer](https://github.com/xiemonb666/edge-proxy/releases/download/v1.8.0/edge-proxy-install.sh) for a fixed release, verifies the pinned SHA-256 digest and starts the wizard only after the check succeeds. Follow the prompts for your domain, certificate email and terms. Certbot handles renewal by default.

```bash
(set -eu; f=$(mktemp); trap 'rm -f -- "$f"' EXIT; curl --proto '=https' --proto-redir '=https' -fsSL --retry 3 --connect-timeout 15 --max-time 180 'https://github.com/xiemonb666/edge-proxy/releases/download/v1.8.0/edge-proxy-install.sh' -o "$f"; echo '3d100932e7c0302d319812752cbf0f69986f94d52062afd214c9de6c413704e6  '"$f" | sha256sum --check --strict -; sudo bash "$f")
```

After installation, check the gateway and open the console.

```bash
sudo proxyctl check
sudo proxyctl
```

The base gateway is ready. [Edge Flow](#optional-server-scheduling) is a separate, opt-in installation. For a custom SSH port, pass `--ssh-port PORT` at first installation. To use an existing certificate, pass both `--cert-chain` and `--cert-key` with absolute paths, manage renewal yourself and run `sudo proxyctl cert` after renewal.

<details>
<summary>Review or install from the v1.8.0 tag</summary>

```bash
git clone --branch v1.8.0 --depth 1 https://github.com/xiemonb666/edge-proxy.git
cd edge-proxy
git describe --tags --exact-match
bash install.sh --help
```

After your review, run `sudo bash install.sh` in the repository root. Choose one installation method. The root script needs the rest of the source tree. For a single file, use the release asset `edge-proxy-install.sh`.

</details>

## Client profiles

Run **one** command on the server. Add the resulting URL as a remote configuration, select it and enable rule mode.

| Use case | Command |
| --- | --- |
| Clash Verge Rev, Clash Mi or a recent Mihomo core | `sudo proxyctl link clash` |
| Fewer channels on a phone or tablet | `sudo proxyctl link lite` |
| Resolve unclassified domains through the gateway first | `sudo proxyctl link private` or `sudo proxyctl link private-lite` |
| TUN client compatible with sing-box 1.14 | `sudo proxyctl link singbox` |
| Local HTTP/SOCKS listener on a desktop or Linux client | `sudo proxyctl link mixed` |

> [!IMPORTANT]
> **Treat subscription URLs as passwords.** Keep them out of public issues, screenshots and online converters. For separate revocation, create an identity with `sudo proxyctl device add tablet` and get its link with `sudo proxyctl device link tablet lite`. Adding or revoking identities can interrupt sessions.

Mihomo defaults to `Auto` for everyday traffic and `Adaptive transfer` for downloads. Keep `Transfer mode` on `On demand` in the full profile. Lite uses two adaptive channels. Importing individual nodes omits the profile's DNS, routing and fallback policies.

## Routing

| Traffic | Policy |
| --- | --- |
| LAN and mainland China destinations | Client-side domain and IP rules allow direct access. Unclassified domains get a second check against the resolved address. |
| Chats, voice input, images, ordinary video and mixed sites | Reuse the everyday path when gateway routing is needed. Selected authentication and interactive hosts have priority rules. |
| Models, datasets, archives, release assets and packages | New connections to dedicated file hosts use the download pool. Multiple connections can use different channels. |
| UDP unavailable | Mihomo checks the preferred path and a shared AnyTLS fallback in the background. Applications may have to retry interrupted requests. |

Mihomo supports IPv4-only and dual-stack profiles. The dual-stack everyday group refreshes its ranking every 17 seconds. Sleep, app overrides and connection reuse affect recovery time. Native sing-box profiles use separate path selection.

## Optional server scheduling

The client picks a route when a connection starts. **Edge Flow schedules replies while data is moving.** When a sustained download competes with recent foreground traffic on another connection, it can briefly defer the large flow. Downloads without competition can pass through immediately.

This covers new TCP 443 connections from the gateway to websites. It does not decrypt site HTTPS, separate requests within one HTTP/2 connection, handle website-side HTTP/3 or split a single download across channels. No dedicated downloader or subscription change is required.

Start with `sudo proxyctl queue`. A fresh gateway has no fixed egress rate by default. Edge Flow requires a measured, project-managed TBF and FQ-CoDel queue, a dedicated sing-box account, a single default IPv4 interface and Linux support for TCX, IFB and FQ. Check the [full requirements](qos/README.md) first.

For a first installation, the [Edge Flow v1.8.0 package](https://github.com/xiemonb666/edge-proxy/releases/download/v1.8.0/edge-flow-1.8.0-linux.zip) works independently of a source checkout. The following commands require `curl` and Python 3. They verify the archive and internal manifest before running preflight checks. Use `sudo edge-flow test` if the extension is already installed.

```bash
(
  set -eu
  d=$(mktemp -d /tmp/edge-flow.XXXXXXXXXX)
  trap 'rm -rf -- "$d"' EXIT
  cd "$d"
  curl --proto '=https' --proto-redir '=https' -fsSL --retry 3 --connect-timeout 15 --max-time 180 \
    'https://github.com/xiemonb666/edge-proxy/releases/download/v1.8.0/edge-flow-1.8.0-linux.zip' -o flow.zip
  echo '984b31c85c9feb7ded656427fc95423344dd3cdb833c868b82b683b19fe804ea  flow.zip' | sha256sum --check --strict -
  python3 -Im zipfile -e flow.zip .
  cd edge-flow-1.8.0
  sha256sum --strict --check SHA256SUMS
  sudo python3 -IB manage.py check
  sudo sh ./install.sh
  sudo edge-flow
)
```

If preflight fails, keep the base configuration. Once installed, `sudo edge-flow json` shows counters. Use `sudo edge-flow off` to stop and disable the extension or `sudo edge-flow on` to re-enable it. The gateway's `proxyctl perf` command only collects diagnostics.

## Measurements

Five paired runs compared the same gateway with scheduling off and on. Windows builds of the Mi and Verge cores shared the same Wi-Fi. Each run combined six ordinary downloads with image requests, video ranges and small synthetic uploads.

| Metric | Off | On |
| --- | ---: | ---: |
| Mean aggregate throughput | 625.9 Mbps | 655.6 Mbps |
| Image on a reused connection, p95 | 200.4 ms | 127.6 ms |
| Video range on a reused connection, p95 | 341.5 ms | 197.7 ms |
| First image, p95 | 331.0 ms | 386.6 ms |
| Single-file throughput, two separate pairs | 259.1 Mbps | 258.1 Mbps |

Both reused-connection p95 values fell in all five pairs. Throughput improved in three. First-image p95 rose in four, and the last 10% of single-file transfers took longer in both pairs. These observations cover one network and HTTP/2 samples. They do not establish mobile playback performance. See [per-run data and methodology](docs/edge-flow-benchmarks.md).

## Operations

| Task | SSH command |
| --- | --- |
| Inspect usage and active identities | `sudo proxyctl` or `sudo proxyctl stats --json` |
| Check certificate health | `sudo proxyctl certificate` |
| Sample CPU, queue backlog and drops for 30 seconds | `sudo proxyctl perf --sample 30` |
| Inspect the egress queue and download pool | `sudo proxyctl queue` and `sudo proxyctl pool` |

By default, identities share a monthly 800 GB client budget. A separate 1,800 GB guard counts both directions on the public interface, including other host traffic. The ledger uses UTC months. Check your provider's accounting before choosing limits.

## Upgrades

Schedule a maintenance window. The base installer restarts services. Take a snapshot, keep console access and stop Edge Flow with `sudo edge-flow off` if active. From a trusted new source tree, run `sudo bash install.sh` without first-install flags. Check `sudo proxyctl check` and `sudo proxyctl queue` before re-enabling the extension. Refresh the existing subscription in each app. Credentials and the monthly ledger are retained.

`sudo proxyctl refresh` regenerates profiles from the installed version. It does not fetch new code. Edge Flow ships separately and its installer refuses to overwrite a different build.

## Documentation and contributions

The detailed guides are primarily in Chinese. Start with [clients](docs/clients.md), [operations](docs/operations.md), [architecture](docs/architecture.md), [privacy](docs/privacy.md) or [testing](docs/validation.md). See [contributing](CONTRIBUTING.md) for the development workflow and [security](SECURITY.md) for private reports. Remove credentials, subscriptions and host details from all public examples.

## License

The gateway, management utilities and clients use the [MIT license](LICENSE). The Edge Flow kernel program [flow.bpf.c](qos/flow.bpf.c) and its compiled object `flow.o` use [GPL-2.0-only](qos/COPYING.bpf). Third-party software and routing data retain their respective licenses.
