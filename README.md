# Edge Proxy

**在一台 Ubuntu 服务器上管理多台设备的连接、分流和流量额度。**

[English](README.en.md) · [快速安装](#快速安装) · [导入订阅](#导入订阅) · [性能实测](#性能实测) · [升级与恢复](docs/operations.md#升级与刷新)

[![Ubuntu Server 24.04](https://img.shields.io/badge/Ubuntu_Server-24.04-E95420?style=flat-square)](docs/operations.md)
[![IPv4 and IPv6](https://img.shields.io/badge/Network-IPv4_%2B_IPv6-167D9B?style=flat-square)](docs/architecture.md)
[![Edge Flow v1.8.0](https://img.shields.io/badge/Edge_Flow-v1.8.0-13795B?style=flat-square)](qos/README.md)
[![License details](https://img.shields.io/badge/License-MIT_%C2%B7_GPL--2.0--only-475569?style=flat-square)](#许可)

Edge Proxy 为个人和小团队生成可直接导入的 Mihomo 和 sing-box 配置。客户端按域名与 IP 决定哪些连接直连，哪些经网关转发。服务器通过 SSH 管理，无需对公网开放管理面板。

例如，浏览 GitHub 仓库时，页面和 API 使用日常线路。下载发行附件时，跳转到专用分发主机的新连接自动进入下载池。**v1.8 新增可选的 [Edge Flow](qos/README.md)**，让服务器在持续下载与短请求同时出现时，按实际回包安排发送顺序。

[![SSH 总览示例，显示两个在线身份、客户端与网卡月度用量、实时速率、服务和证书健康状态](docs/images/dashboard.png)](docs/operations.md#面板与设备)

*上图由管理面板使用模拟数据渲染。按 `2` 查看设备，`3` 查看网络，`4` 维护证书和服务。*

## 快速安装

> [!WARNING]
> 请使用**独立的 Ubuntu Server 24.04 主机**。安装器会接管入站防火墙、调整内核网络参数并安装系统服务。先保存快照并确认可通过云控制台恢复。已有网关请看[升级步骤](docs/operations.md#升级与刷新)。

| 准备项 | 要求 |
| --- | --- |
| 主机 | systemd、curl、管理员权限。已验证 amd64，arm64 提供安装路径，尚未实机验证 |
| 域名 | A 记录指向主机的公网 IPv4。IPv6 可用时再添加指向同一台主机的 AAAA |
| 入站 | 保留 SSH。为 Hysteria 2 开放 UDP 443，为 AnyTLS 和订阅开放 TCP 443。自动签发和续期还需 TCP 80 |

### 一键安装 v1.8.0

[v1.8.0 正式版](https://github.com/xiemonb666/edge-proxy/releases/tag/v1.8.0) · [更新日志](CHANGELOG.md) · [完整源码](https://github.com/xiemonb666/edge-proxy/releases/download/v1.8.0/edge-proxy-1.8.0.zip) · [SHA-256 清单](https://github.com/xiemonb666/edge-proxy/releases/download/v1.8.0/SHA256SUMS)

在服务器的 SSH 终端执行下面一行。命令从固定版本下载[基础网关安装器](https://github.com/xiemonb666/edge-proxy/releases/download/v1.8.0/edge-proxy-install.sh)，校验 SHA-256，成功后才启动向导。按提示输入域名和证书邮箱，阅读并确认签发条款。默认由 Certbot 处理续期。

```bash
(set -eu; f=$(mktemp); trap 'rm -f -- "$f"' EXIT; curl --proto '=https' --proto-redir '=https' -fsSL --retry 3 --connect-timeout 15 --max-time 180 'https://github.com/xiemonb666/edge-proxy/releases/download/v1.8.0/edge-proxy-install.sh' -o "$f"; echo '3d100932e7c0302d319812752cbf0f69986f94d52062afd214c9de6c413704e6  '"$f" | sha256sum --check --strict -; sudo bash "$f")
```

安装完成后检查服务，打开管理面板。

```bash
sudo proxyctl check
sudo proxyctl
```

基础网关至此即可使用。[Edge Flow 调度器](#可选的服务端调度)单独安装，默认关闭。使用已有证书、非标准 SSH 端口或自定义参数时，请先看[安装手册](docs/operations.md)。

<details>
<summary>从 v1.8.0 标签安装或审阅源码</summary>

```bash
git clone --branch v1.8.0 --depth 1 https://github.com/xiemonb666/edge-proxy.git
cd edge-proxy
git describe --tags --exact-match
bash install.sh --help
```

确认版本和安装范围后，在仓库根目录执行 `sudo bash install.sh`。与上面的一键安装任选一种。仓库根目录的 `install.sh` 依赖同目录源码，单独下载时请选择发布附件 `edge-proxy-install.sh`。

</details>

## 导入订阅

在服务器终端按需执行**一条**命令。将输出的链接粘贴到客户端的远程配置页，选中配置并启用规则模式。

| 使用场景 | 获取链接 |
| --- | --- |
| Clash Verge Rev、Clash Mi 或其他现代 Mihomo 客户端 | `sudo proxyctl link clash` |
| 手机、平板等希望减少常驻通道的设备 | `sudo proxyctl link lite` |
| 未分类域名优先经网关解析 | `sudo proxyctl link private` 或 `sudo proxyctl link private-lite` |
| 支持 sing-box 1.14 的 TUN 客户端 | `sudo proxyctl link singbox` |
| Linux 或桌面应用使用本地 HTTP/SOCKS 端口 | `sudo proxyctl link mixed` |

> [!IMPORTANT]
> **订阅链接等同于密码。** 请勿发到公开 Issue、截图或在线转换服务。需要独立撤销权限时，为每台设备[单独签发链接](docs/clients.md#取得设备订阅)。新增和撤销身份可能导致连接重建。

Mihomo 日常组保持 `Auto`，下载组选 `Adaptive transfer`。完整版的 `Transfer mode` 默认选 `On demand`。轻量版直接使用两条自适应通道。仅导入单个节点会丢失订阅内的分流和回退规则。

## 流量如何分配

| 场景 | 处理方式 |
| --- | --- |
| 局域网与境内站点 | 客户端优先匹配本地和境内规则。未收录的普通域名还可按解析后的 IPv4 或 IPv6 判断直连 |
| 聊天、语音、评论、图片和普通视频 | 需要网关时复用日常线路。登录和认证主机有优先保护规则 |
| 模型、数据集、软件包和发行附件 | 命中专用分发主机的新连接进入下载池，多个连接可以分配到不同通道 |
| UDP 不可用 | Mihomo 在后台检查首选线路和 AnyTLS 备用线路。切换需要检测时间，现有请求可能需要重试 |

完整版和轻量版支持 IPv4 单栈与双栈。双栈日常组每 17 秒更新候选排名，实际切换还受休眠、客户端覆写和连接复用影响。原生 sing-box 使用独立的选路逻辑。详见[规则顺序、DNS 与健康检查](docs/architecture.md)。

### 可选的服务端调度

客户端在建连时选路。**Edge Flow 在传输时调度**，无需修改订阅或安装专用下载器。它观察网关到网站的 TCP 443 回包，仅在持续大流遇到另一条活跃的轻量或连续响应时，给大流安排短暂等待。未发生竞争的下载可以直接通过。

这一层不解密网站 HTTPS，不拆分同一条 HTTP/2 连接里的请求，也不调度网站侧 HTTP/3。单个下载连接不会因此变成多通道。

先执行 `sudo proxyctl queue`。新装网关默认不设固定出口速率。只有已经按实测带宽配置项目托管的 TBF 与 FQ-CoDel 队列，并满足 TCX、IFB、FQ 等[扩展要求](qos/README.md)的主机，才适合安装。

首次安装可直接使用 [Edge Flow v1.8.0 独立包](https://github.com/xiemonb666/edge-proxy/releases/download/v1.8.0/edge-flow-1.8.0-linux.zip)。以下命令需要 `curl` 和 Python 3，会核对压缩包及内部清单，再进行宿主和隔离自检。已经安装的主机请使用 `sudo edge-flow test`。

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

预检失败时保留原有网关。安装后，`sudo edge-flow json` 查看计数，`sudo edge-flow off` 停用并取消自启，`sudo edge-flow on` 恢复。基础网关的 `proxyctl perf` 只负责诊断。

## 性能实测

同一网关、同一 WLAN，使用 Clash Mi 和 Verge 的 Windows 内核，交替开关调度器。六路下载同时请求图片、视频分段和小型上传。下表的 P95 表示约 95% 的请求在该时间内完成。

| 指标 | 关闭 | 开启 |
| --- | ---: | ---: |
| 六路普通下载平均吞吐 | 625.9 Mbps | 655.6 Mbps |
| 复用连接的图片 P95 | 200.4 ms | 127.6 ms |
| 复用连接的视频分段 P95 | 341.5 ms | 197.7 ms |
| 首张图片 P95 | 331.0 ms | 386.6 ms |
| 单文件平均吞吐，另测两对 | 259.1 Mbps | 258.1 Mbps |

五对并发测试里，复用连接的两项 P95 每对都下降，吞吐三对提高。首图 P95 有四对升高，单文件最后 10% 两对都更慢。结果仅描述本次网络与负载。[查看逐轮数据、计时方法和局限](docs/edge-flow-benchmarks.md)。

## 日常维护

| 想了解什么 | SSH 命令 |
| --- | --- |
| 本月用了多少流量、当前有哪些身份在线 | `sudo proxyctl` 或 `sudo proxyctl stats --json` |
| 证书是否有效、自动续期是否运行 | `sudo proxyctl certificate` |
| 下载时 CPU、出口积压和丢弃怎样变化 | `sudo proxyctl perf --sample 30` |
| 当前出口速率和下载池配置 | `sudo proxyctl queue`、`sudo proxyctl pool` |

默认所有身份共享每月 800 GB 客户端额度，整机公网口双向保护值为 1,800 GB，按 UTC 月结。网卡统计包含转发的两个方向及主机其他流量。请结合云厂商的计量规则设置上限。

## 文档与贡献

- [客户端指南](docs/clients.md) · [Windows 控制台](windows/portable/README.md) · [安装参数与升级](docs/operations.md)
- [架构与路由规则](docs/architecture.md) · [Edge Flow 源码与自检](qos/README.md) · [历次验证](docs/validation.md)
- [隐私边界](docs/privacy.md) · [安全报告与恢复](SECURITY.md) · [开发和测试](CONTRIBUTING.md)

欢迎提交可复现的问题。请附上系统和客户端版本、网络类型、复现步骤与脱敏后的错误信息。涉及凭据或安全漏洞时，请遵循[安全报告流程](SECURITY.md#报告安全问题)。

## 许可

网关、管理工具和客户端代码使用 [MIT](LICENSE)。Edge Flow 内核程序 [flow.bpf.c](qos/flow.bpf.c) 及编译产物 `flow.o` 使用 [GPL-2.0-only](qos/COPYING.bpf)。第三方软件与规则数据遵循各自许可。
