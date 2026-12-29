# Edge Proxy

[English](README.en.md) · [GitHub Releases](https://github.com/xiemonb666/edge-proxy/releases) · [隐私边界](docs/privacy.md) · [参与开发](CONTRIBUTING.md)

一个面向个人和小团队的双栈网关。Hysteria 2 走 UDP 443，AnyTLS 走 TCP 443。访客可以打开一个显示 UTC 与本地时间的示例页。管理员通过 SSH 运行 `sudo proxyctl`，查看实时流量、在线身份、证书和系统状态。

**适合独立的 Ubuntu Server 24.04 主机**，支持 amd64 和 arm64。已在 amd64 上验证，arm64 安装路径尚未实机验证。服务端转发由 sing-box、HAProxy 和 Go TLS 服务完成，内核执行流量限制和队列调度。Python 用于安装、管理、计数维护和可选客户端工具。

[快速安装](#快速安装) · [面板与设备](#面板与设备) · [客户端选择](#客户端选择) · [网络与缓存](docs/architecture.md) · [测试结果](docs/validation.md) · [安全与恢复](SECURITY.md)

## 新版功能

- v1.3.2 的 Mihomo 订阅让日常和下载组共用两条 TCP 备用线路的健康检查。下载组启动时只检查所选池。活跃组沿用 v1.3.1 的 12 秒检查间隔，实际恢复时间还取决于超时和应用重试。空闲时可以跳过检查，已有 QUIC 连接仍可能发送保活包。见[检查机制](docs/architecture.md#选择线路和健康检查)和[v1.3.1 切换实测](docs/validation.md#v131-故障回退)。
- 升级后刷新原订阅。默认保留 `Download → Adaptive transfer`，完整版在 `Transfer mode` 选择 `On demand`。以前手选 `Fast transfer` 的用户可将 `Transfer mode` 改为 `Parallel`。轻量版只用一个下载池，无需切换。原生 sing-box 选项保持不变。
- 打开规则模式即可使用[按需下载](docs/clients.md#下载模式)。已识别的下载、软件分发和视频内容流量默认分到自适应连接池，聊天、登录和推理请求走日常线路。多个新请求能并行，单条端到端 HTTPS 连接保持完整。网络不支持 UDP 时，自动组选用 TCP 备份。
- [Clash Mi 和 Verge](docs/clients.md) 现在通过内置地址列表选择可用地址族。双栈配置保留 IPv6 优先节点和独立的 IPv4 TCP 备份。首次加载减少重复测速。境内直连结合域名和 IP 数据库，未收录的普通域名也可按解析地址判断。
- 安装器读取可用 CPU、内存、cgroup 限制与网卡发送队列来估算并行度和缓冲区。手工指定的参数优先。默认下载通道根据网络反馈调速，虚拟网卡的标称速率仅供参考。
- [Windows 本地控制台](windows/portable/README.md) 支持按行重绘、键盘导航与八个工具。可以在本机编译和生成自己的工具包。控制台启动时不联网，管理操作通过 SSH 完成。
- 加强 TLS 转发的半关闭处理、备用加密 DNS 和大文件断点恢复。现代订阅保留证书验证、TLS 1.3 和 ECH。公网域名、IP、时序和部分长度模式仍可观察。见[保护范围](docs/privacy.md)。
- 使用完整配置可保留自动分组和地理规则。仅导入 URI 的客户端需自行配置分流。升级会保留设备身份和当前流量账本。

## 快速安装

1. 准备一台独立服务器和可直接指向它的域名。A 记录填公网 IPv4。如果配置 AAAA，确保地址在这台机器上且公网 IPv6 可用。支持只有 A 记录的服务器。
2. 在云防火墙保留 SSH，放行 TCP 443 和 UDP 443。使用自动证书时还需 TCP 80。对使用的 IPv4 和 IPv6 分别检查。端口 80 供 [Let's Encrypt HTTP-01 验证](https://letsencrypt.org/docs/challenge-types/) 使用。
3. 建议先做云快照并保留控制台入口。安装器管理本机入站策略、内核网络参数、流量表、服务和证书。其他公网入站服务可能被拦截。避免在已有面板、Docker 网关、负载均衡器或共享 Web 主机上运行。
4. 选择下面一种方式，在服务器里执行。向导会询问域名、证书账户邮箱及订阅协议。确认后才会申请证书。域名不需要带 `https://` 或路径。

### 从 GitHub 安装 v1.3.2

安装器将下载经过 SHA-256 校验的 Go 1.27.5，在临时目录编译本机 TLS 进程。源码只依赖 Go 标准库。安装期间需要访问 Go 官方下载站和 GitHub。

以下命令下载固定版本，校验 SHA-256，随后启动交互向导。只在准备好的独立服务器上使用。运行前应审查脚本来源。同一仓库提供的散列可验证文件一致性，无法独立证明发布者身份。

```bash
(set -eu; f=$(mktemp); trap 'rm -f -- "$f"' EXIT; curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL --retry 3 --connect-timeout 15 --max-time 180 'https://github.com/xiemonb666/edge-proxy/releases/download/v1.3.2/edge-proxy-install.sh' -o "$f"; echo '9aade869729704255c567f500c848f6e07c4dd117bc3cd97a31455e1779ee7ae  '"$f" | sha256sum -c -; sudo bash "$f")
```

[下载安装器](https://github.com/xiemonb666/edge-proxy/releases/download/v1.3.2/edge-proxy-install.sh) · [下载校验清单](https://github.com/xiemonb666/edge-proxy/releases/download/v1.3.2/SHA256SUMS)

仓库不提供可直接使用的订阅和演示服务器。安装后在自己的服务器运行 `sudo proxyctl`，按 L 获取订阅。网站为通用示例，未内置生产环境的域名或凭据。

### 已有网关提供的 curl 命令

若管理的另一台网关已开启安装器分发，在原网关运行 `sudo proxyctl installer verified`，或在面板按 **4 → I**。将输出的整行命令复制到新主机。它先下载入口脚本并校验 SHA-256，随后以管理员权限运行。直接执行 `sudo proxyctl installer` 也会附带校验。仅在信任 HTTPS 下载入口时考虑使用 `sudo proxyctl installer url` 返回的短命令。

新安装默认关闭自有网关分发。需要该功能时，执行下面两条命令。

```bash
sudo proxyctl installer enable
sudo proxyctl installer verified
```

安装地址与个人订阅彼此独立。分发包由固定的源码清单构建，包含安装器、服务端、面板和模板。接收方的密钥在自己的主机生成。执行 `sudo proxyctl installer rotate` 更换安装地址，或执行 `sudo proxyctl installer disable` 关闭分发。升级和轮换后重新获取命令。分发会占用原机的少量公网流量。

### 单文件安装

将发布包中的 `edge-proxy-install.sh` 传到服务器，核对发布者提供的 SHA-256 后运行。

```bash
sudo bash edge-proxy-install.sh
```

单文件内含服务端源码。系统包、固定版本的协议内核和证书申请仍需要外网。脚本先校验内嵌压缩包，再解包。外层文件的可信度取决于取得它的渠道。

### 从源码安装

在解压后的项目根目录执行。

```bash
sudo bash install.sh
```

也可以显式传入参数。第二条命令用于自行管理证书的场景。两个示例任选其一。

```bash
sudo bash install.sh edge.example.org --email admin@example.org --agree-tos
sudo bash install.sh edge.example.org --cert-chain /path/fullchain.pem --cert-key /path/privkey.pem
```

`--agree-tos` 表示你已阅读并同意 [证书订阅协议](https://letsencrypt.org/repository/)。使用自有证书时需要可读、未加密、匹配的完整证书链和密钥，签发机构需受系统信任。将 `sudo proxyctl cert` 纳入原签发工具的成功续期钩子。

| 初次安装参数 | 默认值或用途 |
| --- | --- |
| `--ipv4`、`--ipv6` | 从域名解析 IPv4，探测默认接口上的全局 IPv6。IPv6 出站不可用时可显式传入 `--ipv6 ''` |
| `--interface` | 默认 IPv4 出口网卡。两种 IP 需共用此出口，才能完整统计网卡总量 |
| `--ssh-port` | 追加要保留的 SSH 端口，可重复传入。程序也会探测 sshd 和当前 SSH 连接 |
| `--label` | 节点标签，默认为 Gateway |
| `--lanes`、`--lane-mbps` | 完整版默认按资源分配 2 至 10 条通道。后者用于 Mihomo 完整版的 `Transfer mode → Parallel` 和原生 sing-box 的 `Fast transfer`，每条默认声明 153 Mbps。自适应模式不设此目标 |
| `--cap-gb`、`--wire-gb` | 每月共享客户端上限 800 GB，公网接口保护值 1,800 GB。均按十进制计量 |

安装完成后用 `sudo proxyctl check` 检查。仅需重建已安装版本的订阅时可用 `sudo proxyctl refresh`。此命令不会下载新版本，检测到活动 TCP 连接或者基础配置变化会中止。新版本在原机运行 `sudo bash install.sh` 即可就地更新。更新沿用现有设置和凭据，保留本月账本，期间服务会短暂重连。不要删除计量文件来修改限额。需要改变当月上限时先阅读[安全说明](SECURITY.md)。

若常有后台 TCP 连接，管理员可选择 `sudo proxyctl refresh --drain`。程序在写入前和重载前分别连续取样 5 秒，每次要求接口每秒收发合计不超过 64 KiB、TCP 队列合计不超过 32 KiB。超过阈值会退出。重载后的新连接进入新进程，旧进程最多保留 10 分钟。长时间会话仍可能需要重连，请避开通话、交互终端和重要传输。该模式需要管理员明确指定。

## 面板与设备

```bash
sudo proxyctl
```

推荐使用 UTF-8 终端，窗口至少 80 列、24 行。面板默认每秒采样一次，按 Q 退出。直接运行 `sudo proxyctl stats` 可打印单次快照，`sudo proxyctl stats --json` 提供结构化汇总。地址、访问域名、密码和订阅令牌不会出现在该汇总中。

| 按键 | 功能 |
| --- | --- |
| 1 | 查看客户端与网卡用量、速率趋势、连接和资源 |
| 2、↑、↓ | 选择设备别名，查看 Hysteria 2 与 AnyTLS 的当前应用连接 |
| 设备页的 A、L、X | 创建设备、查看所选订阅、撤销设备。主身份为 owner |
| 3 | 查看网卡收发、队列丢包、ENA 限制计数和最近一个采样周期的增量、宿主机资源和服务内存 |
| 4 | 查看证书有效期、同步状态、续期程序和安装包分发 |
| 维护页的 T、P | 核验公共服务的 TLS 证书、在空闲时刷新订阅文件 |
| 维护页的 U、F、B | 触发到期检查、重新加载证书、重启两种协议 |
| 维护页的 I、D、G、K | 查看校验安装命令、切换分发、更换安装地址、轮换全部凭据 |
| L、C、R、Q | 查看订阅、检查服务、刷新、退出。变更类操作有二次确认 |

**在线身份按正在转发的独立凭据计算。** 一套凭据在三台设备使用时只显示一个身份。空闲终端可能仍有底层会话，未必有应用连接。最近 60 秒状态只在打开面板时采样。所有设备共享同一个月度总额。

将订阅分给朋友前，建议创建独立身份。每个身份都拥有独立的订阅令牌和两套协议密码。当前实现支持主身份和至多 64 个附加身份，性能取决于实际网络和实例资源。

```bash
sudo proxyctl device add phone
sudo proxyctl device link phone
sudo proxyctl device list
sudo proxyctl device revoke phone
```

## 客户端选择

`sudo proxyctl link` 输出主订阅。优先在客户端使用「远程配置」或「导入订阅」。请勿把链接交给在线转换网站。需要强制选择格式时使用下表中的命令，也可以给 `device link phone` 追加相同的格式参数。

| 客户端或用途 | 获取方式 | 行为 |
| --- | --- | --- |
| Clash Verge Rev、Clash Mi、现代 Mihomo、兼容的 Android 客户端 | `sudo proxyctl link clash` | 规则模式，自动选路，分开处理交互和并发下载 |
| 内存或电量受限的设备 | `sudo proxyctl link lite` | 下载通道降到两条，使用自适应拥塞控制 |
| 优先保护未分类域名的 DNS 查询 | `sudo proxyctl link private` 或 `sudo proxyctl link private-lite` | 分别对应完整或轻量版。未分类域名通过网关解析，部分国内 CDN 可能返回境外地址 |
| 支持 sing-box 1.14 配置的手机或桌面应用 | `sudo proxyctl link singbox` | TUN 配置。启用后会改变设备路由，需要系统授权 |
| Linux 或桌面本地代理 | `sudo proxyctl link mixed` | 仅监听 127.0.0.1 的 7890 端口 |
| 只能导入节点的客户端 | `sudo proxyctl link uri` | Base64 节点集合。应用需自行提供分流与切换策略 |

不同客户端的自动识别能力有差异。默认链接依据 User-Agent 返回 Mihomo、sing-box 或节点集合。旧版 Clash 内核可能缺少所需协议。首次获取地理规则库需要网络。若应用覆盖了模式、DNS、本机端口或订阅更新周期，以客户端当前设置为准。

## 构建与验证

原始代码使用 MIT 许可。sing-box、HAProxy、GeoIP 和 GeoSite 数据等依赖遵循各自的许可证。发布到个人仓库时无需上传任何实际配置。请在空目录输出单文件安装器，避免误覆盖已有发布包。

```bash
python3 -B src/release.py ../edge-proxy-install.sh
python3 -m pip install -r requirements.txt
bash test.sh
sudo bash test.sh --kernel
```

Python 客户端和测试推荐使用 3.12 虚拟环境。内核测试在装有项目服务器依赖的 Ubuntu 主机运行，借助独立网络命名空间验证路由、TLS、计量、错误凭据和多设备并发。测试会创建临时证书，退出即销毁。

[测试报告](docs/validation.md)记录了有效结果、低速样本和未覆盖范围。[网络与缓存](docs/architecture.md)包含可选的 HTTPS 分段下载和后台直连校准用法。项目自有代码采用 [MIT 许可](LICENSE)，第三方软件、规则库和证书服务沿用各自的条款。
