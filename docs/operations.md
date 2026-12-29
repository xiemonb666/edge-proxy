# 安装、升级与日常维护

[项目首页](../README.md) · [客户端设置](clients.md) · [独立调度组件](../qos/README.md) · [安全与恢复](../SECURITY.md)

## 准备主机

使用独立的 Ubuntu Server 24.04 系统，启用 systemd。安装前确保有 Python 3、iproute2 和可用的管理员终端。机器需要能访问 Ubuntu 软件源、GitHub、Go 下载站，以及自动签发时的 ACME 服务。安装器会校验固定版本的 Go 工具链与 sing-box 安装包，并在临时目录编译 TLS 服务。

1. 准备一台独立服务器和可直接指向它的域名。A 记录填公网 IPv4。如果配置 AAAA，确保地址在这台机器上且公网 IPv6 可用。支持只有 A 记录的服务器。
2. 在云防火墙保留 SSH，放行 TCP 443 和 UDP 443。使用自动证书时还需 TCP 80。对使用的 IPv4 和 IPv6 分别检查。端口 80 供 [Let's Encrypt HTTP-01 验证](https://letsencrypt.org/docs/challenge-types/) 使用。
3. 建议先做云快照并保留控制台入口。安装器管理本机入站策略、内核网络参数、流量表、服务和证书。其他公网入站服务可能被拦截。避免在已有面板、Docker 网关、负载均衡器或共享 Web 主机上运行。
4. 选择下面一种方式，在服务器里执行。向导会询问域名、证书账户邮箱及订阅协议。确认后才会申请证书。域名不需要带 `https://` 或路径。

## 首次安装

建议先用 [v1.8.0 固定版本的一键命令](../README.md#一键安装-v180)安装基础网关。下列安装方式任选一种。可选的 [Edge Flow](../qos/README.md) 支持[独立压缩包](https://github.com/xiemonb666/edge-proxy/releases/download/v1.8.0/edge-flow-1.8.0-linux.zip)或完整仓库的 `qos/` 目录。已经有基础网关时，单独安装扩展无需重装网关。

### 从源码安装

下载 [v1.8.0 完整源码](https://github.com/xiemonb666/edge-proxy/releases/download/v1.8.0/edge-proxy-1.8.0.zip) 并核对 [SHA-256](https://github.com/xiemonb666/edge-proxy/releases/download/v1.8.0/SHA256SUMS)，或克隆 `v1.8.0` 标签。在确认过版本的项目根目录执行。

```bash
sudo bash install.sh
```

也可以显式传入参数。第二条命令用于自行管理证书的场景。两个示例任选其一。

```bash
sudo bash install.sh edge.example.org --email admin@example.org --agree-tos
```

自行管理证书时使用以下命令。

```bash
sudo bash install.sh edge.example.org --cert-chain /path/fullchain.pem --cert-key /path/privkey.pem
```

`--agree-tos` 表示你已阅读并同意 [证书订阅协议](https://letsencrypt.org/repository/)。使用自有证书时需要可读、未加密、匹配的完整证书链和密钥，签发机构需受系统信任。将 `sudo proxyctl cert` 纳入原签发工具的成功续期钩子。

| 初次安装参数 | 默认值或用途 |
| --- | --- |
| `--ipv4`、`--ipv6` | 从域名解析 IPv4，探测默认接口上的全局 IPv6。IPv6 出站不可用时可显式传入 `--ipv6 ''` |
| `--interface` | 默认 IPv4 出口网卡。两种 IP 需共用此出口，才能完整统计网卡总量 |
| `--ssh-port` | 追加要保留的 SSH 端口，可重复传入。程序也会探测 sshd 和当前 SSH 连接 |
| `--label` | 节点标签，默认为 Gateway |
| `--lanes`、`--lane-mbps` | 生成 2 至 10 条通道，默认按资源估算。第二项用于手动 `Parallel` 及原生 sing-box 的 `Fast transfer`，每条默认声明 153 Mbps |
| `--queue-mbps` | 可选的整机出口速率，默认关闭。仅在已测得持续带宽的独立主机上启用 |
| `--pool-lanes`、`--pool-mbps` | 成对设置完整版自动池的会话数和每条目标速率。默认均为零，由传输协议调速 |
| `--cap-gb`、`--wire-gb` | 每月共享客户端额度与整机公网口双向保护值，默认分别为 800 与 1,800 十进制 GB |

初次安装后执行 `sudo proxyctl check`，再按[客户端指南](clients.md)导入远程配置。请勿把实际证书、订阅或导出的配置保存在源码目录。

### 单文件安装

将 [v1.8.0 单文件安装器](https://github.com/xiemonb666/edge-proxy/releases/download/v1.8.0/edge-proxy-install.sh) 传到服务器。在下载目录中校验后运行。源码根目录的 `install.sh` 无法脱离源码独立运行。

```bash
echo '3d100932e7c0302d319812752cbf0f69986f94d52062afd214c9de6c413704e6  edge-proxy-install.sh' | sha256sum --check --strict - && sudo bash edge-proxy-install.sh
```

单文件内含服务端源码。系统包、固定版本的协议内核和证书申请仍需要外网。脚本先校验内嵌压缩包，再解包。外层文件的可信度取决于取得它的渠道。

### 已有网关提供的 curl 命令

自建分发使用原网关已安装的源码。旧网关仍可能分发旧版本，文件校验本身不保证版本号。需要 v1.8.0 时请使用上面的固定版本。

若管理的另一台网关已开启安装器分发，在原网关运行 `sudo proxyctl installer verified`，或在面板按 **4 → I**。将输出的整行命令复制到新主机。它先下载入口脚本并校验 SHA-256，随后以管理员权限运行。直接执行 `sudo proxyctl installer` 也会附带校验。仅在信任 HTTPS 下载入口时考虑使用 `sudo proxyctl installer url` 返回的短命令。

新安装默认关闭自有网关分发。需要该功能时，执行下面两条命令。

```bash
sudo proxyctl installer enable
sudo proxyctl installer verified
```

安装地址与个人订阅彼此独立。分发包由固定的源码清单构建，包含安装器、服务端、面板和模板。接收方的密钥在自己的主机生成。执行 `sudo proxyctl installer rotate` 更换安装地址，或执行 `sudo proxyctl installer disable` 关闭分发。升级和轮换后重新获取命令。分发会占用原机的少量公网流量。

## 升级与刷新

> [!WARNING]
> 基础网关升级会重启转发服务。安排维护窗口并保留控制台和可恢复快照。先记录扩展是否在用。若在用，执行 `sudo edge-flow off`，升级并确认接口与队列仍符合要求后再执行 `sudo edge-flow on`。扩展有独立版本，同版本重复安装会保留启停状态，安装脚本会拒绝覆盖其他版本。

取得受信任的新源码，进入其根目录。更新时省略首次安装参数，运行 `sudo bash install.sh`。核对 `sudo proxyctl check` 和 `sudo proxyctl queue`，然后在每台客户端刷新原远程订阅。保留现有凭据、手动配置与当月账本。自动资源参数可能重新计算。需要改变限额时先阅读[安全说明](../SECURITY.md)。

只想重新生成当前安装版本的订阅时，用 `sudo proxyctl refresh`。它不下载新代码，发现活动 TCP 连接或基础配置变化会中止。

若常有后台 TCP 连接，可在低流量时选择 `sudo proxyctl refresh --drain`。写入前和重载前分别采样 5 秒，要求网卡每秒收发合计不超过 64 KiB，TCP 队列合计不超过 32 KiB。重载后新连接进入新进程，旧进程最多保留 10 分钟。已有会话仍可能重连，请避开通话、交互终端和重要传输。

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

将订阅分给朋友前，建议创建独立身份。每个身份都拥有独立的订阅令牌和两套协议密码。当前实现支持主身份和至多 64 个附加身份，性能取决于实际网络和实例资源。新增和撤销会影响已有连接，建议在维护窗口操作。

```bash
sudo proxyctl device add phone
sudo proxyctl device link phone
sudo proxyctl device list
```

只有在需要撤销时才执行 `sudo proxyctl device revoke phone`。这会使该身份的链接和凭据失效。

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

## 排查慢请求

```bash
sudo proxyctl stats --json
sudo proxyctl perf --sample 30
sudo proxyctl queue
sudo proxyctl pool
```

在空闲和有持续下载时各执行一次，比较队列积压、丢弃、CPU 与 UDP 缓冲错误。单看一次网卡峰值无法判断用户收到了多少文件数据。更多见[诊断指标](architecture.md#负载期间的只读测量)。调度扩展已启用时，还可以对照两次 `sudo edge-flow json` 的累计计数。

## 构建单文件安装器

在完整源代码的根目录运行以下命令。输出路径必须尚不存在。

```bash
python3 -B src/release.py ../edge-proxy-install.sh
```

脚本仅嵌入[源码清单](../src/release.py)指定的基础网关文件。分享前请另行核对安装器摘要与来源。测试与协作流程见[参与开发](../CONTRIBUTING.md)。
