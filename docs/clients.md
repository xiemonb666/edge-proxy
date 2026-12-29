# Clash Verge 和 Clash Mi 使用指南

已有远程订阅的设备可直接[更新原配置](#更新已有订阅)。初次使用时，电脑可选完整版，iPad 和手机可先试轻量版。两者都包含规则、Hysteria 2、AnyTLS 和自动回退。网关有双栈地址时，两种配置都支持 IPv4 和 IPv6。

## 取得设备订阅

在服务器的 SSH 会话中运行 `sudo proxyctl`，按 **2** 进入设备页。已有设备用方向键选中，按 **L** 查看链接。新增设备按 **A**，输入小写英文别名并确认。新增会重载服务，活动连接可能需要重连。每台设备使用独立身份，遗失时可以单独撤销。各身份共享网关流量额度。

| 按 L 后选择 | 订阅格式 | 下载池 | 未分类域名需要解析时 |
| --- | --- | --- | --- |
| 2 | `clash` | 完整 | 先用境内加密 DNS |
| 3 | `lite` | 轻量 | 先用境内加密 DNS |
| 7 | `private` | 完整 | 经网关使用境外加密 DNS |
| 8 | `private-lite` | 轻量 | 经网关使用境外加密 DNS |

也可以使用命令。下面的第一行只在新增设备时执行，后两行可按需选择。链接包含访问凭据，请勿分享终端截图、二维码或完整配置。

```bash
sudo proxyctl device add tablet
sudo proxyctl device link tablet lite
sudo proxyctl device link tablet private-lite
```

在 Clash Verge Rev 的订阅页或 Clash Mi 的配置页新增远程配置，粘贴完整链接，选择该配置并使用**规则模式**。单独导入 URI 节点会缺少订阅中的代理组、DNS 和分流规则。导入成功后还要按需开启系统代理或 VPN，避免同时启用多个 TUN。

## 更新已有订阅

**Clash Verge Rev** 在订阅页刷新对应卡片并选中它。保留其他配置和原链接。客户端可能记住手动选择，更新后请按下方的[下载模式](#下载模式)核对。

**iPad 或手机上的 Clash Mi** 可按下面的顺序检查。不同系统和商店版本的菜单名称可能略有变化。更新或调整覆写可能重建 VPN，先等重要传输结束。

1. 进入配置列表，找到当前使用的远程配置，使用该条目的更新或刷新操作。确认更新时间已变化并重新选中这份配置。若原先导入的是本地文件或节点列表，改用上表中的远程订阅。
2. 打开该配置的“覆写方式”。要保留订阅中的 DNS 与分流规则，可选择“内置-不覆写”。部分版本会使用应用内的 DNS 设置。参见 [Clash Mi 的配置处理](https://github.com/KaringX/clashmi/blob/v1.0.35.3002/lib/app/modules/clash_setting_manager.dart#L282-L305)。
3. 单独检查应用的全局 IPv6 设置。网关和当前网络支持 IPv6 时，若要使用双栈，请允许 IPv6，核对运行配置中的顶层 `ipv6` 和 `dns.ipv6`。全局设置仍可能覆盖订阅，单看节点名称无法确认实际地址族。
4. 确认处于规则模式。若修改后仍在使用旧规则，在空闲时断开并重新连接 VPN。核对网关组、下载组和下方四份规则集，再用新连接检查实际出口。在 Wi-Fi 与蜂窝网络之间切换后可再检查一次。

如果管理员已轮换凭据或撤销了旧身份，刷新原链接可能失败。请使用当前设备有效的新链接。服务端更新、客户端刷新和系统 VPN 重新载入是三个独立步骤。

在 v1.4.0 中，`Auto` 和 `Adaptive transfer` 分别检查日常与下载路径，共用两条 AnyTLS 备用线路。`Standby 1` 在双栈网关优先使用 IPv6，可退回 IPv4。`Standby 2` 直接连接内置 IPv4 地址。日常排名组只比较 Hysteria 2，TCP 回退由外层负责。

## 下载模式

**恢复默认设置**时，在网关组选择 `Auto`，在 `Download` 选择 `Adaptive transfer`。完整版还要在 `Transfer mode` 选择 `On demand`。轻量版没有 `Transfer mode`，会直接使用两条自适应通道。

**旧版手选过 `Fast transfer` 的用户**请在刷新后重新核对设置。v1.4.0 的 Mihomo 配置已移除这个选项。要继续使用原来的高速池，在完整版保留 `Download → Adaptive transfer`，再将 `Transfer mode` 改为 `Parallel`。轻量版原本就共用同一下载池，保留默认设置即可。客户端可能丢弃旧选择，请勿假定会自动迁移。引用旧组名的自定义规则也需要改为 `Download`。

| 选择 | 适合的情况 | 新连接如何处理 |
| --- | --- | --- |
| 完整版 `Transfer mode → On demand` | 默认选择，软件及视频内容分发 | 按新连接轮转。管理员可按实测容量配置目标速率，未配置时由协议自适应 |
| 完整版 `Transfer mode → Parallel` | 已确认有充足带宽，且应用会建立多个连接 | 使用安装时设置的每通道目标速率，保留 AnyTLS 回退 |
| 轻量版 `Download → Adaptive transfer` | 手机、平板或希望减少连接数 | 在两条自适应通道间轮转，保留 AnyTLS 回退 |
| `Download → DL · Adaptive` | 希望多个请求共用一条自适应下载通道 | 固定使用独立的 Hysteria 2 会话，需要 UDP 可用 |
| `Download → DL · Gentle 3 Mbps` | 希望减少对其他应用的影响 | 固定使用一条目标约 3 Mbps 的 Hysteria 2 通道，需要 UDP 可用。协议开销、补发和其他流量另计 |
| `Download → AnyTLS · Dual` | UDP 不稳定，想直接使用 TCP | 通过订阅内置的网关地址建立 AnyTLS 连接 |

订阅按域名区分交互、认证与下载。比如 Hugging Face 的推理接口优先走交互组，模型文件域名通常走下载组。网关无法从加密的 HTTPS 请求中预知响应体积，同一域名的小文件也可能进入下载组。

浏览器、系统下载和常规命令行下载均可使用相同规则。多个独立连接可以分到不同通道，HTTP/2 或 HTTP/3 在同一条连接内的请求保持在一起。只有[可选的专用工具](architecture.md#可选的大文件下载)能够核对分段、接管未读区间并验证整个文件。若蜂窝或公共 Wi-Fi 的持续带宽远低于家中实测值，轻量版可避免使用家中校准的下载速率。

原生 sing-box 的 `Download` 仍提供 `Adaptive transfer`、`Fast transfer`、低速和 TCP 选项。前两组按 URL 测试结果选路，没有 Mihomo 的内联轮转池。低速通道使用 IPv4。面板中的 **4** 提供 TUN 配置，**5** 提供本机代理配置。

在 Wi-Fi 与蜂窝网络切换、运营商突然停止传送 UDP 或网关变更时，新的 TCP 备用线路需要时间才能生效。已断开的 HTTP 请求和视频播放可能需要应用重试。支持断点续传的大文件下载器可以减少重复传输。检查时请保留证书校验，切勿为消除告警启用跳过验证。

## 选 DNS 策略

标准版优先使用境内 DNS over HTTPS（DoH）解析未分类名称，有机会取得附近的 CDN 地址。缺少所查地址族、查询失败或命中特定无效地址时，才尝试网关侧 DoH。仅支持一个地址族的网站也可能触发备用查询。

隐私版将未分类名称的解析交给网关侧 DoH，仍会根据得到的境内 IP 直连。因此，隐私版不会让所有流量都经过网关。境内外解析器可能给同一域名返回不同的 CDN 地址，最终出口也可能改变。

四种 YAML 都将本地名称和少量联网检查交给系统，可能使用明文 DNS。指定的交互、认证、下载和已分类境外域名需要客户端解析时走网关侧 DoH，境内名称使用境内 DoH。应用自带的加密 DNS、全局覆写或其他 VPN 可能影响结果。详见[分流与解析顺序](architecture.md#域名和-ip-怎样分流)及[隐私边界](privacy.md)。

## 如何确认新配置已生效

1. **看配置结构。** v1.4.0 双栈 YAML 的顶层有 7 个节点，仅 IPv4 网关有 5 个。两版都有 `Standby` 和 `DLPool` 两个内联提供方，完整版还有 `AutoPool`。有些界面会把池内节点另列。完整版可以看到 `Transfer mode` 和 `On demand`，轻量版没有这两个组。若出现无法识别 `inline`、MRS 或 `ech-opts` 的错误，请核对内核版本和导入方式。
2. **看规则集。** `SitesCN` 与 `IPCN` 处理境内域名和 IP，`SitesPrivate` 处理私有名称，`SitesWorld` 处理境外域名。首次需要经网关 TCP 443 获取 [MetaCubeX 规则](https://github.com/MetaCubeX/meta-rules-dat)。若没有记录，检查规则下载权限、网关可达性、设备时间和证书。没有缓存时，分类可能不完整。
3. **看新连接。** 在连接页核对目标、命中规则和实际线路。境内网站通常命中 `DIRECT`，聊天和认证走网关，已知下载域名走 `Download`。健康检查的 204 响应只说明检查端点当时可达，账号权限和网站响应需要另行判断。
4. **遇到单栈或 UDP 故障。** 标有“优先”的节点允许使用另一个地址族。可先试 `AnyTLS · Dual`。在 IPv4 可用而域名覆写异常时，`AnyTLS · IPv4` 可直接连接订阅中的 IPv4 地址，仍校验证书主机名。手动选择后，记得按需恢复自动组。

## App 提示证书不正确

先暂停登录和敏感操作。保持证书校验开启，不导入来源不明的根证书。记下时间、系统和应用版本、故障域名、协议及命中规则。核对设备日期、VPN 冲突、HTTPS 检查和受管理配置。组织管理的设备请联系管理员。

可在同一设备、同一路径下用浏览器访问 [ChatGPT](https://chatgpt.com/) 和 [Apple App Attest 注册服务](https://register.appattest.apple.com/)，只检查能否建立 HTTPS。不要跳过证书告警。再按[官方网络排错说明](https://help.openai.com/zh-hans-cn/articles/9247338-network-recommendations-for-chatgpt-errors-on-web-and-apps)对比另一可信网络。管理员可在服务端运行 `sudo proxyctl tls-check` 检查预设公开域名的 TLS 主机名和证书链。该结果只覆盖服务器的访问路径，不读取用户账号。不同 CDN 可能出示不同的有效证书。

## 测试边界

项目使用过 Windows 上 Clash Verge Rev 2.6.0 的 Mihomo v1.19.35 和 [Clash Mi v1.0.35.3002](https://github.com/KaringX/clashmi/releases/tag/v1.0.35.3002) 随包服务内核。各版本的实际测试条件见[验证说明](validation.md)。独立内核测试无法覆盖 iPadOS 的 VPN 扩展、后台省电、商店版本和应用覆写。反馈故障时请隐藏订阅地址、节点密码、原始日志、配置和二维码。
