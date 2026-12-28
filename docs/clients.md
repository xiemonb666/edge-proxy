# Clash Verge 和 Clash Mi 怎么用

两个客户端可以使用同一类完整 YAML。每台设备使用自己的链接，设备遗失时只需撤销一个身份。全量和轻量版本都能用 Hysteria 2、AnyTLS、IPv4、IPv6 与 ECH。单地址部署只下发可用地址。

## 把订阅导入客户端

在服务器的 SSH 会话里运行 `sudo proxyctl`。按 **2** 进入设备页，按 **A** 添加一个英文别名，选中设备后按 **L**。选择 **2** 获取完整配置，或选择 **3** 获取轻量配置。也可以用下面的命令。

```bash
sudo proxyctl device add phone
sudo proxyctl device link phone lite
sudo proxyctl device link phone clash
sudo proxyctl device link phone private-lite
sudo proxyctl device link phone private
```

| 应用 | 建议操作 | 如何确认 |
| --- | --- | --- |
| Clash Verge Rev | 在订阅页导入远程配置。已有订阅时只刷新对应卡片，保留原链接和其他配置 | 在规则模式查看代理组和规则。订阅内的选择组会显示安装时设置的标签 |
| Clash Mi | 新增远程配置时粘贴完整链接。可先用轻量版，保留配置文件中的代理组和规则 | 查看 `Auto`、`Low latency`、`Download` 和 `Parallel`。仅剩几个单独节点时，检查导入方式和应用覆写设置 |
| 其他近期 Mihomo 内核 | 使用 `clash` 或 `lite` 格式。首次使用需下载规则 | 检查内核对 AnyTLS、Hysteria 2、MRS 和 `ech-opts` 的支持。旧内核可能忽略字段或报错 |

刷新订阅和启动系统 VPN 是两步操作。仅导入不会让所有应用自动使用它。按自己的需要选择代理接入方式，避免同时使用多个 TUN。客户端的全局覆写、DNS、端口与模式可能改变实际效果。

## 选 DNS 策略

| 面板 L 之后 | 完整或轻量 | 未分类域名的解析 |
| --- | --- | --- |
| 2 或 3 | `clash` 或 `lite` | 默认用境内 DoH，优先获得本地 CDN 地址。缺少地址记录、解析失败或得到特定无效地址时才请求网关侧 DoH |
| 7 或 8 | `private` 或 `private-lite` | 从网关请求境外 DoH。适用于不希望把未知名称交给境内解析器的设备 |

两种配置都将局域网名称与少量网络连通性检查交给系统。已分类的境内名称使用境内 DoH。已指定的交互、认证和大文件域名使用网关侧 DoH。单栈网站缺少另一族记录时，默认策略可能额外发出一次备用查询。域名或 CDN 归类错误时，先看连接页的命中规则与解析出的地址。所有模式都保留 TLS 主机名验证。

**Clash Mi 用户**可先核对配置的覆写方式。部分版本默认采用应用内 DNS。若要沿用订阅策略，请在该配置的“覆写方式”里选择“内置-不覆写”，再核对全局 IPv6、规则模式和实际运行配置。不同系统与版本的文字可能不同，变更可能重建 VPN。请在没有重要传输时操作。参见 [Clash Mi 的设置源码](https://github.com/KaringX/clashmi/blob/v1.0.35.3002/lib/app/modules/clash_setting_manager.dart#L282-L305)。

## 下载模式

进入规则模式的 `Download` 策略组。选择只影响之后建立的下载连接，不会替换聊天组或改变国内直连规则。若应用记住了旧选择，请在刷新后核对。

| 选项 | 适用环境 | 行为 |
| --- | --- | --- |
| `Adaptive transfer` | 默认、移动网络或不确定容量的网络 | Mihomo 先使用一条独立的 Hysteria 2 自适应连接，多个范围请求可共享这条连接。UDP 故障时保留 AnyTLS 备选 |
| `Fast transfer` | 已实测有足够余量的快网 | 完整版沿用多通道并行。轻量版采用两条自适应通道。若聊天明显变慢，请切回默认 |
| `DL · Gentle 3 Mbps` | 希望给同时使用的其他应用留空间 | 多个请求共用一个约 3 Mbps 目标的 Hysteria 2 通道。需要 UDP 可用，实际线速含协议和丢包补偿开销 |
| `AnyTLS · Dual` | UDP 不稳定 | 直接使用双栈 TCP 候选 |

原生 sing-box 的 Download 选择组也有自适应、高速、低速及 TCP 选项。自适应和高速组通过 URL 测试在现有路径间选择，不在单个文件内执行 Mihomo 的六通道轮转。仅导入 URI 不包含这些策略组。选择低速通道时，健康检查、其他用途的连接和源站流量另计。

## 更新之后的检查

1. 先看应用采用的运行时配置。v1.2.1 完整双栈配置默认有 13 个节点，轻量版 9 个。多出来的下载节点共用本设备的服务器身份。按默认双栈配置生成时，两者都有 85 条规则，规则集另行更新。
2. 确认四个规则集均有记录。`SitesCN` 与 `IPCN` 分别处理域名和 IP，`SitesPrivate` 处理局域网名称，`SitesWorld` 提供境外域名分类。分类有误时可以检查源数据和实际 DNS 结果。
3. 使用连接页查看实际命中路径。例如国内域名通常命中 `DIRECT`，交互请求走低延迟策略，Hugging Face 模型文件走 `Download`。网站自己的返回码和客户端命中哪条规则是两项独立结果。
4. 若规则全部为空，检查应用是否允许远程规则集、网关的 TCP 443 是否通、时间与证书是否正确。首次拉取要访问 [MetaCubeX 规则仓库](https://github.com/MetaCubeX/meta-rules-dat)。规则源不可用且没有旧缓存时，未识别目标会使用网关，可能增加流量。不要关闭证书验证。
5. 跨网络后，健康检查对新连接生效。正在下载的连接若中断，可用支持断点续传的下载工具。健康检查的 204 响应无法证明任意网站的账号或地区权限。

## App 提示证书不正确

先暂停登录和敏感操作。保持证书校验开启，不导入来源不明的根证书。记下时间、系统与 App 版本、故障域名、协议以及当时命中的规则。仅有根证书名称无法定位失败的服务或确认是否被篡改。核对设备日期与时间、VPN 冲突、HTTPS 检查和受管理配置。对组织管理的设备，请联系管理员。

可在同一设备、同一路径下用浏览器访问 [ChatGPT](https://chatgpt.com/) 和 [Apple App Attest 注册服务](https://register.appattest.apple.com/)，只看能否正常建立 HTTPS。不要跳过任何证书告警。再按[官方网络排错说明](https://help.openai.com/zh-hans-cn/articles/9247338-network-recommendations-for-chatgpt-errors-on-web-and-apps)对比可信的另一网络。服务端运行 `sudo proxyctl tls-check` 或 `sudo proxyctl tls-check --json`，只检查预设公开域名的 TLS 主机名与证书链，不读取用户账号，不替代真实设备检查。不同 CDN 出示不同有效证书属于可能情况。

## 测试边界

验证过 Windows 上 Clash Verge Rev 2.6.0 的 Mihomo v1.19.35 和 [Clash Mi v1.0.35.3002](https://github.com/KaringX/clashmi/releases/tag/v1.0.35.3002) 随包服务内核 1.19.35。测试进程使用独立目录、随机的本机监听端口，关闭 TUN 和系统代理。测试覆盖双栈、模拟 IPv4 单栈、模拟 IPv6 单栈、模拟 UDP 不可用、无缓存规则初始化、完整与轻量配置和错误密钥。手机操作系统、后台省电、不同商店版本、系统 VPN 与特定应用的行为仍需在相应设备上验证。

分享故障信息时只提供版本、规则名、错误类别与已脱敏的计数。隐藏订阅地址、节点密码、原始日志、配置文件和屏幕上的二维码。
