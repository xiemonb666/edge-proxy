# Edge Proxy v1.8.0

**本次正式版加入可选的 Edge Flow 服务端调度器，并整合 v1.4.0 之后的双栈选路、通用分流、队列保护和只读诊断。**

[安装说明](https://github.com/xiemonb666/edge-proxy/blob/v1.8.0/README.md#快速安装) · [English quick start](https://github.com/xiemonb666/edge-proxy/blob/v1.8.0/README.en.md#quick-start) · [更新范围](https://github.com/xiemonb666/edge-proxy/compare/v1.4.0...v1.8.0) · [实测方法](https://github.com/xiemonb666/edge-proxy/blob/v1.8.0/docs/edge-flow-benchmarks.md)

## 下载

| 附件 | 用途 |
| --- | --- |
| [edge-proxy-install.sh](https://github.com/xiemonb666/edge-proxy/releases/download/v1.8.0/edge-proxy-install.sh) | 内嵌基础网关源码的安装向导，支持新装与就地升级 |
| [edge-flow-1.8.0-linux.zip](https://github.com/xiemonb666/edge-proxy/releases/download/v1.8.0/edge-flow-1.8.0-linux.zip) | 另行安装的 Linux 调度器，包含源码、内核对象、校验清单和隔离自检 |
| [edge-proxy-1.8.0.zip](https://github.com/xiemonb666/edge-proxy/releases/download/v1.8.0/edge-proxy-1.8.0.zip) | 完整项目源码，含客户端工具、测试、文档与调度扩展 |
| [CHANGELOG.md](https://github.com/xiemonb666/edge-proxy/releases/download/v1.8.0/CHANGELOG.md) | 本页的离线副本 |
| [SHA256SUMS](https://github.com/xiemonb666/edge-proxy/releases/download/v1.8.0/SHA256SUMS) | 以上四个附件的 SHA-256 摘要 |

## 新装基础网关

使用独立的 Ubuntu Server 24.04 主机。域名 A 记录需指向服务器，IPv6 正常时再配置 AAAA。保留 SSH 和云控制台入口，放行 TCP 与 UDP 443，自动签发和续期另需 TCP 80。安装器会管理本机防火墙并调整网络参数，请先备份。

下列命令固定下载 v1.8.0。校验通过后，向导在当前终端运行。

```bash
(set -eu; f=$(mktemp); trap 'rm -f -- "$f"' EXIT; curl --proto '=https' --proto-redir '=https' -fsSL --retry 3 --connect-timeout 15 --max-time 180 'https://github.com/xiemonb666/edge-proxy/releases/download/v1.8.0/edge-proxy-install.sh' -o "$f"; echo '3d100932e7c0302d319812752cbf0f69986f94d52062afd214c9de6c413704e6  '"$f" | sha256sum --check --strict -; sudo bash "$f")
```

安装后执行 `sudo proxyctl check`，再用 `sudo proxyctl` 打开管理面板。订阅包含访问凭据，请勿分享截图或将其上传到公开服务。

## 这次更新了什么

- **按实际流量调度**。Edge Flow 在网关与网站之间的新建 TCP 443 连接上，根据回包量及时间判断持续下载。发生竞争时，短请求和连续响应先通过。扩展不读取网页内容，不拆分同一 HTTP/2 连接，也未覆盖网站侧 HTTP/3。
- **双栈选路**。Mihomo 双栈日常候选的排名周期从 90 秒缩短为 17 秒。已有连接保持原路径。IPv4 单栈保留 90 秒周期。
- **通用分流**。境内直连综合域名与 IP 规则。日常网页、聊天和普通媒体与专用文件主机分开处理。模型、数据集、归档和发行附件跳转到专用主机后，新连接可自动进入下载池。
- **诊断与恢复**。`sudo proxyctl perf --sample 30` 可查看队列、CPU、UDP 错误与连接活动。遇到积压或无法识别的现有队列时，初始化会保留现场。诊断命令本身不改变流量。
- **文档与验证**。新增中英文首页、面板预览、升级手册、调度器说明与逐轮对照。发布前通过 287 项单元测试、12 个独立身份的 60 次隔离传输，以及扩展网络命名空间自检。

## 从旧版升级

1. 准备快照和维护窗口。基础网关升级会重启转发服务。若已开启 Edge Flow，先执行 `sudo edge-flow off`。
2. 在原主机运行上面的一键命令，不追加首次安装参数。升级保留现有凭据、手动设置和本月账本。`proxyctl refresh` 只更新当前安装版本的配置。
3. 核对 `sudo proxyctl check` 和 `sudo proxyctl queue`，再在客户端刷新原订阅。原来启用调度器的主机确认条件仍满足后，执行 `sudo edge-flow on`。
4. 只需添加调度器的现有网关可以直接使用独立包，无须重装基础网关。已安装相同版本的调度器可直接使用 `sudo edge-flow test` 复核。

## 可选调度器与已知边界

调度器默认不随基础网关开启。需要已实测带宽的项目托管 TBF 与 FQ-CoDel 队列、独立服务账号、TCX、IFB 与 FQ 等支持。请先核对[安装条件与回退方法](https://github.com/xiemonb666/edge-proxy/blob/v1.8.0/qos/README.md)。在兼容主机上使用[带校验的调度器安装命令](https://github.com/xiemonb666/edge-proxy/blob/v1.8.0/README.md#可选的服务端调度)。

独立调度包的 SHA-256 为 `984b31c85c9feb7ded656427fc95423344dd3cdb833c868b82b683b19fe804ea`。下载后也可以在文件所在目录执行校验。

```bash
echo '984b31c85c9feb7ded656427fc95423344dd3cdb833c868b82b683b19fe804ea  edge-flow-1.8.0-linux.zip' | sha256sum --check --strict -
```

同一 WLAN 上的五对六路普通下载中，平均有效吞吐从 625.9 变为 655.6 Mbps。复用连接的图片 P95 从 200.4 降至 127.6 ms，视频分段 P95 从 341.5 降至 197.7 ms。首图 P95 从 331.0 升至 386.6 ms。两对单文件测试中，平均吞吐从 259.1 变为 258.1 Mbps，最后 10% 的耗时均增加。测试使用 Windows 上的 Mi 和 Verge 内核，未覆盖手机实机播放。

## English summary

This release adds optional server-side scheduling, faster dual-stack ranking, general routing for file hosts and read-only queue diagnostics. The standalone gateway installer does not enable Edge Flow. Existing users should schedule a maintenance window, keep a snapshot and refresh profiles after upgrading. See the [pinned installation commands and prerequisites](https://github.com/xiemonb666/edge-proxy/blob/v1.8.0/README.en.md) and [security guidance](https://github.com/xiemonb666/edge-proxy/blob/v1.8.0/SECURITY.md).
