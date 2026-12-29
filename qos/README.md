# Edge Flow 1.8.0

Edge Proxy 的可选服务端调度组件。它根据独立网站连接的流量安排回包。Clash Mi、Verge 等客户端沿用原订阅。服务不开放端口，不读取网站内容，不向日志或状态文件写入网址或用户地址，也不需要安装根证书。

## 管理已经安装的节点

登录服务器后运行下列命令。状态默认为本次启动以来的计数，约每两秒更新。只有状态检查和测试命令适合在日常排查时运行。

| 命令 | 作用 |
| --- | --- |
| `sudo edge-flow` | 显示分类流量、实际触发次数、计划等待和丢弃 |
| `sudo edge-flow json` | 输出聚合计数。适合计算前后两个时刻的增量 |
| `sudo edge-flow test` | 在独立网络命名空间测试，不接管线上流量 |
| `sudo edge-flow off` | 停止调度并取消开机自启 |
| `sudo edge-flow on` | 检查网关、启用调度、通过健康检查后启用开机启动 |
| `sudo edge-flow uninstall` | 校验后只移除本组件。保留网关、订阅、证书和计量 |
| `sudo journalctl -u edge-flow -n 40 --no-pager` | 查看服务内的启动和故障信息 |

计费与限额仍由原有 `proxyctl` 与 edge-meter 管理。分类字节只统计符合条件的回包，包含报头和重传，不能用来推算账单。

## 在另一台已有 Edge Proxy 的服务器上安装

已测试 Ubuntu 24.04、Linux 7.0 AWS x86-64、systemd 255、libbpf 1.3、iproute2、bpftool、nftables、Python 3.12。需要小端 Linux、内核 TCX 支持、IFB、sch_fq、CONFIG_NET_CLS_ACT=y、内核配置文件、iproute2 的 FQ 参数支持，及允许加载 eBPF 和创建网络命名空间的权限。网关须使用独立的 sing-box 用户、单个默认 IPv4 出口，以及原项目管理的 TBF 与 FQ-CoDel。安装器碰到外来 tc、XDP、netdev 过滤器、流表或不识别的网络配置会停止。现有不同网络策略需要另行评估，不能删去安全规则来满足检查。

基础网关默认不配置固定速率。先用 `sudo proxyctl queue` 查看当前队列。扩展要求由项目管理的 TBF 14: 和 FQ-CoDel 15:，速率为 50 至 2000 Mbps 的整数。只有掌握持续带宽实测值时，才考虑按[队列设置](https://github.com/xiemonb666/edge-proxy/blob/v1.8.0/docs/architecture.md#在测过带宽的独立主机上调速)调整。未满足条件时可以继续使用基础网关。

确认文件来自可信来源。在完整仓库里进入 `qos/`，使用独立扩展压缩包时进入解压后的扩展目录。下面的命令用于首次安装，预检会检查宿主机并在独立网络命名空间运行自检。预检不通过时保留现有设置。已装扩展的机器使用 `sudo edge-flow test`。

```sh
(
  set -e
  sha256sum --strict --check SHA256SUMS
  sudo python3 -IB manage.py check
  sudo sh ./install.sh
  sudo edge-flow
)
```

脚本只新增 /opt/edge-flow、/etc/systemd/system/edge-flow.service 及 /usr/local/sbin/edge-flow。运行目录为 /run/edge-flow。加载新单元定义不会重启网关。当前版本已安装时保留其启停状态，遇到不同版本拒绝覆盖。不要为本次更新重跑整套网关安装。升级或卸载基础网关、变更网口或新增 ingress 网络策略之前，先停用本组件。适配完成后再开启。

## 按流量自动让行

1. TCX 出口只登记指定服务账号主动建立、目标端口 443、本地端口大于等于 1024 的 TCP 连接。入口核对正反向地址、端口、协议和地址族。管理 SSH、已建立而未登记的连接、国内直连及客户端到网关的外层连接不参与。线上没有启用试验性 UDP 分类。
2. 分类在内存完成。最多保留 16,384 个五元组，采用 LRU 回收。新一轮响应的约 128 KiB 以内视为轻量，之后视为连续响应。两类都直接通过。非大流上，间隔至少 5 毫秒的新请求可重置累计量，TCP 纯确认不触发重置。
3. 同一轮响应累计达到 4 MiB 且至少 80 毫秒，或累计达到 8 MiB，才转为持续下载。以收到的包为单位判断。空闲超过 350 毫秒，下次响应重新从轻量开始。
4. 只有过去 20 毫秒内有另一条连接送来轻量或连续响应，持续下载才需要让行。未遇到竞争的大下载保持直接通过。已触发的连接留在同一 FQ 队列到空闲，竞争消失后清完已有的短暂等待并立即放行。完整下载能利用闲置容量。
5. 调度只为选中的数据设置内核发送时间，经独立 IFB 与 FQ 回注原网口。入口数据仍经过常规 IP 层防火墙。参考速率取原项目出口的 98% 向下取整至 5 Mbps 的倍数。单批计划等待最多 800 微秒。网络、实际排队、端到端 RTT 和应用响应时间均可能超过此值。
6. 单个 HTTP/2 连接内的不同请求仍会共享同一分类。已经建立的加密隧道不会被拆开或自动迁移。新连接选择哪个代理节点、是否使用下载池及国内直连仍由客户端规则决定。调度器也无法缩短转写模型自身的处理时间。

## 怎样确认是真实调度

相隔一段时间执行两次 `sudo edge-flow json`，对照这些累计数字。重启后要重新取起点。

| 字段 | 含义 |
| --- | --- |
| new_tcp / bulk | 观察到的新建 TCP 及进入持续下载类别的次数 |
| unopposed | 识别为大流、尚未参与竞争而直通的字节 |
| protected_flows | 大流遇到另一条前台连接，开始进入独立队列的次数 |
| grant_light / grant_stream | 轻量或连续响应触发优先安排时的大流批次 |
| timed / time_ns | 被安排到未来放行的批次及计划等待总纳秒数 |
| fq_wait | 内核 FQ 实际执行等待的计数。因合包、定时器及调度时机，会与 timed 不同 |
| qdrops / rx_dropped / tx_dropped / failed | 调度队列丢弃、虚拟接口丢弃及请求时间戳失败 |
| queue_bytes | 采样时刻独立队列的积压字节 |

抓取失败、流量太短、已存在的连接或没有竞争时可能观察不到调度。请同时看实际请求的耗时和下载有效吞吐。统计值大小本身不代表体验好坏。

## 安全与恢复

启动前用短时独立检查读取全机 BPF 清单。常驻进程没有 CAP_SYS_ADMIN，核对两个 TCX 挂点的程序编号、接口和队列，并定期检查网关设置和防火墙。没有固定挂载的 BPF 对象。程序正常退出时会停止接纳新流，尝试排空并解绑。控制进程异常退出时，内核释放链接。若进程卡住，约 2.5 秒续租到期后不再安排新包。超时或故障恢复时仍可能有少量在途包乱序。持续检测到异常、虚拟接口丢弃或配置冲突时服务会退出并保留原网关路径。先定位原因，再用 `sudo edge-flow on` 恢复。

如果异常退出留下同名虚拟设备，避免手工删除来历不明的网卡。服务启动时只在无其他挂载、设备归属标记与队列一致的情况下尝试恢复。基础服务升级、更换内核或修改主网卡配置后应重新执行自检。

## 复核源码和重建

包内 `flow.o` 由同目录的 `flow.bpf.c` 在 clang-18 编译。重建需要 clang 的 BPF 后端、libbpf-dev、linux-libc-dev 及对应架构头文件。请在解压的副本中运行，下列步骤不会改动线上服务。

```sh
BPF_CC=clang-18 sh build.sh
sha256sum flow.o
sudo unshare --net python3 -IBu lab.py
```

不同编译器或头文件可能改变二进制摘要。自建发行包应复核差异后更新自己的 SHA256SUMS，避免把旧清单当作新产物的证明。Python 和管理脚本沿用项目 MIT 许可，独立内核程序采用 GPL-2.0-only，见 COPYING.bpf。

技术参考包括 [Linux IFB 回注实现](https://github.com/torvalds/linux/blob/v7.0/drivers/net/ifb.c)、[FQ 调度器](https://github.com/torvalds/linux/blob/v7.0/net/sched/sch_fq.c)、[BPF 发送时间](https://docs.ebpf.io/linux/helper-function/bpf_skb_set_tstamp/) 和 [BPF 对象枚举权限](https://github.com/torvalds/linux/blob/v7.0/kernel/bpf/syscall.c#L4488-L4505)。
