# 验证方法与适用范围

这里区分交付包能直接复测的功能和依赖网络条件的观测。未附带真实订阅、账户、部署位置、原始流量日志或云主机密钥。

## 单元测试与打包

在源码根目录执行下列命令。建议先启用 Python 3.12 虚拟环境。

```bash
python -m pip install -r requirements.txt
python -B -m unittest discover -s tests -v
python -B src/release.py ../edge-proxy-install.sh
bash ../edge-proxy-install.sh --help
```

单元测试覆盖配置验证、IPv4 与双栈配置、设备隔离、客户端 TLS 校验、计量汇总、下载中断和校验错误、缓存及回退路径。构建器只纳入明确列出的安装需要文件。不同 Python 或压缩库可能产生不同压缩字节，核对内容时也可解出内嵌 tar 逐文件比较。避免覆盖已有安装包。

## Linux 集成测试

在安装所需程序的专用 Ubuntu 24.04 测试服务器上执行。需要 root、systemd、网络命名空间、nftables、iproute2、HAProxy、sing-box 和 OpenSSL。使用项目安装器准备依赖时，会实际改变该服务器的网络和服务配置。

```bash
sudo bash test.sh --kernel
```

测试建立临时网络命名空间、生成一次性证书及独立凭据，不需要真实用户订阅。重点检查下列行为。

- 计量额度字节边界、状态恢复、跨月重置、双队列配置、独立接口保护值。
- HTTP 主页、未知路径、主机名、订阅格式、缓存控制和用量响应头。
- 12 个设备身份、五种订阅表示方式、错误认证及 60 条同时传输的内容校验。

网络命名空间不会模拟公有云的安全组、运营商网络或全部应用。公开版使用独立的 UTC 示例页，测试不要求访问维护者的任何服务器。

## 参考观测

同一转发实现曾在一台双核 Ubuntu 24.04 网关与 Windows 家庭无线网络之间测试。下表为单一环境的历史观测。它们不构成服务指标或其他主机的性能保证。不同观测采用不同目标，不能直接比较网络延迟。

| 试验 | 条件 | 观测 |
| --- | --- | --- |
| Hugging Face 公开模型约 1.42 GB | 6 路并行，3 次全文件校验 | 传输中位数约 604 Mbps，含校验约 577 Mbps |
| 公开模型约 438 MB | 6 路并行，3 次 | 中位数约 563 Mbps，范围约 440 至 579 Mbps。早期参数对照曾低至约 93 Mbps |
| 多身份并发 | 12 个独立进程，每进程同时发起 5 个请求，共 6 轮 | 360 次请求成功。自动选择组对受控响应源的每轮首字节中位数约 106 至 108 毫秒。四线混用时个别样本超过 1 秒 |
| 国内直连 | 两种客户端，3 个公开站点，5 种正常或 DNS 失效条件 | 合计 75 个请求完成，未验证任何登录地区权限 |

未在 12 台真实移动设备、每款客户端或 ARM 实机上复现整组结果。公开首版不附带公网服务基准任务，避免自动触发大额流量。

## 复测下载

准备已启用的本机代理端口。下面的完整下载会消耗真实流量，目标文件必须尚不存在。

```bash
python client/fetch.py https://huggingface.co/sentence-transformers/all-roberta-large-v1/resolve/main/model.safetensors roberta-run1.safetensors --proxy http://127.0.0.1:7890 --jobs 6 --part-mib 80 --detail
```

控制目标文件修订、网络、时间段和连接数。报告传输总字节、传输时间、含校验时间、是否重试、校验结果及所有慢样本。不同参数交替运行，每轮使用新目标，避免命中之前的断点文件。对重要文件使用独立可信渠道的 SHA-256。参考[下载与缓存设计](architecture.md)。

## 证书和运行状态

```bash
sudo proxyctl check
sudo proxyctl certificate
sudo proxyctl traffic
sudo proxyctl stats --json
```

新机器需额外验证公网 DNS、入站端口、证书链及自动续期。使用 Certbot 的主机可单独执行 `sudo certbot renew --dry-run`，这会联系外部 ACME 测试服务。检查应用和截图时隐藏所有真实标识。
