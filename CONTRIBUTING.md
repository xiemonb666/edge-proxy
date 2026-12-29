# 参与开发

欢迎提交可复现的兼容性问题、测试和小范围修改。请使用示例域名与一次性凭据复现。不要在公开 Issue、补丁或截图里包含实际订阅、设备别名清单、私钥、客户端日志、真实部署地址或云账号信息。

## 本地验证

建议在 Ubuntu 24.04 和 Python 3.12 环境中开发。单元测试独立于真实服务器。

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
bash test.sh
```

改动服务端、TLS 或计量逻辑后，在专用测试机上安装依赖并执行 `sudo bash test.sh --kernel`。该测试需要管理员权限、Linux 网络命名空间和项目所用版本的服务程序。请勿直接用生产环境的配置作为测试夹具。

## 提交前检查

1. 说明改动目标、适用范围、如何复现及本地运行了哪些测试。协议与路由变更需考虑 IPv4 单栈和双栈两种情况。
2. 性能数据同时给出文件大小、并行数、计时范围、失败与低速样本。避免从网卡瞬时速率推断应用吞吐量。
3. 新增安装必需文件时同步更新 `src/release.py` 中的 `FILES` 和相关测试。检查单文件安装包不包含机器配置。
4. 安全问题的报告方式请阅读 [SECURITY.md](SECURITY.md)。任何真实凭据都应先撤销，再分析。

## 调度扩展

独立的 [Edge Flow](qos/README.md) 不在基础网关的单文件安装包中。修改扩展后，使用下列命令核对包内文件。内核程序有变更时，先在 Linux 上按扩展文档重建 `flow.o`，核对结果并同步维护 `qos/SHA256SUMS` 中的九个固定条目。

```bash
(cd qos && sha256sum --strict --check SHA256SUMS)
```

在具备 TCX、IFB 和 FQ 的专用测试机上，从仓库根目录执行以下命令。测试子进程会在工作目录加载同目录的模块，因此请先切换到受信任的扩展目录。不要在宿主网络命名空间直接运行实验脚本。

```bash
(cd qos && sudo unshare --net python3 -IBu lab.py)
```

项目代码沿用 [MIT 许可](LICENSE)，其中 `qos/flow.bpf.c` 及其编译产物 `qos/flow.o` 适用 [GPL-2.0-only](qos/COPYING.bpf)。第三方程序和规则库遵循各自的许可。
