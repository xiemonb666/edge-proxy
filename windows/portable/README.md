# 离线生成 Windows 个人工具包

从可信的完整项目源码生成 8 个可双击的 CMD 和一个中文控制台。构建器不联网，不发现主机，不读取私钥或现有 Clash 配置。请将输出放在源码仓库、网盘和共享目录之外。**输出目录含服务器地址、登录名和主机公钥，不能作为公开发行物。**

## 准备

- 构建使用 Python 3.10 或更新版本及标准库。Windows 上默认调用系统的 64 位 .NET Framework C# 5 编译器，从同版本的 `windows/EdgeConsole.cs` 编译。没有编译器时可加 `--no-console`，保留全部 8 个 CMD。
- 准备已通过独立可信渠道核实的单行 OpenSSH 主机公钥文件，文件名为 `known_hosts`、`known_hosts.txt` 或 `*.known_hosts`。每行依次为 SSH IPv4、`ssh-ed25519` 和 Base64 公钥，用空格分隔。不接受注释、多条记录、主机别名、散列主机名、通配符、端口前缀或 BOM。构建器验证记录格式与目标地址，主机身份仍须本人事先核实。
- SSH 使用 Windows OpenSSH、端口 22 和同一网关的 IPv4 地址。远程管理需要该项目安装的 `proxyctl` 及对应的非交互 sudo 权限。客户端只使用本包的主机公钥文件和指定私钥。不会调用代理自动提供其他身份。
- Python 工具默认使用 `%USERPROFILE%\anaconda3\python.exe`。可用 `--python-dir` 指定包含 python.exe 的本地绝对目录。该参数支持中文、空格和圆括号，拒绝环境变量、命令分隔符及 UNC 路径。请使用已安装所需模块的可信解释器，运行时采用隔离模式。

## 构建

在项目根目录用 PowerShell 执行。以下地址使用文档示例，请换成实际网关的参数。`D:\Private` 需已存在，输出子目录必须尚未创建。

~~~powershell
python -I -B -X utf8 .\windows\portable\build_kit.py --ipv4 192.0.2.123 --user operator --domain edge.example.org --known-hosts 'D:\Private\known_hosts' --output 'D:\Private\个人工具'
~~~

仅 IPv4 的网关省略 `--ipv6`。双栈网关另加 `--ipv6 2001:db8::123`，地址应与订阅一致。域名使用 ASCII，不含协议、路径或端口。工具包模板单独存放时，用 `--project` 指向匹配版本的完整公开项目根目录。

构建器仅复制固定列表中的核心源码，按实际文件字节生成 SHA-256 校验值，检查模板字段、Python 语法和控制台菜单后发布到新目录。初始化失败不会覆盖已有工具包。CMD 以无 BOM 的 UTF-8 和 CRLF 写出。构建不安装软件、不运行生成的入口。

首次使用 SSH 功能前，由本人在工具包的空 `keys` 目录下安全配置 `edge.pem`，并按 Windows OpenSSH 要求限制私钥访问权限。构建器不会读取、生成、查找或复制该私钥。若密钥需交互解锁，当前批处理模式会拒绝登录。不要通过删除保护或更改主机校验绕过此限制。

## 使用与验证

| 入口 | 运行条件 |
| --- | --- |
| 管理面板、查看订阅链接、连接服务器 | Windows OpenSSH、已配置的私钥和匹配的主机公钥 |
| 手机扫码导入 | 同上，另需 Tk 和 OpenCV，二维码在本机生成 |
| ChatGPT 证书检查、公开模型或数据集下载 | 正在运行的 Clash Verge Rev、匹配的规则模式订阅、Tk、PyYAML、psutil、requests |
| 可选智能分流 | PyYAML、默认安装位置的 Clash Verge Rev、包含 ECH 和内置通道池的受支持远程 YAML 订阅、本地规则缓存 |

新版完整订阅在 `Download` 中默认使用 `Adaptive transfer`，可在 `Transfer mode` 中选择 `On demand` 或 `Parallel`。新版轻量订阅固定两条按需通道，不显示模式选择。下载工具只说明订阅的默认设置，实际传输沿用 Verge 当前选择。

智能分流入口兼容 v1.3.0、v1.3.1 的完整内置池布局。它会核对订阅地址指定的轻量或完整版本、DNS 模式、节点和分组，再用随包代码重建本地配置。新版的 `Standby` 仅使用 AnyTLS 身份，`DLPool` 和完整版的 `AutoPool` 仅使用 Hysteria 2 身份。混合版本或身份不一致时，请在 Verge 更新原订阅。

控制台启动时只展示菜单。`EdgeConsole.exe --preview` 和 `EdgeConsole.exe --self-test` 均不执行入口。各 CMD 支持 `--help`。**管理面板、查看订阅、连接服务器和手机扫码的 `--check` 会通过 SSH 连接服务器。** 不要将这些命令用于离线测试。

在安装 PyYAML 的环境中可用以下合成测试。测试仅使用临时目录和示例数据，覆盖 IPv4、双栈、四种 YAML 模式、新旧内置池、备用节点凭据、模板参数和文件摘要。Windows 还会编译控制台并运行离线自检，批处理测试将实际操作替换为固定返回码。

~~~powershell
python -I -B -X utf8 .\windows\portable\test_kit.py
~~~
