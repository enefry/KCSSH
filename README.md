<img src="Design/KCSSH.png" width="96" alt="KCSSH">

# KCSSH

**让 SSH 和 Git 请求签名，私钥留在 KCSSH。** KCSSH 是 Mac、iPhone 和 iPad 上的 SSH 客户端和密钥管理器。在 Mac 上，你可以决定哪个应用能用哪把密钥、登录哪台服务器、授权多久。出门时，也能用手机连接在 Mac 上配好的服务器。

KCSSH 以 Max Goedjen 的 [Secretive](https://github.com/maxgoedjen/secretive) 仓库中的提交 [`4a54399`](https://github.com/maxgoedjen/secretive/commit/4a5439939ac42916ed1470f2c5a236a11737004a) 为起点进行独立开发。

[工作原理](docs/How-it-works.md) · [使用指南](docs/Usage.md) · [下载与构建](docs/Build.md) · [常见问题](FAQ.md)

## KCSSH 解决什么问题

### 想让 AI 助手执行 Git 命令，又担心它读到私钥？

即使 `~/.ssh/` 下的私钥文件只有你能读，以你身份运行的 AI 编程助手和脚本也可能读到它。若私钥没有口令保护，拿到文件就可能直接使用。

接入 Mac 上的 **KCSSH Agent** 后，OpenSSH 和 Git 只需要用公钥指定密钥。KCSSH 负责签名，调用方只拿到签名结果。

审批时，你可以核对发起应用、调用链、密钥和目标。

> 导入已有密钥后，原文件仍然存在。KCSSH 只能审批发给它的请求，无法阻止程序直接读取原文件。

### 弹窗太多，最后每次都顺手点「允许」？

可以只批准当前请求，也可以按应用、密钥和目标限时授权。比如，允许某个终端在 **15 分钟内**用工作密钥登录 `deploy@build.example.com`。同一终端再次发起符合条件的连接时，无需重复确认。换成 `root`、换一个应用，或改为给 Git 提交签名，都不能沿用这次授权。

无法核实来源的请求不能复用限时授权。你也可以随时从菜单栏撤销授权，在「最近活动」里查看谁用过哪把密钥。

### 临时要用手机排查故障，还得重配服务器、复制私钥？

服务器、跳板配置、文件夹和常用命令可通过 iCloud 钥匙串同步。需要跨设备使用的软件密钥可以加密同步。如果工作密钥必须留在 Mac 的 Secure Enclave 中，手机可以用另一把已获授权的密钥登录同一台服务器。

[了解密钥保管、签名授权与跨设备同步的工作原理 →](docs/How-it-works.md)

## 平台与获取方式

| 平台 | 系统要求 | 主要功能 |
| --- | --- | --- |
| Mac | macOS 15+，Apple Silicon | 多标签终端、菜单栏 Agent、OpenSSH 和 Git 集成、应用授权、本机 SOCKS5 隧道 |
| iPhone、iPad | iOS / iPadOS 18+ | SSH 终端、密钥管理、执行同步命令、Face ID 或 Touch ID 验证 |

[GitHub Actions](https://github.com/enefry/KCSSH/actions/workflows/release.yml) 提供**未签名的 macOS ZIP 和 iOS IPA**。两个包都需要自行签名。要让两端共享钥匙串，请参阅[从源码构建与签名](docs/Build.md#从源码构建)。

## 更多资料

- [首次连接](docs/Usage.md#首次连接) · [接入 OpenSSH 和 Git](docs/Usage.md#在-mac-上配置-openssh-和-git) · [同步与备份](docs/Usage.md#同步与备份)
- [终端与网络](docs/SSH-Terminal.md) · [客户端配置](APP_CONFIG.md) · [安全说明](SECURITY.md)
- [参与开发](CONTRIBUTING.md) · [本地化指南](LOCALIZING.md) · [开发与验证记录](docs/KCSSHAgent-Verification.md) · [设计规划](docs/KCSSHAgent-Plan.md) · [界面设计](Design/DESIGN.md)

感谢 Max Goedjen 和 Secretive 的贡献者。KCSSH 沿用 [MIT 许可证](LICENSE)。
