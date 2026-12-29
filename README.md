<img src="Design/KCSSH.png" width="96" alt="KCSSH">

# KCSSH

**在 Mac 上配好服务器，在 iPhone 和 iPad 上也能用。** KCSSH 把 SSH 终端、密钥管理和 Mac 上的 SSH Agent 放在一起。换设备时不用重新录入每台主机，也不用把私钥文件发给自己。

KCSSH 以 Max Goedjen 的 [Secretive](https://github.com/maxgoedjen/secretive) 仓库中的提交 [`4a54399`](https://github.com/maxgoedjen/secretive/commit/4a5439939ac42916ed1470f2c5a236a11737004a) 为起点进行独立开发。

[工作原理](docs/How-it-works.md) · [使用指南](docs/Usage.md) · [下载与构建](docs/Build.md) · [常见问题](FAQ.md)

## 解决什么问题
- **明文存放 ssh key 在 .ssh/ 目录，谁都能读取，特别是现在 agent 盛行的年代，很多自动脚本到处运行，本地电脑运行的命令不在完全可控 ，通过 agent 把关每个ssh 登录/签名行为**
- **每次都弹窗，烦都烦死了，最后还是一股脑放行了，通过分应用/key授权周期，减少重复可行客户端请求弹窗**
- **出门后需要用手机排查服务器。** Mac 上整理好的主机、跳板配置、文件夹和常用命令通过 iCloud 钥匙串同步。手机可以直接发起新连接，使用自己的密钥和代理设置。**
- **不想把工作私钥复制到每台设备。** 需要跨设备使用的软件密钥可以加密同步。只允许 Mac 使用的密钥可以留在 Secure Enclave，手机用另一把已获服务器授权的密钥。**
- **SSH 或 Git 突然要求签名，不清楚是谁在请求。** Mac 上可以查看发起应用、调用链、密钥和目标，分别为 SSH 登录和 Git 签名设置规则。可信请求可以限时批准，之后随时撤销。**

[了解同步、选钥和签名授权如何配合 →](docs/How-it-works.md)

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
