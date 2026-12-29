# 参与 KCSSH 开发

KCSSH 的 Mac 和 iOS 应用共用密钥库和 SSH 客户端。改动前可先看[功能概览](README.md)、[常见问题](FAQ.md)和[安全说明](SECURITY.md)。参与讨论和评审时请遵守[行为准则](CODE_OF_CONDUCT.md)。

## 反馈问题

在 KCSSH 仓库反馈普通问题时，请写明系统版本、应用版本或提交号、复现步骤、预期行为和实际结果。涉及连接时，请区分内置终端、系统 OpenSSH、Git 和其他客户端，并说明失败发生在目标机还是跳板机。

分享日志前请移除账号、主机名、地址、路径和业务数据。不要附带真实私钥、密码、备份文件、令牌或签名凭据。可能涉及安全漏洞时，请按[私下报告说明](SECURITY.md#报告安全问题)处理。

## 准备工程

1. 在 Apple Silicon Mac 上按[源码构建说明](docs/Build.md#从源码构建)准备 Xcode、Go 和 XcodeGen。运行 `./Scripts/generate_project.sh` 会准备本地 TailscaleKit，并生成 [Xcode 工程](Sources/KCSSH.xcodeproj)。
2. 在本地 `Sources/Config/OpenSource.xcconfig` 设置自己的签名团队和基础 Bundle ID。测试数据请与日常密钥库隔离。进行跨设备同步测试时，两端需使用相同团队和基础标识。
3. 修改工程配置请编辑 [Sources/project.yml](Sources/project.yml)。重新生成后检查工程和共享 Scheme 的差异。应用使用 [Sources/Packages/Package.swift](Sources/Packages/Package.swift)，根目录的 [Package.swift](Package.swift) 只包含部分模块。
4. Mac 应用使用 `KCSSHMac`，iPhone 和 iPad 使用 `KCSSHiOS`。部分源码目录、资源包和配置变量保留历史名称，修改时请核对目标引用与钥匙串访问组。

## 按改动选择验证方式

| 涉及范围 | 建议验证 |
| --- | --- |
| 共享模块 | 在 Xcode 选择 `PackageTests`，在 Mac 上按 ⌘U。命令行步骤见[可复现验证](docs/KCSSHAgent-Verification.md#可复现验证) |
| 密钥、签名或审批 | 覆盖允许、拒绝、取消、到期和撤销。涉及钥匙串、XPC 或系统认证时，按[开发签名验收](docs/KCSSHAgent-Verification.md#本机开发签名验收)检查签名版 |
| 内置终端、代理或跳板 | 使用[回环服务和客户端测试](docs/SSH-Terminal.md#构建与验证)，检查失败路径与取消行为。调整界面时分别检查 Mac 和 iOS |
| iCloud 同步 | 用 [SyncCheck](docs/KCSSH-SyncCheck.md) 的独立访问组测试。单机流程通过后，跨设备结果仍需在两台设备上核对 |
| 文案或翻译 | 按[本地化指南](LOCALIZING.md)检查源文件和实际打包资源 |

命令行构建复用仓库下的 `.noindex/DerivedData`，多 worktree 时按目录名分开。日志和测试产物放在 `.noindex/` 下，不要提交本地签名设置、生成的 SDK 或测试数据。

## 提交变更

- 在变更说明中写清用户能观察到的区别、受影响的平台、实际执行的测试和未覆盖的场景。界面截图使用虚构主机和测试密钥。
- 涉及密钥库或同步记录格式时，说明旧版读取新数据的行为、升级顺序和恢复方法。涉及授权时，说明对已有规则和当前授权的影响。
- 新增或升级依赖时，说明用途、来源、固定版本或提交、许可证及验证结果。涉及内置 Tailscale 时同时检查[构建脚本](Scripts/build_tailscale.sh)和[本地适配](Scripts/Tailscale/)。
- 同步更新相关操作说明、常见问题或本地化资源。历史验收记录保留当时的版本和测试条件。
