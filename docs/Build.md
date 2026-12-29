# 构建与签名

[项目首页](../README.md) · [使用指南](Usage.md) · [归档与导出](#归档与导出) · [本地开发验证](KCSSHAgent-Verification.md)

## 下载未签名包

登录 GitHub，打开 [Unsigned packages](https://github.com/enefry/KCSSH/actions/workflows/release.yml)，选择对应提交的一次成功运行，在 **Artifacts** 下载所需文件。运行摘要列出两个文件的 SHA-256，可用 `shasum -a 256 文件名` 核对。

| 文件 | 内容 |
| --- | --- |
| `KCSSH-macOS-unsigned.zip` | Apple Silicon 版 KCSSH.app，包含四个 XPC 服务 |
| `KCSSH-iOS-unsigned.ipa` | 真机版 `Payload/KCSSHiOS.app`，适用于 iPhone 和 iPad |

**这两个包需要自行签名。** 构建使用示例 Bundle ID，不附带开发者证书或描述文件。要使用 iCloud 钥匙串共享，建议从源码构建，并用同一开发团队和基础 Bundle ID 为两端签名。仅给主程序补签无法保证内嵌框架、XPC 服务和钥匙串访问组配置正确。

[打包流程](../.github/workflows/release.yml)无需配置 Apple 签名凭据。

- **提交到 `main`** 时自动打包。只修改 README 或其他 `.md` 文件时，跳过打包和测试。文档与代码一起修改时照常运行。
- **推送标签** 时打包并创建 Release 草稿，附上两个包和校验文件。
- **每天 UTC 08:00**，[定时检查](../.github/workflows/schedule.yml)会对比 `main` 当前版本和上次成功打包的版本。源码、构建脚本、依赖配置或构建工具有变化时才打包。没有变化或只改了文档时，跳过打包。首次打包或找不到上次成功的提交时，照常打包。
- **手动打包** 时，在 **Unsigned packages** 中选择 **Run workflow**，可以强制重新打包。在 **Check scheduled packages** 中手动运行只会查看比较结果。

## 从源码构建

在 Apple Silicon Mac 上准备 Xcode、Go 1.27.4 或兼容版本、XcodeGen 和 GNU rsync。已有构建记录使用 Xcode 27.1 和 XcodeGen 2.46.0。在仓库根目录执行以下命令。

```bash
brew install xcodegen rsync       # 已安装可跳过
export PATH="$(brew --prefix rsync)/bin:$PATH"
./Scripts/generate_project.sh     # 构建 TailscaleKit 并生成 Xcode 工程
```

工程配置维护在 [Sources/project.yml](../Sources/project.yml)。修改配置或增删工程源文件后重新生成，直接编辑工程和共享 Scheme 的改动会被覆盖。若直接打开仓库中的 [KCSSH.xcodeproj](../Sources/KCSSH.xcodeproj)，首次运行前请先执行 `./Scripts/build_tailscale.sh` 准备[内置 SDK](SSH-Terminal.md#内置-sdk-构建与测试)。

在 Git 忽略的 `Sources/Config/OpenSource.xcconfig` 中配置自己的签名团队和基础标识。将下面两项替换为实际值。更换团队或标识可能导致已有钥匙串记录不可见，详见[本地签名配置](KCSSHAgent-Verification.md#第一次运行)。

```xcconfig
SECRETIVE_DEVELOPMENT_TEAM_OSS = YOUR_TEAM_ID
SECRETIVE_BASE_BUNDLE_ID_OSS = com.example.kcssh
```

可选填 `KCSSH_REPOSITORY = owner/repo`，用于 Mac 的帮助菜单和关于窗口。未配置时隐藏仓库链接。GitHub Actions 自动填写运行工作流的仓库名。

| Scheme | 用途 |
| --- | --- |
| `KCSSHMac` | 在 Mac 上运行 KCSSH.app，包含密钥管理、Agent 和终端 |
| `KCSSHiOS` | 在 iPhone 或 iPad 上运行 KCSSH |
| `PackageTests` | 在 Mac 上按 ⌘U 运行共享 Swift 包测试 |
| `SyncCheck` | 在 Mac 和 iPhone 上[隔离验证钥匙串同步](KCSSH-SyncCheck.md)，仅限 Debug |

### 归档与导出

[构建脚本](../Scripts/build.sh) 自动生成工程，默认使用 Apple Development 自动签名，需要本机已配置证书和描述文件。它只在本地打包，不上传或公证。

```bash
./Scripts/build.sh                # 依次归档并导出 macOS 和 iOS
./Scripts/build.sh mac            # 仅构建 Apple Silicon 版
./Scripts/build.sh ios            # 仅构建 iOS 真机版
./Scripts/build.sh mac --archive-only
./Scripts/build.sh all --unsigned # 生成未签名归档、macOS ZIP 和 iOS IPA
```

也可在 Xcode 中选择 `KCSSHMac` 和 `Any Mac`，然后选择 **Product → Archive**。主程序使用 `arm64`，四个 XPC 服务同时包含 `arm64` 和 `arm64e`，保留指针认证支持。

| 平台 | Release 归档与导出文件，位于 `.noindex/artifacts/build/` |
| --- | --- |
| macOS | `mac/KCSSHMac.xcarchive`、`mac/KCSSH.zip`，打包前校验签名、钥匙串访问组和四个 XPC |
| iOS | `ios/KCSSHiOS.xcarchive`、`ios/export/KCSSHiOS.ipa`，开发版仅供描述文件覆盖的设备安装 |

再次构建会更新同一路径的产物。未签名归档及对应的 ZIP 和 IPA 保存在各平台的 `unsigned/` 子目录，与签名产物分开。日志位于 `.noindex/logs/`，缓存复用 `.noindex/DerivedData/`，多个 Git worktree 按目录名隔离。

### macOS 公证、安装与重启

默认使用 Xcode 设置中已登录的开发团队账号。配好 Developer ID Application 签名证书后，直接运行以下命令，无需另存公证密码。

```bash
./Scripts/deploy_mac.sh
```

[部署脚本](../Scripts/deploy_mac.sh) 调用 `build.sh mac --archive-only`，通过 Xcode 的 Developer ID 分发流程提交 Apple 公证。通过后导出附带票据的应用，校验签名、钥匙串访问组和 Gatekeeper，保存 `.noindex/artifacts/build/mac/KCSSH-notarized.zip`。

- Xcode 提交成功后如等待超时或中断，原归档还在时可运行 `./Scripts/deploy_mac.sh --resume` 继续导出并安装，跳过归档和上传。
- 只需本地验证时，执行 `./Scripts/deploy_mac.sh --export-only`，生成同目录的 `KCSSH-DeveloperID.zip`，跳过公证和安装。
- 可选用 `notarytool` 提交。设置 `NOTARY_PROFILE` 指定已有的钥匙串凭据，或同时设置 `NOTARY_KEY_ID` 和 `NOTARY_ISSUER_ID` 使用团队 API Key。脚本按 Key ID 读取 `~/.appstoreconnect/private_keys/AuthKey_<KeyID>.p8`。

**重启会断开正在使用的 SSH 会话和隧道。** 验证通过后，脚本会请求同一 Bundle ID 的旧实例退出，安装到 `/Applications/KCSSH.app` 并检查启动路径。其他路径的旧版 App 会保留。旧实例未退出时取消安装，新版启动失败时尝试恢复原版。公证结果见 `.noindex/logs/KCSSHMac-notary.json`。

### 构建号

`KCSSHMac` 和 `KCSSHiOS` 的 Build 前置动作运行 [编号脚本](../Scripts/update_build_number.sh)。两个平台共用本地 `.noindex/BuildNumber.xcconfig`，按本机日期从 `YYYYMMDD01` 递增到 `YYYYMMDD99`。一次双端构建消耗两个编号，Mac App 和四个 XPC 共用同一编号。失败的构建也可能消耗编号。重新生成工程不会重置编号。直接使用 `-target`、运行 `PackageTests` 或 `SyncCheck` 不触发递增。GitHub Actions 使用工作流运行序号和重试次数组成构建号。
