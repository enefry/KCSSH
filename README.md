<img src="Design/KCSSH.png" width="96" alt="KCSSH">

# KCSSH

KCSSH 以 Max Goedjen 的 [Secretive](https://github.com/maxgoedjen/secretive) 仓库中的提交 [`4a54399`](https://github.com/maxgoedjen/secretive/commit/4a5439939ac42916ed1470f2c5a236a11737004a) 为起点进行独立开发。

KCSSH 是 Mac、iPhone 和 iPad 上的 SSH 客户端与密钥管理器。你可以在 Mac 上整理服务器和常用命令，在手机上连接同一批主机，也可以让 Mac 上的 OpenSSH 和 Git 通过 KCSSH Agent 请求签名。

| 平台 | 主要功能 |
| --- | --- |
| macOS 15+，仅 Apple Silicon | 多标签终端、密钥管理、菜单栏 SSH Agent、应用授权、命令管理和本机 SOCKS5 隧道 |
| iOS / iPadOS 18+ | SSH 终端、服务器和密钥管理、执行已同步的命令、Face ID 或 Touch ID 验证 |

[首次连接](#首次连接) · [配置 OpenSSH 和 Git](#在-mac-上配置-openssh-和-git) · [同步与备份](#同步与备份) · [常见问题](FAQ.md) · [从源码构建](#从源码构建)

## 首次连接

在 Mac 上，从密钥管理窗口的工具栏或菜单栏打开 **SSH**。在 iPhone 和 iPad 上，打开应用即可看到服务器列表。使用密码登录时，可以直接从第 2 步开始。

1. **准备登录密钥**。Mac 在「iCloud 钥匙串」页面按提示建库，iOS 从服务器列表的盾牌菜单打开「SSH 密钥」。首次建库需设置至少 12 个字符的主密码。若其他设备已建库，请等待同步，避免重复创建。新建或导入密钥后，将公钥添加到服务器上目标账户的 `~/.ssh/authorized_keys`，或交给管理员配置。
2. **添加服务器**。分别填写主机地址、端口和用户名，选择密钥或密码。Mac 只列出已在本机启用的可用密钥。iOS 首次使用同步密钥时，按提示核对指纹并启用。若选择密码登录，留空即可在连接时手动输入。
3. **核对服务器身份**。首次连接时，通过可信渠道向管理员核对服务器主机密钥的 SHA256 指纹。每台设备分别确认。指纹变化时 KCSSH 会停止连接，请核实变更后再重置信任。
4. **完成认证**。Mac 首次使用「应用授权」时，按提示完成本机认证。若服务器还要求验证码等交互验证，请按提示作答。密钥库主密码只用于本机解锁，切勿填入服务器的验证提示。

Mac 关闭管理窗口后，KCSSH.app 仍在菜单栏运行。退出应用会停止 Agent，并断开终端和隧道。需要随登录启动时，在「本机设置 → 管理登录项」中开启。

## 内置终端

同一台服务器可以打开多个独立标签页。Mac 上按 ⌘T 新建标签页，拖出标签可拆成独立窗口。断线后可在原标签页重新连接。iOS 在后台可能中断会话。两端都可从调色板选择[终端配色](docs/SSH-Terminal.md#终端配色)。

| 想做什么 | 操作 |
| --- | --- |
| 整理一批服务器 | 在 Mac 上创建[多级文件夹](docs/SSH-Terminal.md#服务器分组和图标)，拖动排序，设置图标和颜色。iOS 可使用同步后的列表 |
| 在多台主机执行同一条命令 | 在 Mac 的「SSH → 管理命令」中保存非交互命令。两端均可多选服务器或按文件夹执行，确认目标后最多并行运行 4 个任务。若显示「结果未知」，先核对远端状态再重试。[查看执行结果](docs/SSH-Terminal.md#从菜单执行命令) |
| 通过 Tailscale 访问内网 | 每台服务器可选直连、系统 Tailscale 或[内置 Tailscale](docs/SSH-Terminal.md#内置-tailscale)。内置模式无需安装系统 VPN，各设备独立登录，仍需 SSH 认证 |
| 经跳板机或代理连接 | 先保存跳板机，再在目标服务器中选择它，最多支持 [8 跳](docs/SSH-Terminal.md#使用跳板机)。也可设置[上游 SOCKS5](docs/SSH-Terminal.md#通过上游-socks5-连接-ssh)。路径失败时不会自动改为直连 |
| 登录跳板机后再运行 `ssh` | 在跳板机的「SSH Agent 转发」中[选择一把转发密钥](docs/SSH-Terminal.md#在内置终端登录跳板机后再运行-ssh)。默认关闭，仅在本机生效。跳板机可在会话期间请求签名，只批准自己发起的登录 |
| 让 Mac 上的其他应用通过服务器访问网络 | 在「SSH → 隧道」启动[本机 SOCKS5](docs/SSH-Terminal.md#在-mac-提供本机-socks5)。它监听 `127.0.0.1`，本机其他进程也能使用。关闭标签页后隧道仍运行，请在隧道页停止 |

## 在 Mac 上配置 OpenSSH 和 Git

在已启用的密钥详情中展开 **连接与签名**，复制 KCSSH 为这台 Mac 生成的配置。应用不会自动改写 SSH 或 Git 配置。内置终端使用自己的服务器记录，不读取 `~/.ssh/config`。

- **SSH 登录**。把包含 `IdentityAgent`、`IdentityFile` 和 `IdentitiesOnly yes` 的片段粘贴到 `~/.ssh/config` 中对应的 `Host` 段。`IdentityFile` 指向 KCSSH 生成的**公钥文件**，签名由 Agent 完成。用 `ssh -G 主机别名` 检查生效配置。
- **Git 提交签名**。在当前终端执行复制的 `export SSH_AUTH_SOCK=…`，再进入目标仓库执行生成的 `git config --local` 命令。它们会为该仓库启用 SSH 提交签名。其他终端或图形客户端也需要能访问同一个 Agent。
- **按服务器选钥**。在「本机设置 → KCSSH Agent → 关联服务器」中关联登录密钥并确认主机指纹。对支持会话绑定的客户端，Agent 可根据已验证的主机指纹筛选候选密钥。若经常遇到认证次数过多，可先关联所需服务器，再开启「仅提供与服务器匹配的密钥」。[选钥顺序与限制](docs/SSH-Terminal.md#让系统-ssh-自动选择密钥)

### 审批与撤销

关联服务器只决定 Agent 列出哪些密钥。收到签名请求时，请核对来源应用、调用链、密钥和目标。可以仅批准本次，或为可验证的请求选择授权时长。转发、未绑定会话、来源无法核验和证书签名请求不能复用计时授权。

- **应用授权** 支持按应用、密钥、密钥组或具体目标设置每次确认、限时授权、永久授权或拒绝。SSH 登录与签名分别管理，可[批量预览并修改规则](Design/DESIGN.md#在主窗口批量修改授权)。保存规则不会立即授予签名权限。
- **最近活动** 可按应用、密钥或目标检索请求，查看授权复用和拒绝原因。遇到陌生弹窗，可展开[调用链](docs/KCSSHAgent-Verification.md#排查来源不明的-ssh-审批)核对来源。
- **当前授权** 从首次成功交付签名开始计时。重启后可恢复仍有效的授权，解锁不会延长原期限。可从菜单栏单独撤销授权或立即锁定。清空活动记录不会撤销授权。

## 同步与备份

**iCloud 软件密钥**支持新建和导入 ECDSA P-384（默认）、Ed25519 及 RSA 2048 / 3072 / 4096 位密钥。导入支持 OpenSSH 和 PEM 私钥文件。签名时，解密后的软件私钥会短暂进入应用内存。若希望私钥只留在一台 Mac 的 Secure Enclave 中，请从「本机密钥」新建硬件密钥。

> 首次新建、导入或还原 RSA 密钥前，请先升级共享密钥库的所有设备。旧版遇到 RSA 记录后可能无法加载整个密钥库。

跨设备使用时，请登录同一 Apple 账户并开启 iCloud 密码与钥匙串。自签名构建还需保持开发团队和基础 Bundle ID 一致。

| 通过 iCloud 钥匙串同步 | 每台设备单独管理 |
| --- | --- |
| 软件密钥、备注、软件密钥的 Agent 服务器关联 | 密钥启用状态、快速解锁凭据、Secure Enclave 密钥、OpenSSH 用户证书 `*-cert.pub` |
| 服务器、文件夹、命令、默认密钥与默认代理、选择保存的密码 | 主机信任、本机密钥及代理覆盖、转发密钥选择、内置 Tailscale 登录状态 |
| 软件密钥的分组成员关系 | Mac 的应用授权规则、当前授权和最近活动 |

同一台服务器可以在 Mac 上选用本机硬件密钥，在 iPhone 上选用另一把已获服务器允许的软件密钥。编辑服务器时选择「仅限本机」即可覆盖默认设置。使用 OpenSSH 用户证书时，请在每台设备上分别导入匹配的 `*-cert.pub`。[查看密钥与证书说明](docs/SSH-Terminal.md#ssh-密钥与用户证书)

已保存的 SSH 登录密码仅供内置客户端使用，每次连接或重连都需 Face ID 或 Touch ID。生物识别不可用时可选择「手动输入密码」。[了解跨设备登录与快速解锁](docs/SSH-Terminal.md#跨设备使用)

### 换机与恢复

- **批量备份**。在 Mac 的密钥列表或「本机设置」中选择「批量备份或还原 iCloud 密钥」，iOS 点服务器列表的云锁图标。可将所选软件私钥和备注保存为 AES-256-GCM 加密的 `.kcsshkeys` 文件，存放在本地或 iCloud Drive。文件不含服务器、登录密码、分组或授权。改密后仍需使用**导出时的主密码**还原。
- **单把备份**。在 Mac 的密钥详情中选择「更多操作 → 创建加密备份」。`.kcsshbackup` 使用独立密码，可在「本机设置 → 加密备份 → 验证或恢复」中离线核对指纹。
- **还原后**，新记录默认停用，需在使用设备上重新启用。Secure Enclave 密钥无法导出或迁移，请在停用旧 Mac 前为新设备配置可用的登录方式。[备份与还原步骤](docs/KCSSHAgent-Verification.md#批量备份或还原-icloud-密钥)

## 从源码构建

在 Apple Silicon Mac 上准备 Xcode、Go 1.27.4 或兼容版本及 XcodeGen。已有构建记录使用 Xcode 27.1 和 XcodeGen 2.46.0。在仓库根目录执行以下命令。

```bash
brew install xcodegen             # 已安装可跳过
./Scripts/generate_project.sh     # 构建 TailscaleKit 并生成 Xcode 工程
```

工程配置维护在 [Sources/project.yml](Sources/project.yml)。修改配置或增删工程源文件后重新生成，直接编辑工程和共享 Scheme 的改动会被覆盖。若直接打开仓库中的 [KCSSH.xcodeproj](Sources/KCSSH.xcodeproj)，首次运行前请先执行 `./Scripts/build_tailscale.sh` 准备[内置 SDK](docs/SSH-Terminal.md#内置-sdk-构建与测试)。

在 Git 忽略的 `Sources/Config/OpenSource.xcconfig` 中配置自己的签名团队和基础标识。将下面两项替换为实际值。更换团队或标识可能导致已有钥匙串记录不可见，详见[本地签名配置](docs/KCSSHAgent-Verification.md#第一次运行)。

```xcconfig
SECRETIVE_DEVELOPMENT_TEAM_OSS = YOUR_TEAM_ID
SECRETIVE_BASE_BUNDLE_ID_OSS = com.example.kcssh
```

可选填 `KCSSH_REPOSITORY = owner/repo`，用于 Mac 的帮助菜单和关于窗口。未配置时隐藏仓库链接。GitHub Actions 签名工作流自动使用当前仓库名，需在原有签名凭据之外配置 `KCSSH_TEAM_ID` 和 `KCSSH_BASE_BUNDLE_ID` 两个仓库 Secret，分别对应上面的团队和基础标识。

| Scheme | 用途 |
| --- | --- |
| `KCSSHMac` | 在 Mac 上运行 KCSSH.app，包含密钥管理、Agent 和终端 |
| `KCSSHiOS` | 在 iPhone 或 iPad 上运行 KCSSH |
| `PackageTests` | 在 Mac 上按 ⌘U 运行共享 Swift 包测试 |
| `SyncCheck` | 在 Mac 和 iPhone 上[隔离验证钥匙串同步](docs/KCSSH-SyncCheck.md)，仅限 Debug |

### 归档与导出

[构建脚本](Scripts/build.sh) 自动生成工程，默认使用 Apple Development 自动签名，需要本机已配置证书和描述文件。它只在本地打包，不上传或公证。

```bash
./Scripts/build.sh                # 依次归档并导出 macOS 和 iOS
./Scripts/build.sh mac            # 仅构建 Apple Silicon 版
./Scripts/build.sh ios            # 仅构建 iOS 真机版
./Scripts/build.sh mac --archive-only
./Scripts/build.sh all --unsigned # 仅生成未签名归档
```

也可在 Xcode 中选择 `KCSSHMac` 和 `Any Mac`，然后选择 **Product → Archive**。主程序使用 `arm64`，四个 XPC 服务同时包含 `arm64` 和 `arm64e`，保留指针认证支持。

| 平台 | Release 归档与导出文件，位于 `.noindex/artifacts/build/` |
| --- | --- |
| macOS | `mac/KCSSHMac.xcarchive`、`mac/KCSSH.zip`，打包前校验签名、钥匙串访问组和四个 XPC |
| iOS | `ios/KCSSHiOS.xcarchive`、`ios/export/KCSSHiOS.ipa`，开发版仅供描述文件覆盖的设备安装 |

再次构建会更新同一路径的产物。未签名归档保存在各平台的 `unsigned/` 子目录。日志位于 `.noindex/logs/`，缓存复用 `.noindex/DerivedData/`，多个 Git worktree 按目录名隔离。

### macOS 公证、安装与重启

默认使用 Xcode 设置中已登录的开发团队账号。配好 Developer ID Application 签名证书后，直接运行以下命令，无需另存公证密码。

```bash
./Scripts/deploy_mac.sh
```

[部署脚本](Scripts/deploy_mac.sh) 调用 `build.sh mac --archive-only`，通过 Xcode 的 Developer ID 分发流程提交 Apple 公证。通过后导出附带票据的应用，校验签名、钥匙串访问组和 Gatekeeper，保存 `.noindex/artifacts/build/mac/KCSSH-notarized.zip`。

- Xcode 提交成功后如等待超时或中断，原归档还在时可运行 `./Scripts/deploy_mac.sh --resume` 继续导出并安装，跳过归档和上传。
- 只需本地验证时，执行 `./Scripts/deploy_mac.sh --export-only`，生成同目录的 `KCSSH-DeveloperID.zip`，跳过公证和安装。
- 可选用 `notarytool` 提交。设置 `NOTARY_PROFILE` 指定已有的钥匙串凭据，或同时设置 `NOTARY_KEY_ID` 和 `NOTARY_ISSUER_ID` 使用团队 API Key。脚本按 Key ID 读取 `~/.appstoreconnect/private_keys/AuthKey_<KeyID>.p8`。

**重启会断开正在使用的 SSH 会话和隧道。** 验证通过后，脚本会请求同一 Bundle ID 的旧实例退出，安装到 `/Applications/KCSSH.app` 并检查启动路径。其他路径的旧版 App 会保留。旧实例未退出时取消安装，新版启动失败时尝试恢复原版。公证结果见 `.noindex/logs/KCSSHMac-notary.json`。

### 构建号

`KCSSHMac` 和 `KCSSHiOS` 的 Build 前置动作运行 [编号脚本](Scripts/update_build_number.sh)。两个平台共用本地 `.noindex/BuildNumber.xcconfig`，按本机日期从 `YYYYMMDD01` 递增到 `YYYYMMDD99`。一次双端构建消耗两个编号，Mac App 和四个 XPC 共用同一编号。失败的构建也可能消耗编号。重新生成工程不会重置编号。直接使用 `-target`、运行 `PackageTests` 或 `SyncCheck` 不触发递增。GitHub Actions 归档沿用工作流提供的版本和构建号。

## 更多资料

[客户端配置](APP_CONFIG.md) · [安全说明](SECURITY.md) · [参与开发](CONTRIBUTING.md) · [本地化指南](LOCALIZING.md)

[终端使用与测试](docs/SSH-Terminal.md) · [窗口与快捷键](Design/DESIGN.md) · [早期交互原型](Design/Workspace.html) · [开发与验证记录](docs/KCSSHAgent-Verification.md) · [设计规划](docs/KCSSHAgent-Plan.md)

KCSSH 基于 Max Goedjen 的 [Secretive](https://github.com/maxgoedjen/secretive) 开发，沿用 [MIT 许可证](LICENSE)。感谢上游项目及其贡献者。
