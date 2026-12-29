# KCSSH 本地化指南

直接修改仓库中的字符串资源。请先确认文案属于密钥管理、SSH 终端，还是应用的系统提示。Mac 和 iOS 的内置终端共用同一组翻译。

| 文案范围 | 源文件 |
| --- | --- |
| 密钥、授权、设置、通知和部分共享提示 | [Localizable.xcstrings](Sources/Packages/Resources/Localizable.xcstrings) |
| SSH 服务器、命令、终端、网络和跨平台密钥表单 | [SSHClient/Resources](Sources/Packages/Sources/SSHClient/Resources/) 中各语言的 `Localizable.strings` |
| macOS 系统提示与应用名称 | [Mac InfoPlist.xcstrings](Sources/Secretive/InfoPlist.xcstrings) |
| iOS 与 iPadOS 系统提示及应用名称 | [iOS InfoPlist.xcstrings](Sources/KCSSHiOS/InfoPlist.xcstrings) |

## 修改翻译

- 在 Xcode 的 String Catalog 中以英文为基准修改目标语言。保留现有键名、格式参数、技术常量和不可翻译项。应用显示名称为 `KCSSH`，iOS 的 `CFBundleName` 为 `KCSSHiOS`。
- 修改 SSH 客户端时，以 [en.lproj](Sources/Packages/Sources/SSHClient/Resources/en.lproj/Localizable.strings) 为准，所有语言的键集合都要一致。保留占位符和百分号。新增键时同时补齐各语言文件。
- 注意区分密钥库主密码、私钥文件口令和 SSH 登录密码，也要区分用户公钥指纹与服务器主机指纹。涉及删除、授权、同步的提示要说清影响范围。
- 添加语言时，同时核对 [project.yml](Sources/project.yml) 的 `knownRegions`、[校验脚本](Scripts/verify_localizations.py)中的语言集合和应用语言选择器。

校验脚本要求 `en`、`de`、`es`、`fr`、`it`、`ja`、`ko`、`pt-BR`、`ru`、`zh-Hans`、`zh-Hant` 完整翻译。`ca`、`el`、`fi`、`pl` 允许部分翻译，目录中的未翻译项可保留英文原文和 `new` 状态。

## 验证

在仓库根目录检查源文件，无需构建应用。

```sh
python3 -I Scripts/verify_localizations.py
```

已有[本地 Mac 签名归档](docs/Build.md#归档与导出)时，还可以对照应用及内嵌资源包中的编译结果。

```sh
python3 -I Scripts/verify_localizations.py \
  .noindex/artifacts/build/mac/KCSSHMac.xcarchive/Products/Applications/KCSSH.app
```

第二条命令会检查 iOS 源目录，但不会检查 iOS 安装包。请在对应平台切换到目标语言，查看长文本、动态参数、确认按钮及窄窗口下的截断情况。

## 上游翻译致谢

感谢 Secretive 的翻译贡献者和曾为上游项目提供支持的 Crowdin。

| 语言 | 贡献者 |
| --- | --- |
| 法语 | @mtardy |
| 中文 | @GravityRyu |
| 葡萄牙语（巴西） | @Saeger |
| 德语 | @moritzsternemann |
| 意大利语 | @RoboRich00A16 |
| 芬兰语 | @akx |
| 韩语 | @mog422 |
| 日语 | @niw |
| 加泰罗尼亚语 | @truita |
| 波兰语 | @Adimac93 |
| 俄语 | @alongotv |
