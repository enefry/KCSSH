## KCSSH 未签名构建

- `KCSSH-macOS-unsigned.zip` 包含 Apple Silicon 版 KCSSH.app，要求 macOS 15 或更高版本。
- `KCSSH-iOS-unsigned.ipa` 适用于运行 iOS 或 iPadOS 18 及以上系统的真机。
- 下载三个附件后，在同一目录运行 `shasum -a 256 -c SHA256SUMS.txt` 可核对文件完整性。

两个包都需要自行签名。使用钥匙串共享时，请从源码构建，确保两端的开发团队、基础 Bundle ID 和访问组一致。

## 更新内容

<!-- 发布前列出用户可见的改动、修复、已知限制和升级注意事项。 -->
