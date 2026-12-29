# ``SecureEnclaveSecretKit``

KCSSH 在 Mac 上使用的本机硬件密钥存储。

此模块实现 SecretKit 的密钥和存储接口。硬件签名密钥保留在创建它的设备上，不参与 iCloud 密钥库同步和加密备份。软件密钥库的设备快速解锁由 VaultKit 管理。

## Topics

### 本机密钥

- ``SecureEnclave``
