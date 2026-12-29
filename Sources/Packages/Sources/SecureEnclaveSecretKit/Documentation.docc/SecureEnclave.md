# ``SecureEnclaveSecretKit/SecureEnclave``

本机硬件密钥与存储实现的命名空间。

``Store`` 负责创建、加载和使用本机密钥。调用方通过 ``Secret`` 获取公钥和属性，使用存储接口请求签名。钥匙串和签名错误类型由 SecretKit 定义。

## Topics

### 密钥与存储

- ``Secret``
- ``Store``
