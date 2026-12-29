# ``SecretKit``

KCSSH 的密钥描述、存储接口和签名请求模型。

``Secret`` 描述名称、公钥和密钥属性。签名由实现 ``SecretStore`` 的存储模块完成。Mac 使用 ``SecretStoreList`` 汇集 iCloud 软件密钥和本机 Secure Enclave 密钥。OpenSSH 数据的编解码由 SSHProtocolKit 负责。

## Topics

### 密钥与存储

- ``Secret``
- ``KeyType``
- ``SecretStore``
- ``SecretStoreModifiable``
- ``SecretStoreList``
- ``KeyAvailability``

### 类型擦除

- ``AnySecret``
- ``AnySecretStore``
- ``AnySecretStoreModifiable``

### 身份筛选与签名请求

- ``AgentKeySelection``
- ``SigningRequestProvenance``
- ``SigningRequestTarget``
- ``SignatureRequest``
- ``RSASignatureAlgorithm``
- ``AuthenticationContextProtocol``

### 授权与分组

- ``PolicyKey``
- ``GroupSync``

### 错误

- ``KeychainError``
- ``SigningError``
- ``SecurityError``
