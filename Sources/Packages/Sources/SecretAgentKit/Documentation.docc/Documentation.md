# ``SecretAgentKit``

KCSSH 在 Mac 上使用的 SSH Agent、签名审批和活动记录组件。

每个套接字连接使用独立的 ``Agent`` 实例。应用共享密钥存储和 ``AuthenticationHandler``，每次签名仍需核对来源、密钥、操作和目标。SSH Agent 消息格式由 SSHProtocolKit 定义。

重启后可恢复已成功交付、仍符合当前策略的可复用授权。原到期时间保持不变，系统认证上下文不会写入磁盘。活动历史与授权快照分别保存。

## Topics

### 连接与请求来源

- ``SocketController``
- ``Agent``
- ``SigningWitness``
- ``SigningIdentity``
- ``RequestDiagnostics``

### 认证与授权管理

- ``AuthenticationHandler``
- ``ApprovalPanel``
- ``AuthorizationScope``
- ``AuthorizationRule``
- ``AuthorizationCatalog``
- ``AuthorizationBatch``

### 活动与通知

- ``ActivityKind``
- ``ActivityItem``
- ``ActivityPage``
- ``SigningNotices``
