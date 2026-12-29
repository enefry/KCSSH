# 用 KCSSH 配置 SSH、Shell 和 Git

Mac 上的 KCSSH.app 同时提供密钥管理、SSH Agent 和内置终端。关闭管理窗口后，Agent 仍在菜单栏运行。外部工具可以通过 Agent 请求签名，无需复制私钥。

如果只使用 Mac、iPhone 或 iPad 的内置终端，直接[添加服务器](docs/SSH-Terminal.md#连接与信任)即可。内置终端使用自己的服务器记录，跳板机、代理和 Tailscale 也在应用内设置。

## 在哪里复制配置

1. 在 Mac 上打开 KCSSH，确认要使用的密钥已在本机启用。首次使用「应用授权」时按提示初始化。
2. 对于 iCloud 软件密钥，打开密钥详情中的「连接与签名」。对于本机硬件密钥，可从「连接配置」选择工具和密钥。
3. 要单独复制套接字路径，在「本机设置 → KCSSH Agent」展开运行状态。应用会显示当前套接字和应用位置。

请使用这台 Mac 生成的路径。KCSSH 不会自动改写已有的 SSH、Shell 或 Git 配置。

## OpenSSH

**只为某台服务器指定密钥**时，把生成的三行放进 `~/.ssh/config` 已有的对应 `Host` 段。下面用 `work` 演示位置，请替换示例地址、账户和两条路径。

```sshconfig
Host work
    HostName server.example.com
    User alice
    IdentityAgent "/path/to/kcssh.sock"
    IdentityFile "/path/to/key.pub"
    IdentitiesOnly yes
```

`IdentityFile` 指向这把密钥的公钥文件。把具体主机段放在可能设置相同选项的 `Host *` 之前，再运行 `ssh -G work` 检查实际配置。首次登录时请通过可信渠道核对服务器的主机指纹。

**按服务器自动选钥**时，在「本机设置 → KCSSH Agent → 关联服务器」中确认主机指纹并关联登录密钥。让 OpenSSH 使用 KCSSH 的 `IdentityAgent`，检查是否有其他 `IdentitiesOnly` 限制。关联只影响候选密钥，签名仍需审批。[查看匹配顺序和未匹配时的行为](docs/SSH-Terminal.md#让系统-ssh-自动选择密钥)

## Shell

从「连接与签名」复制包含实际路径的 `export SSH_AUTH_SOCK=…`，在当前 zsh 或 Bash 中执行，再用 `ssh-add -l` 核对指纹。该命令列出当前环境对应的 Agent 身份，不会展示某台主机的筛选结果。

若希望新终端沿用此设置，可从「连接配置」复制对应 Shell 的命令并放入启动文件。先检查是否已有其他 Agent 设置，避免重复赋值。

| Shell | 常用配置文件 | 命令示例 |
| --- | --- | --- |
| zsh | `~/.zshrc` | `export SSH_AUTH_SOCK="/path/to/kcssh.sock"` |
| Bash | `~/.bashrc`，登录 Shell 需确认启动文件会加载它 | `export SSH_AUTH_SOCK="/path/to/kcssh.sock"` |
| fish | `~/.config/fish/config.fish` | `set -gx SSH_AUTH_SOCK "/path/to/kcssh.sock"` |

OpenSSH 的 `IdentityAgent` 可以覆盖当前 Shell 的 `SSH_AUTH_SOCK`。若 `ssh-add -l` 能看到密钥而登录时没有使用它，请对照 `ssh -G work` 的输出。

## Git 提交签名

通过 SSH 拉取或推送代码使用上面的 OpenSSH 配置。若还要给提交签名，先让当前终端访问 KCSSH Agent，再进入目标仓库，执行密钥详情中生成的 Git 命令。这些命令只修改当前仓库。

```sh
git config --local gpg.format ssh
git config --local gpg.ssh.program /usr/bin/ssh-keygen
git config --local user.signingkey "/path/to/key.pub"
git config --local commit.gpgsign true
```

请将示例路径替换为实际公钥路径。提交签名和验证签名是两个步骤。若还要在本机验证他人提交，请在「连接配置」的 Git 说明中查看允许的签名者文件设置，只添加已核实的身份与公钥。

## 图形客户端

先确认客户端使用系统 OpenSSH、自己的 SSH 实现，还是单独的签名程序。使用系统 OpenSSH 时先检查相应的 `Host` 段。若客户端提供 SSH Agent 套接字设置，填写 KCSSH 显示的实际路径。终端里执行的 `export` 不会改变已运行应用的环境。

重试后查看 KCSSH 的「最近活动」。没有签名请求时，检查客户端选用的 Agent 和公钥。已经收到请求时，核对调用链、目标及拒绝原因。详见[常见问题](FAQ.md#openssh-与-git)和[签名审批](FAQ.md#签名审批)。
