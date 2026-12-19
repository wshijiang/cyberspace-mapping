# 企业单点登录（SSO）

控制台支持企业 OIDC 与本地账号并行登录。部署初始状态为关闭。管理员可以选择自动注册或邀请注册。在 IdP 客户端开放 `openid`、`profile` 和 `email`，并确认 ID Token 包含 `sub`、`preferred_username`、`email` 和值为 `true` 的 `email_verified`。系统以签发者和 `sub` 关联企业身份，为新账户分配本地用户 ID。

## 批准部署地址

在服务端配置中声明允许使用的签发者和公开来源，再启动支持 SSO 的服务。Docker 环境变量使用 `NM__SSO_TRUST__ISSUER`、`NM__SSO_TRUST__WEB_ORIGIN`、`NM__SSO_TRUST__CALLBACK_ORIGIN` 和 `NM__SSO_TRUST__CA_CERTIFICATE_FILE`。

```toml
[sso_trust]
issuer = "https://idp.example.com/tenant"
web_origin = "https://console.example.com"
callback_origin = "https://console.example.com"
ca_certificate_file = ""
```

自建 IdP 使用私有 CA 时，将 CA 证书文件路径填入 `ca_certificate_file`。签发者使用 IdP 公布的精确值。服务端只连接该签发者同源的 Discovery、JWKS 和令牌端点。浏览器直连模式下，`callback_origin` 填写公开 API 的 HTTPS 来源。代理需要转发 `/api/auth/oidc/`，回调访问日志应省略查询串。 [前端部署](FRONTEND_DEPLOYMENT.md)

## 在控制台准备草稿

1. 以管理员身份打开「设置 → 单点登录」并填写下表字段。
2. 填写变更原因，点击「保存草稿」。需要重新验证时，弹窗显示当前会话可用的验证方式。
3. 在「客户端密钥」中填写新密钥和变更原因，点击「保存密钥」。页面显示密钥版本号。
4. 点击「本地校验」检查已保存草稿的格式和密钥能否解密。点击「修订历史」查看最近 50 个修订。
5. 点击「连接校验」，确认部署地址、Discovery、S256 与 JWKS。点击「绑定试点身份」，在 IdP 选择将用于试登的企业账户。
6. 回到「单点登录」，点击「发起试登」并使用刚绑定的企业身份。如果成功，在「登录入口」填写变更原因并点击「启用 SSO」。系统会检查试点绑定仍然有效，并确认至少有一个启用了本地 TOTP 的恢复管理员。

本地校验通过表示草稿格式正确且密钥可解密。校验过程完全在本地执行，IdP 的配置及回调须在试登阶段验证。

| 字段 | 填写方式 |
| --- | --- |
| `display_name` | 登录入口名称，最多 100 字节。 |
| `issuer` | IdP 公布的签发者 HTTPS 地址，保留其租户路径。 |
| `client_id` | IdP 分配的客户端 ID，最多 256 字节。 |
| `client_authentication` | 按 IdP 的客户端配置填写 `client_secret_basic` 或 `client_secret_post`。 |
| `redirect_uri` | 完整的 HTTPS 回调地址，路径固定为 `/api/auth/oidc/callback`。 |
| `web_origin` | 浏览器访问控制台的 HTTPS 来源，填写协议、主机和可选端口。 |
| `session_ttl_seconds` | 拟用于 SSO 会话的时长上限，可填 60 至 28800 秒。 |
| `registration_mode` | `invitation` 为默认模式，`automatic` 允许用户首次 SSO 登录时自动注册。 |

`issuer` 和 `redirect_uri` 禁止携带用户名、密码、查询串和片段。`web_origin` 示例为 `https://console.example.com`。修改 issuer 或客户端 ID 后，需要为新草稿重新设置密钥。

## 注册、绑定和账户安全

- **自动注册**。新用户从登录页进入企业单点登录。IdP 验证通过后，系统使用企业用户名和已验证的邮箱创建只读账户。用户名或邮箱与现有账户冲突时，用户可以先登录现有账户并绑定企业身份。
- **邀请注册**。在「设置 → 单点登录 → 邀请新用户注册」输入受邀人的邮箱并生成链接。链接有效期为 15 分钟，受邀人必须使用同一已验证邮箱的企业身份。首次成功注册时链接即失效。自动注册模式也可以生成注册邀请。
- **已有账户**。用户可在「用户 → 安全设置」验证当前身份并绑定企业账户。管理员也可在「用户管理 → 企业身份」为已有用户创建绑定邀请。绑定后仍按本地角色、登录 IP 白名单和已启用的 TOTP 检查登录。
- **SSO 创建的账户**。这些账户不能使用本地密码登录或自行设置密码。绑定 TOTP 时，先用账户邮箱收到的验证码验证身份，再扫描认证器二维码并输入认证器验证码确认绑定。

邮件验证码复用系统邮件通道，发送到当前账户邮箱。验证码有效期为 5 分钟，且仅能在发起请求的会话和验证用途下使用一次。配置 SMTP 后可在「用户 → 安全设置」验证收信。

| 当前会话 | 敏感操作验证方式 |
| --- | --- |
| 本地密码登录 | 邮件验证码或已绑定的 TOTP。已绑定时优先显示 TOTP。 |
| 已有本地账户通过 SSO 登录 | 默认使用本地密码，也可选择邮件验证码或已绑定的 TOTP。 |
| SSO 注册的账户 | 邮件验证码或已绑定的 TOTP。已绑定时优先显示 TOTP，配置 TOTP 时仅使用邮件。 |

## 身份提供方退出通知

在 IdP 的客户端设置中，将 **Back-Channel Logout URI** 指向后端可达的 HTTPS 地址 `/api/auth/oidc/backchannel-logout`。如果 IdP 支持会话标识，请启用 `sid`。例如，Rauthy 在客户端的 **Integrations → Backchannel Logout URI** 提供此设置。反向代理应将该路径转发到后端，并省略请求体日志。

IdP 发送签名退出令牌后，带 `sid` 的通知撤销对应客户端会话。仅包含 `sub` 时，撤销该签发者、客户端和用户对应的 SSO 会话。本地密码会话继续有效。重复发送同一通知会得到成功响应，系统仅应用一次。

## 使用服务端 CLI

通过 `--config` 或 `--config-source env` 连接与 Web 相同的 PostgreSQL。CLI 在 HTTP 服务停止时也能使用。命令结果以 JSON 写到标准输出，诊断信息写到标准错误。

将以下示例保存为 `sso.json`，替换其中的示例值。客户端密钥通过独立命令从标准输入读取。

```json
{
  "display_name": "企业单点登录",
  "issuer": "https://idp.example.com/tenant",
  "client_id": "network-mapping-console",
  "client_authentication": "client_secret_basic",
  "redirect_uri": "https://console.example.com/api/auth/oidc/callback",
  "web_origin": "https://console.example.com",
  "session_ttl_seconds": 28800,
  "registration_mode": "invitation"
}
```

首次初始化时草稿修订为 `1`。每次写入前使用上一次 `show` 或写入结果中的 `revision` 作为 `--expected-revision`。下例假设每次操作之间没有其他管理员写入。

```sh
cyberspace-mapping-server --config ./config.toml sso show --format json
cyberspace-mapping-server --config ./config.toml sso set --file ./sso.json --expected-revision 1 --reason '准备控制台 OIDC 草稿'
cyberspace-mapping-server --config ./config.toml sso secret set --stdin --expected-revision 2 --reason '配置 OIDC 客户端密钥' < /run/secrets/oidc_client_secret
cyberspace-mapping-server --config ./config.toml sso validate --revision 3
cyberspace-mapping-server --config ./config.toml sso history
```

省略 `validate` 的 `--revision` 时校验当前草稿。添加 `--probe` 校验 IdP 连接及公开元数据。激活、回滚、暂停和密钥废弃同样使用读回的最新草稿修订号。

```sh
cyberspace-mapping-server --config ./config.toml sso validate --probe
cyberspace-mapping-server --config ./config.toml sso user invite local-admin --revision 3
# 试点管理员先打开绑定链接并完成企业身份绑定，再执行试登。
cyberspace-mapping-server --config ./config.toml sso test start --revision 3 --user local-admin
cyberspace-mapping-server --config ./config.toml sso activate --revision 3 --expected-revision 3 --reason '试登通过'
cyberspace-mapping-server --config ./config.toml sso user invite example-user --revision 3
cyberspace-mapping-server --config ./config.toml sso disable --expected-revision 4 --reason '暂停新登录'
```

`sso test start` 返回一次性浏览器链接。指定用户完成试登后可用 `sso test status <id>` 查看结果。`sso user revoke` 解除指定用户的企业身份绑定，并撤销该绑定的控制台会话。`sso revoke-sessions --issuer <issuer> --reason <原因>` 撤销该签发者的企业会话。暂停入口保留已建立的会话。回滚需选择曾通过试登且密钥可用的修订。正常换密钥时先试登再激活，旧密钥脱离草稿和生效修订后可用 `sso secret retire` 废弃。

## 管理接口

这些接口要求管理员会话。`PUT` 和 `POST` 沿用 CSRF 保护，两个 `PUT` 还要求完成用于 SSO 配置的近期身份验证。

| 方法与路径 | 用途 | 请求字段 |
| --- | --- | --- |
| `GET /api/config/sso` | 读取当前草稿与生效修订 | — |
| `PUT /api/config/sso` | 保存完整草稿 | `expected_revision`、`change_reason`、`document` |
| `PUT /api/config/sso/secret` | 保存一个新的客户端密钥版本 | `expected_revision`、`change_reason`、`secret` |
| `POST /api/config/sso/validate` | 校验当前或指定修订，可选连接探测 | `revision`、`probe`，均可省略 |
| `GET /api/config/sso/revisions` | 按修订号倒序读取最近 50 个修订 | — |
| `POST /api/config/sso/test` | 创建试登邀请 | `revision`、可选 `user_id` |
| `GET /api/config/sso/test/{id}` | 查询试登状态 | — |
| `GET /api/config/sso/pilot` | 读取当前管理员是否已绑定指定修订的身份提供方 | `revision` |
| `POST /api/config/sso/pilot` | 直接启动试点绑定或试登 | `revision`、`action`（`bind` 或 `trial`） |
| `POST /api/config/sso/registration-invitations` | 为新用户生成注册邀请 | `email`、`active_revision` |
| `POST /api/config/sso/activate` 或 `/api/config/sso/rollback` | 激活或回滚 | `revision`、`expected_revision`、`change_reason` |
| `POST /api/config/sso/disable` | 暂停新登录 | `expected_revision`、`change_reason` |
| `GET`、`POST`、`DELETE /api/admin/users/{user_id}/oidc-binding` | 查看、邀请或解除企业身份绑定 | 创建邀请时填写 `revision` |

Web 和 CLI 共用 PostgreSQL 中的草稿及历史。每次写入在同一事务内保存当前状态、历史修订和审计。客户端密钥使用 `server.encrypt_key` 加密保存，配置与历史中的密钥信息仅包含版本号。访问同一数据库的实例和 CLI 需要使用相同的加密主密钥。 [服务端运行时配置](RUNTIME_CONFIGURATION.md#单点登录草稿) · [审计日志](AUDIT_LOG.md)

## 排查常见问题

| 现象 | 处理方式 |
| --- | --- |
| 保存返回 `409` 或 CLI 提示修订冲突 | 重新读取草稿，核对他人修改后，用最新修订号重新提交。 |
| 本地密码登录后无法完成二次验证 | 使用已绑定的 TOTP。尚未绑定时，确认当前账户已设置邮箱且 SMTP 可用。 |
| IdP 登录成功后，控制台提示身份资料不完整 | 确认客户端已获准请求 `profile` 和 `email`，且 ID Token 返回用户名及已验证邮箱。 |
| 邮件验证码发送失败 | 在系统邮件设置检查 SMTP 发件配置并测试连通性。 |
| 校验提示需先配置客户端密钥 | 先保存当前草稿，再单独写入密钥。Issuer 或客户端 ID 变更后也需要这一步。 |
| 草稿存在但校验提示服务暂不可用 | 检查数据库连通性，以及 CLI 和 Web 的 `server.encrypt_key` 是否与写入密钥时使用的值一致。 |
| 从 IdP 退出后平台仍保留会话 | 检查 IdP 能否访问已登记的 Back-Channel Logout URI。对于已有客户端历史的升级环境，重新以 SSO 登录可补齐会话的客户端标识。 |
