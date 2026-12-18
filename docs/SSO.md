# 企业单点登录（SSO）

当前版本支持准备 OIDC 客户端配置、保存客户端密钥、执行本地校验和查看修订历史。生效修订 `active_revision` 为 `null`，控制台登录使用本地账号。IdP 连通性检查、试登、账号绑定及激活属于后续功能。

## 在控制台准备草稿

1. 以管理员身份打开「设置 → 单点登录」并填写下表字段。
2. 填写变更原因，点击「保存草稿」。按提示输入当前密码，并在账号已启用双因素认证时输入验证码。
3. 在「客户端密钥」中填写新密钥和变更原因，点击「保存密钥」。页面显示密钥版本号。
4. 点击「本地校验」检查已保存草稿的格式和密钥能否解密。点击「修订历史」查看最近 50 个修订。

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

`issuer` 和 `redirect_uri` 禁止携带用户名、密码、查询串和片段。`web_origin` 示例为 `https://console.example.com`。修改 issuer 或客户端 ID 后，需要为新草稿重新设置密钥。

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
  "session_ttl_seconds": 28800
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

省略 `validate` 的 `--revision` 时校验当前草稿。成功结果包含 `revision`、`secret_version` 和 `validation: "local"`。

## 管理接口

这些接口要求管理员会话。`PUT` 和 `POST` 沿用 CSRF 保护，两个 `PUT` 还要求完成用于 SSO 配置的近期身份验证。

| 方法与路径 | 用途 | 请求字段 |
| --- | --- | --- |
| `GET /api/config/sso` | 读取当前草稿与生效修订 | — |
| `PUT /api/config/sso` | 保存完整草稿 | `expected_revision`、`change_reason`、`document` |
| `PUT /api/config/sso/secret` | 保存一个新的客户端密钥版本 | `expected_revision`、`change_reason`、`secret` |
| `POST /api/config/sso/validate` | 校验当前或指定修订 | `{}` 或 `{ "revision": 3 }` |
| `GET /api/config/sso/revisions` | 按修订号倒序读取最近 50 个修订 | — |

Web 和 CLI 共用 PostgreSQL 中的草稿及历史。每次写入在同一事务内保存当前状态、历史修订和审计。客户端密钥使用 `server.encrypt_key` 加密保存，配置与历史中的密钥信息仅包含版本号。访问同一数据库的实例和 CLI 需要使用相同的加密主密钥。 [服务端运行时配置](RUNTIME_CONFIGURATION.md#单点登录草稿) · [审计日志](AUDIT_LOG.md)

## 排查常见问题

| 现象 | 处理方式 |
| --- | --- |
| 保存返回 `409` 或 CLI 提示修订冲突 | 重新读取草稿，核对他人修改后，用最新修订号重新提交。 |
| Web 提示需要重新验证身份 | 使用当前管理员会话完成密码及已启用的双因素验证后重试。 |
| 校验提示需先配置客户端密钥 | 先保存当前草稿，再单独写入密钥。Issuer 或客户端 ID 变更后也需要这一步。 |
| 草稿存在但校验提示服务暂不可用 | 检查数据库连通性，以及 CLI 和 Web 的 `server.encrypt_key` 是否与写入密钥时使用的值一致。 |
