# 企业单点登录（SSO）

控制台支持企业 OIDC 与本地账号并行登录。部署初始状态为关闭。管理员可以选择自动注册或邀请注册。在 IdP 客户端开放 `openid`、`profile` 和 `email`，并确认 ID Token 包含 `sub` 和配置的用户名声明。邮箱声明和值为布尔 `true` 的 `email_verified` 仅在注册（自动或邀请）和绑定账户时强制要求，常规登录与试登时可选。用户名和邮箱声明默认使用 `preferred_username` 和 `email`。系统以签发者和 `sub` 关联企业身份，为新账户分配本地用户 ID。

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
| `username_claim` | 「用户名字段名」对应的 ID Token 顶层声明名称，默认 `preferred_username`。 |
| `email_claim` | 「邮箱字段名」对应的 ID Token 顶层声明名称，默认 `email`。 |
| `session_ttl_seconds` | 拟用于 SSO 会话的时长上限，可填 60 至 28800 秒。 |
| `registration_mode` | `invitation` 为默认模式，`automatic` 允许用户首次 SSO 登录时自动注册。 |

`issuer` 和 `redirect_uri` 禁止携带用户名、密码、查询串和片段。`web_origin` 示例为 `https://console.example.com`。修改 issuer 或客户端 ID 后，需要为新草稿重新设置密钥。

如果 IdP 使用自定义声明，例如 `login_name` 和 `mail`，在 SSO 草稿中填写对应的字段名，保存后完成试登再启用。字段名区分大小写，每项最多 256 字节，包含点号的名称按原样匹配顶层声明。注册或绑定企业身份时，IdP 必须为配置的邮箱提供布尔值 `email_verified: true`；其他登录与试登场景仅强制要求用户名。当 ID Token 同时提供标准 `email` 声明时，两处邮箱须一致，大小写可不同。 [OpenID Connect Core 的标准声明](https://openid.net/specs/openid-connect-core-1_0.html#StandardClaims)

## 使用本地 Rauthy 验证

以下示例使用已经启动的 Rauthy、前端和后端。先打开 `https://localhost:5173/login` 和 `https://localhost:8443/auth/v1/admin`，确认前端的 `/api/` 请求已转发到后端，例如 `https://localhost:9999`。浏览器需要信任前端及 Rauthy 的 HTTPS 证书。使用私有 CA 时，后端也需要信任 Rauthy 的 CA。

### 配置 Rauthy 客户端

用 Rauthy 管理员登录管理页，在「客户端」创建或打开应用。两边参数应一一对应。

| 位置 | 参数 | 本地示例 |
| --- | --- | --- |
| Rauthy 客户端 | Client ID | `nm-console-local` |
| Rauthy 客户端 | 已启用、机密客户端 | 两项都启用，复制生成的客户端密钥到控制台的「客户端密钥」表单。 |
| Rauthy 客户端的「登录」页 | Authentication Flows、PKCE | `authorization_code`、`S256`。 |
| Rauthy 客户端的「令牌」页 | Allowed Scopes | `openid`、`profile`、`email`。 |
| Rauthy 客户端的「登录」页 | Redirect URIs | `https://localhost:5173/api/auth/oidc/callback`，填写完整路径。 |
| Rauthy 客户端的「集成」页 | Backchannel Logout URI | 选填。填写从 Rauthy 所在主机或容器可达的应用 HTTPS 地址，路径为 `/api/auth/oidc/backchannel-logout`。 |
| 后端 `[sso_trust]` 与控制台草稿 | `issuer` | `https://localhost:8443/auth/v1/`。复制本地 Discovery JSON 的 `issuer` 字段，保留末尾斜杠。 |
| 后端 `[sso_trust]` 与控制台草稿 | `web_origin` | `https://localhost:5173`。 |
| 后端 `[sso_trust]` | `callback_origin` | 此代理部署与前端同源，填 `https://localhost:5173`。 |
| 后端 `[sso_trust]` | `ca_certificate_file` | 私有 CA 的 PEM 文件路径，例如 `./rauthy-ca.pem`。信任系统 CA 时留空。 |
| 后端与 CLI | PostgreSQL、`server.encrypt_key` | Web 和 CLI 使用同一个数据库、同一个主密钥。主密钥用于加密保存客户端密钥。 |
| 控制台草稿 | `display_name`、`client_id` | 按钮名称可填 `Rauthy 本地开发`，客户端 ID 填 `nm-console-local`。 |
| 控制台草稿 | `client_authentication`、`redirect_uri` | `client_secret_basic`，回调与 Rauthy 的已登记 URI 完全一致。 |
| 控制台草稿 | `session_ttl_seconds`、`registration_mode` | 示例为 `28800` 秒与 `automatic`。控制台全局会话上限更短时，以较短者为准。 |
| 控制台配置 | 变更原因、本地管理员二次验证 | 保存草稿、密钥和切换生效配置时，按页面提示填写原因或验证身份。 |
| 控制台通知设置 | SMTP 和账户邮箱 | 使用邮件验证码验证敏感操作或为 SSO 专用账号绑定 TOTP 时配置。 |

本地 Discovery 地址为 `https://localhost:8443/auth/v1/.well-known/openid-configuration`。后端启动时加载信任配置，替换私有 CA 后需要重新启动后端。Rauthy 在容器中时，Backchannel Logout URI 中的 `localhost` 指容器自身。应使用容器可以解析且证书有效的应用地址。通过控制台退出会清除当前控制台会话。若要验证退出通知，从 Rauthy 账户页退出或结束该测试会话，再刷新控制台确认已回到登录页。 [Rauthy 客户端配置示例](https://sebadob.github.io/rauthy/integrations/netbird.html) · [Rauthy 退出说明](https://sebadob.github.io/rauthy/work/logout.html)

### 验证登录和注册

1. 使用已经启用本地 TOTP 的控制台管理员打开「设置 → 单点登录」。保存草稿和客户端密钥，完成两项校验。绑定一个 Rauthy 试点身份，然后用同一个 Rauthy 用户发起试登。页面提示成功后启用草稿，核对「生效修订」与已试登的修订号。
2. 在 Rauthy「用户」中新增普通测试用户，在「信息」设置首选用户名。使用无空格且控制台内未使用的 `preferred_username` 和已验证邮箱。无 SMTP 的本地环境可在「密码 → 手动初始化」设置测试密码，并为专用测试账号设置已验证邮箱状态。确认 `preferred_username`、`email` 和 `email_verified=true` 出现在客户端的 ID Token 中。Rauthy 用户可由管理员事先建好，控制台的 `automatic` 模式会在首次 SSO 登录时创建对应的控制台账户。 [Rauthy 初次启动及用户设置](https://sebadob.github.io/rauthy/getting_started/first_start.html)
3. 用无痕窗口打开控制台登录页，点击 Rauthy 入口并用新测试用户登录。到账户页确认首次登录建立只读账户。退出后再使用相同 Rauthy 账户登录，确认仍是同一个账户。若只保存了自动注册草稿而生效修订仍为 `invitation`，直接登录的新用户会被拒绝。
4. 验证邀请注册时，先以管理员身份为另一名测试用户的已验证邮箱生成邀请，在无痕窗口打开链接并登录。打开同一链接再次尝试，预期提示邀请无效。验证已有账户绑定时，从测试本地账户的「用户 → 安全设置」发起绑定，退出后通过 Rauthy 登录，确认返回原账户。
5. 分别验证控制台退出和 Rauthy 退出。前者应使控制台会话失效，后者在已配置退出通知时应撤销相应的控制台 SSO 会话。验证暂停、回滚、解绑和撤销会话时，使用测试配置与测试账户，并保留可用的本地恢复管理员。

如果试登的审计原因是 `oidc_pilot_binding_required`，请核对试登所用 Rauthy 用户的 `sub` 和当前控制台账户的绑定。重建 Rauthy 数据库并重新创建用户后，即使邮箱相同，新用户的 `sub` 也可能不同。解除旧绑定并用目标身份重新绑定后，再对当前草稿发起试登。解除绑定会撤销该绑定的控制台 SSO 会话。

### 本地验证记录

2026-12-19 使用 Rauthy 0.38.4 和本地控制台验证。完成了客户端配置、连接校验、试点绑定和试登，重新激活后分别验证两种注册模式。

| 操作 | 验证结果 |
| --- | --- |
| 自动注册 | 新用户被创建为只读账户。再次通过 SSO 登录复用原账户。使用同一 Rauthy 密码尝试控制台本地登录时被拒绝。 |
| 邀请注册 | 已验证邮箱可使用邀请建号。已使用的链接再次打开时被拒绝。开启邀请模式后，未受邀的新用户从普通入口登录被拒绝。 |
| 身份资料和本地 TOTP | 没有已验证邮箱的测试身份被拒绝。已绑定且启用本地 TOTP 的管理员使用 SSO 登录时仍需提交 TOTP。 |
| 会话和解除绑定 | 控制台退出、Rauthy 退出通知和管理员解除测试账户绑定均使对应会话失效。解绑后的测试用户无法再用旧绑定登录。 |
| 暂停和回滚 | 暂停后入口关闭，已有会话继续有效。回滚到已试登修订后恢复邀请注册入口。 |
| 密钥及撤销范围 | 使用独立测试数据库验证了密钥版本更换、在用密钥不可废弃，以及按 issuer 撤销时保留本地密码会话和其他 issuer 的会话。 |

## 注册、绑定和账户安全

- **自动注册**。新用户从登录页进入企业单点登录。IdP 验证通过后，系统使用企业用户名和已验证的邮箱创建只读账户。用户名或邮箱与现有账户冲突时，用户可以先登录现有账户并绑定企业身份。
- **邀请注册**。在「设置 → 单点登录 → 邀请新用户注册」输入受邀人的邮箱并生成链接。链接有效期为 15 分钟，受邀人必须使用同一已验证邮箱的企业身份。首次成功注册时链接即失效。自动注册模式也可以生成注册邀请。
- **已有账户**。用户可在「用户 → 安全设置」验证当前身份并绑定企业账户。管理员也可在「用户管理 → 企业身份」为已有用户创建绑定邀请。绑定后仍按本地角色、登录 IP 白名单和已启用的 TOTP 检查登录。
- **SSO 创建的账户**。这些账户不能使用本地密码登录或自行设置密码。登录完成后，如果 IdP 返回新的已验证邮箱，且该地址未被其他账户使用，系统会更新账户邮箱。已启用 TOTP 的账户在完成 TOTP 验证后更新。登录时省略邮箱、邮箱未通过验证，或本地账户仅绑定了企业身份时，系统保留原有邮箱。绑定 TOTP 时，先用账户邮箱收到的验证码验证身份，再扫描认证器二维码并输入认证器验证码确认绑定。

邮件验证码复用系统邮件通道，发送到当前账户邮箱。验证码有效期为 5 分钟，且仅能在发起请求的会话和验证用途下使用一次。配置 SMTP 后可在「用户 → 安全设置」验证收信。

| 当前会话 | 敏感操作验证方式 |
| --- | --- |
| 本地密码登录 | 邮件验证码或已绑定的 TOTP。已绑定时优先显示 TOTP。 |
| 已有本地账户通过 SSO 登录 | 默认使用本地密码，也可选择邮件验证码或已绑定的 TOTP。 |
| SSO 注册的账户 | 邮件验证码或已绑定的 TOTP。已绑定时优先显示 TOTP，配置 TOTP 时仅使用邮件。 |

## 身份提供方退出通知

在 IdP 的客户端设置中，将 **Back-Channel Logout URI** 指向后端可达的 HTTPS 地址 `/api/auth/oidc/backchannel-logout`。如果 IdP 支持会话标识，请启用 `sid`。例如，Rauthy 在客户端的 **Integrations → Backchannel Logout URI** 提供此设置。反向代理应将该路径转发到后端，并省略请求体日志。

IdP 发送签名退出令牌后，带 `sid` 的通知撤销对应客户端会话。仅包含 `sub` 时，撤销该签发者、客户端和用户对应的 SSO 会话。本地密码会话继续有效。重复发送同一通知会得到成功响应，系统仅应用一次。

## SCIM v2 自动开通与资料同步

系统可选支持 RFC 7643/7644 SCIM v2 协议，用于由身份提供方主动开通和同步用户。SCIM v2 默认关闭，启用前必须先启用 SSO 并生成 SCIM 访问令牌。

- **账号归类**：通过 SCIM v2 `POST /api/scim/v2/Users` 创建的账号与自动注册归类一致（`sso_only = TRUE`、默认只读角色 `READ_ONLY`、无可用本地密码、记录 `auth.oidc_provision` 审计事件）。创建时要求 `userName` 与有效邮箱；提供 `externalId` 时自动绑定 `oidc_identity`。未提供 `externalId` 的账号在首次使用已验证邮箱完成 OIDC 登录时自动关联。
- **自动更新资料（包含管理员）**：开启「自动更新用户资料」后，`PUT` / `PATCH /api/scim/v2/Users/{id}` 会同步用户的用户名和邮箱（**包含管理员账号**），以及非管理员账号的 `active` 启停（停用立即失效其活动会话）和 `DELETE` 软删除。管理员账号的停用（`active: false`）与删除请求仍会被直接忽略，并记录 `scim.user_ignored` 审计事件。
- **自动调整权限（管理员除外）**：开启「自动调整用户权限」后，系统会依据 SCIM `User.roles`、`User.entitlements` 以及 `/api/scim/v2/Groups` 组成员关系自动调整普通（`2`）、只读（`3`）与审计（`4`）用户的角色和 `access_policy`：
  - **管理员保护**：管理员拥有全平台权限，SCIM 永远不会调整管理员的角色或权限，也不允许通过映射规则或 `roles` 声明授予管理员角色（`role = 1`）。涉及管理员的权限变更请求会被直接忽略并记录 `scim.user_ignored`（`scim_admin_access_or_status_ignored` / `scim_admin_access_ignored`）。
  - **优先级与回退**：优先按管理员配置的「角色与组映射规则」（最多 64 条，按顺序匹配 `external_value`，大小写不敏感）匹配；未命中自定义规则时，回退到内置角色名（`user` / `standard` / `member`、`read_only` / `read-only` / `readonly` / `reader`、`auditor` / `audit`，优先级 `user > auditor > read_only`）。`entitlements` 可覆盖最终权限列表（仍通过系统 `Policy::validate` 校验权限依赖，如 `export_results` 需含 `read_results`、`retry_scan` 需含 `create_scan`）。
  - **组变更重算与安全撤权**：当 SCIM 组被创建、修改成员、重命名或删除时，系统会按 `user_id` 升序加锁并重算受影响的非管理员成员权限；若成员不再匹配任何组或角色规则，将回退为只读默认权限。每次权限调整都会递增 `access_version`、撤销旧的开放平台凭据与委派，并在角色变更时使活动会话失效，同时记录 `scim.user_access_update` 审计事件。
- **服务器白名单**：管理员可在控制台或 CLI 配置 SCIM 服务器 IP/CIDR 白名单（直接地址最多 64 条）以及复用的 IP 组（`user_config_group`，最多 50 个管理员拥有的 IP 组，展开合并后最多 10000 条）。直接地址和 IP 组均为空时表示不限制来源，生产环境建议配置为 IdP 出口地址；若引用的 IP 组被删除或为空，请求将按失败关闭（fail-closed）策略拒绝并返回 `403`（`scim_ip_allowlist_invalid`）。非白名单来源会被拒绝并返回 `403` 与 `scim.source_rejected` 审计事件。
- **Bearer 令牌**：令牌以 `nm_scim_` 开头，数据库仅保存 SHA-256 摘要，生成或轮换后仅展示一次。吊销令牌会自动关闭 SCIM v2。
- **支持的协议端点**（基础路径 `/api/scim/v2`，响应 `application/scim+json`）：
  - `GET /ServiceProviderConfig`
  - `GET /ResourceTypes`、`GET /ResourceTypes/{id}`（`User`、`Group`）
  - `GET /Schemas`、`GET /Schemas/{id}`（`User`、`Group`）
  - `GET /Users`、`POST /Users/.search`（支持 `filter`、`startIndex`、`count`；过滤属性支持 `userName`、`externalId`、`id`、`active`、`emails`）
  - `GET /Users/{id}`、`POST /Users`、`PUT /Users/{id}`、`PATCH /Users/{id}`、`DELETE /Users/{id}`（支持 `roles`、`entitlements`，响应同时返回当前 `groups`）
  - `GET /Groups`、`POST /Groups/.search`（支持 `filter`：`displayName`、`externalId`、`id`）
  - `GET /Groups/{id}`、`POST /Groups`、`PUT /Groups/{id}`、`PATCH /Groups/{id}`、`DELETE /Groups/{id}`（支持 `members` 增删改及 `members[value eq "<id>"]` 路径语法）

示例：通过 `PATCH /api/scim/v2/Users/{id}` 调整非管理员用户的角色与权限，或通过 `PATCH /api/scim/v2/Groups/{id}` 增减组成员：

```json
{
  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
  "Operations": [
    { "op": "replace", "path": "roles", "value": [{ "value": "SecOps-Scanners" }] },
    { "op": "replace", "path": "entitlements", "value": [{ "value": "read_results" }, { "value": "create_scan" }] }
  ]
}
```

```json
{
  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
  "Operations": [
    { "op": "add", "path": "members", "value": [{ "value": "42" }] },
    { "op": "remove", "path": "members[value eq \"7\"]" }
  ]
}
```

反向代理部署时需转发 `/api/scim/v2/`，并避免在访问日志中记录 `Authorization` 头。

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
  "username_claim": "preferred_username",
  "email_claim": "email",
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
# 试点管理员登录控制台，在一次性链接指向的安全设置中完成验证和试登。
cyberspace-mapping-server --config ./config.toml sso test status '<试登 ID>'
cyberspace-mapping-server --config ./config.toml sso activate --revision 3 --expected-revision 3 --reason '试登通过'
cyberspace-mapping-server --config ./config.toml sso user invite example-user --revision 3
cyberspace-mapping-server --config ./config.toml sso disable --expected-revision 4 --reason '暂停新登录'
cyberspace-mapping-server --config ./config.toml sso rollback 3 --expected-revision 5 --reason '恢复已试登的修订'
cyberspace-mapping-server --config ./config.toml sso scim show
cyberspace-mapping-server --config ./config.toml sso scim token generate --reason '初始化 SCIM 令牌'
cyberspace-mapping-server --config ./config.toml sso scim set --enabled true --allow-profile-sync true --allow-access-sync true --allow-ip 203.0.113.10/32 --allow-ip-group <ip-group-uuid> --role-mappings-file ./scim-role-mappings.json --reason '启用 SCIM v2'
cyberspace-mapping-server --config ./config.toml sso scim token revoke --reason '吊销 SCIM 令牌'
```

`sso test start` 返回一次性浏览器链接。指定用户完成试登后可用 `sso test status <id>` 查看结果。`sso user revoke` 解除指定用户的企业身份绑定，并撤销该绑定的控制台会话。`sso revoke-sessions --issuer <issuer> --reason <原因>` 撤销该签发者的企业会话。暂停入口保留已建立的会话。回滚需选择曾通过试登且密钥可用的修订。正常换密钥时先试登再激活，旧密钥脱离草稿和生效修订后可用 `sso secret retire` 废弃。

## 管理接口

管理接口要求管理员会话。写操作沿用 CSRF 保护。保存草稿、更换密钥、邀请、试点操作、切换状态、解绑及撤销会话使用面向 SSO 配置的近期身份验证，按接口返回的要求完成验证后重试。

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
| `POST /api/config/sso/secret/{version}/retire` | 废弃未被草稿或生效配置使用的密钥版本 | `expected_revision`、`change_reason` |
| `POST /api/config/sso/revoke-sessions` | 撤销指定签发者的 SSO 会话 | `issuer`、`change_reason` |
| `GET`、`PUT /api/config/sso/scim` | 读取或更新 SCIM v2 开关、资料与权限同步、映射规则及 IP 白名单 | `enabled`、`allow_profile_sync`、`allow_access_sync`、`role_mappings`、`ip_allowlist`、`ip_group_ids`、`change_reason` |
| `POST`、`DELETE /api/config/sso/scim/token` | 生成（轮换）或吊销 SCIM v2 访问令牌 | `change_reason` |
| `GET`、`POST`、`DELETE /api/admin/users/{user_id}/oidc-binding` | 查看、邀请或解除企业身份绑定 | 创建邀请时填写 `revision` |

自助绑定使用 `GET /api/user/security/oidc` 查看状态，完成绑定用途的近期身份验证后，用 `POST /api/user/security/oidc` 开始绑定。有管理员或 CLI 生成的绑定或试登邀请时提交对应的 `id`。控制台通过 `POST /api/auth/logout` 结束当前会话。

Web 和 CLI 共用 PostgreSQL 中的草稿及历史。每次写入在同一事务内保存当前状态、历史修订和审计。客户端密钥使用 `server.encrypt_key` 加密保存，配置与历史中的密钥信息仅包含版本号。访问同一数据库的实例和 CLI 需要使用相同的加密主密钥。 [服务端运行时配置](RUNTIME_CONFIGURATION.md#单点登录草稿) · [审计日志](AUDIT_LOG.md)

## 排查常见问题

| 现象 | 处理方式 |
| --- | --- |
| 保存返回 `409` 或 CLI 提示修订冲突 | 重新读取草稿，核对他人修改后，用最新修订号重新提交。 |
| 本地密码登录后无法完成二次验证 | 使用已绑定的 TOTP。尚未绑定时，确认当前账户已设置邮箱且 SMTP 可用。 |
| IdP 登录成功后，控制台提示身份资料不完整 | 确认客户端已获准请求 `profile` 和 `email`，检查生效修订中的字段名，并确认 ID Token 返回对应的顶层声明及已验证邮箱。 |
| 邮件验证码发送失败 | 在系统邮件设置检查 SMTP 发件配置并测试连通性。 |
| 校验提示需先配置客户端密钥 | 先保存当前草稿，再单独写入密钥。Issuer 或客户端 ID 变更后也需要这一步。 |
| 草稿存在但校验提示服务暂不可用 | 检查数据库连通性，以及 CLI 和 Web 的 `server.encrypt_key` 是否与写入密钥时使用的值一致。 |
| 从 IdP 退出后平台仍保留会话 | 检查 IdP 能否访问已登记的 Back-Channel Logout URI。对于已有客户端历史的升级环境，重新以 SSO 登录可补齐会话的客户端标识。 |
