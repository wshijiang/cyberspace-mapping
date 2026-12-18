# 服务端运行时配置

本文说明配置来源、发布接口、生效规则与多实例限制。

## 配置来源与边界

启动链路、密钥和本机资源仍由 `config.toml` 提供，包括监听地址与请求体上限、数据库连接、TLS、日志、模板/前端/MaxMind 路径、Elasticsearch 和 pgBackRest 配置。SMTP 等既有设置仍沿用原有存储和接口。

运行策略保存到 PostgreSQL 的 `runtime_configuration`，进程读取经过校验的内存快照：

| namespace | 首次初始化来源 | 管理入口 |
| --- | --- | --- |
| `general` | 内置默认值 | 常规设置中的系统时间配置 |
| `platform_capacity` | 每账号 500 个组、每组指定 2000 人、全平台 32 个通知渠道，各项均可单独设为 0 表示不限 | 运行策略 → 平台管理 → 平台业务容量 |
| `sse` | 每会话 32 条，每实例 512 条 | 常规设置 → 系统安全 → SSE 连接限制，或 `sse` CLI |
| `requests` | TOML `[requests]` | 运行时配置 → 请求日志 |
| `monitor` | TOML `[monitor]` | 运行时配置 → 健康监控 |
| `automatic_target` | TOML `[automatic_target]` | 运行时配置 → 自动目标 |
| `dns_follow_up` | TOML `[dns_follow_up]` | 运行时配置 → DNS 后续任务 |
| `dns_resolvers` | 内置默认值 | 运行时配置 → DNS 服务器 |
| `analytics_snapshot` | TOML `[analytics_snapshot]` | 运行时配置 → 分析快照 |
| `report_mail` | TOML `[report_mail]`，默认关闭图片 | 运行时配置 → 报告邮件 |
| `domain_discovery` | 内置默认值（并发 8、DNS/端口/枚举任务各 100、每轮 8） | 运行时配置 → 域名发现全局限额；无效文档回退内置默认值 |

数据库中已有的配置不会被启动时的 TOML 覆盖。文件中的这些策略段只在对应数据库记录缺失时作为种子；修改文件并重启不能替代发布运行时配置。启动时仍会校验 TOML，文件必须保持合法。

**当前首次初始化会沿用 TOML 的启用状态。** `automatic_target` 和 `dns_follow_up` 没有额外的“首次强制禁用”步骤；部署前应检查文件中的开关和授权范围。希望管理员确认后才开启时，应先在 TOML 中禁用，再通过管理页面发布。

## 初始化、持久化与失败行为

1. 启动时连接数据库、初始化 schema，再加载运行时配置。
2. 当前表缺失记录时使用种子插入，`ON CONFLICT DO NOTHING` 保留已有配置，并补存初始修订历史。
3. 当前配置保存在 `runtime_configuration`，修订文档保存在 `runtime_configuration_revision`。发布时在同一事务内更新当前文档、递增 revision 并插入历史。
4. 保存前按配置域解析并校验完整 document。`expectedRevision` 不匹配返回 HTTP 409；客户端重新读取后再保存，响应不附带当前 revision。
5. 成功发布后替换当前进程的内存快照，再单独写入操作审计。配置事务与审计写入不是同一事务；审计记录包含配置域、revision 和变更原因。

数据库配置反序列化或校验失败时：`automatic_target`、`dns_follow_up` 和 `dns_resolvers` 回退到各自内置默认值；`requests`、`monitor` 和 `analytics_snapshot` 回退到启动时的 TOML 值，并记录警告。`general` 无效时启动加载报错，避免使用不确定的业务时区。数据库连接或 SQL 加载失败会使启动失败，不会绕过数据库继续运行。

## API 与权限

当前提供：

- `GET /api/config/runtime/{namespace}`：读取当前 document 和 revision。
- `POST /api/config/runtime/{namespace}`：发布完整配置文档。

接口要求管理员身份，并沿用现有登录与 CSRF 保护。发布请求采用 camelCase：

```json
{
  "expectedRevision": 12,
  "document": { "enabled": true, "retention_days": 30 },
  "changeReason": "调整请求日志保留期"
}
```

上例用于 `requests` 域；其他域应先读取当前完整 document，再修改所需字段。成功响应的 `data` 包含 `namespace`、新 `revision` 和 `document`。未知配置域返回 404，非法参数或配置返回 400，版本冲突返回 409。

当前没有修订历史查询或回滚 HTTP API。修订表已保存历史，但不能将尚未实现的 `/revisions`、`/rollback/{revision}` 地址作为可用接口。

## 生效与多实例限制

发布成功后，处理请求的进程立即替换配置快照。请求日志、自动目标、DNS 后续任务和分析快照由相应处理路径或后台循环读取；新策略按这些路径的读取时机生效。监控发布还会更新 `MonitorHandle`，慢 SQL 循环在下一轮读取新配置，已开始的等待不会被立即中断。

`general` 和 `sse` 另有每 5 秒刷新数据库的后台循环。其他运行策略目前没有通用的 15 秒 revision 轮询，也没有 PostgreSQL `NOTIFY` 同步机制。多实例部署时不能假定一次发布会自动同步所有实例；其他实例需重新启动加载数据库中的配置。直接修改数据库也不会立即更新这些域的进程内快照。

## SSE 连接限制

`sse` 域的 `per_session` 限制单个已认证登录会话在同一服务实例上的活动连接数，`per_instance` 限制该实例的活动连接总数。同一会话的标签页共用额度，独立登录分别计数。两项均允许 0–4294967295，0 表示该层不限。两项都非零时，每会话上限不能超过每实例总上限。首次初始化使用 32 和 512。已有配置保持原值。设置为不限前应核对实例资源余量和数据库负载。旧配置中的 `per_user` 值作为会话上限读取，下次保存时写入 `per_session`。超限的新连接返回 HTTP 429，原有连接会继续使用。

Web 发布所在实例立即使用新值。CLI 与 Web 共用同一文档、修订历史和审计，运行中的实例通常在 5 秒内读取 CLI 或其他实例发布的值。

```bash
cyberspace-mapping-server --config ./config.toml sse show
cyberspace-mapping-server --config ./config.toml sse set --per-session 24 --per-instance 768
cyberspace-mapping-server --config-source env sse set --per-session 24
```

`sse set` 至少指定一个上限，可选传入 `--change-reason`。省略的字段保留当前值。

## 登录保护配置

`human_verification` 复用配置及修订表，通过独立的 `GET/PUT /api/config/human-verification` 管理，页面入口为“设置 → 登录保护”。它不属于上面的通用运行配置接口，写入字段使用 `expected_revision`、`document`、`secret_key`、`clear_secret` 和 `change_reason`。

TOML/env 只初始化缺失记录；保存后的数据库记录优先。Secret 使用 `server.encrypt_key` 进行 AES-256-GCM 加密，接口只返回 `secret_key_configured` 状态。留空保留，显式清除或填写新值才变更密钥。完整配置、修订和审计在同一事务中保存，并检查 revision，冲突返回 409。

每次新的登录页、公开配置和密码登录都读取数据库权威版本，各实例按版本复用已校验的验证器，不需要轮询或重启。读库失败、记录丢失或配置无效时拒绝新的登录，不回退到旧的关闭策略。已开始的请求使用该请求取得的配置，已登录会话沿用原规则。完整字段、CSP 和停用步骤见[登录人机验证](HUMAN_VERIFICATION.md)。

## 单点登录草稿

管理员可在“设置 → 单点登录”维护一个 OIDC 客户端草稿。写入需要有效 Session、CSRF 和用于 SSO 配置的近期身份验证。草稿与修订保存在 `runtime_configuration` 和 `runtime_configuration_revision`，当前生效修订为空，登录入口处于关闭状态。

`GET /api/config/sso` 返回当前草稿和修订号。`PUT /api/config/sso` 接受 `document`、`expected_revision` 和 `change_reason`。用 `PUT /api/config/sso/secret` 独立更新密钥，字段为 `secret`、`expected_revision` 和 `change_reason`。两个写入口都在同一事务内保存修订和审计。预期修订不匹配时返回 409。`GET /api/config/sso/revisions` 返回最近 50 个修订。

`document` 包含 `display_name`、`issuer`、`client_id`、`client_authentication`、`redirect_uri`、`web_origin` 和 `session_ttl_seconds`。客户端认证支持 `client_secret_basic` 和 `client_secret_post`。回调使用准确的 HTTPS 地址，路径为 `/api/auth/oidc/callback`。`web_origin` 填写公开前端的 HTTPS origin。会话上限可填 60 至 28800 秒。Issuer 和回调地址按照 OIDC 规范分别保存。 [OpenID Connect Discovery](https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata)

密钥使用 `server.encrypt_key` 加密后保存在 `sso_client_secret`。读取和历史仅包含密钥版本号。更改 issuer 或客户端 ID 后需为新草稿设置密钥。`POST /api/config/sso/validate` 接受可选的 `revision`，检查指定草稿的字段和密钥能否解密。此操作在本地完成。

服务端 CLI 通过 `--config` 或 `--config-source env` 连接同一 PostgreSQL。命令结果以 JSON 写到标准输出，诊断日志写到标准错误。`sso set` 的文件是上述 `document` 对象。下例的修订号应使用上一次读回的值。

```sh
cyberspace-mapping-server sso show --format json
cyberspace-mapping-server sso set --file /path/to/sso.json --expected-revision 1 --reason 'Configure OIDC draft'
cyberspace-mapping-server sso secret set --stdin --expected-revision 2 --reason 'Set OIDC client secret' < /run/secrets/oidc_client_secret
cyberspace-mapping-server sso validate --revision 3
cyberspace-mapping-server sso history
```

## 扫描器运行配置

扫描器运行参数是另一套独立配置，按扫描器保存到 `scanner_runtime_configuration` 及其修订表，不属于上面的全局 namespace：

- `GET /api/scanner/{scanner_id}/configuration`：管理员读取配置及应用状态。
- `PUT /api/scanner/{scanner_id}/configuration`：管理员发布扫描器配置。
- `GET /api/scanner/runtime-config?scannerid={scanner_id}`：扫描器使用运行凭据获取下发文档。

前端入口是 `/scanner/{id}/configuration`。本地部署开关、速率限制和任务边界应用规则见扫描器仓库的 `docs/MAINTENANCE.md`“本地部署配置与远程运行配置”。

`report_mail` 在每次报告生成时读取数据库权威文档，读取该配置接口也刷新本实例快照；多实例无需重启即可在新报告中使用已发布配置。归档邮件与图片不会随配置变化而改写。详见 [报告邮件](reports.md#完整邮件与远程趋势图片)。

## 报表渲染模块选择

`report_renderer` 是模块管理服务使用的独立 namespace，复用 `runtime_configuration` 和修订表。它通过 `GET/POST /api/modules/report-render` 管理，不属于通用运行配置保存接口。默认使用 `builtin`，已发布选择在启动时恢复，并每五秒刷新；制品缺失或校验失败不会替换活跃实现。完整制品部署与版本切换见[模块实现](MODULE_RUNTIME_IMPLEMENTATION.md)。
