# 证书透明度域名发现

控制台“域名发现”支持从 crt.sh 搜索种子域及其后代，补充完整证书 SAN，展示证书关联并将选中名称交给现有 DNS 扫描器验证。证书记录不证明资产归属、当前解析或服务存活。

## 发现范围（v2）

发现范围是持续运行的域名资产发现单元，取代旧版 `automatic_target.domain_discovery` 规则；本页其余章节描述的一次性 crt.sh 查询保留为“快速查询”。

### 模型

- **范围（PostgreSQL `domain_scope`）**：名称、所有者、启用状态、修订号与校验后的 `config`（JSONB）：`mode`（`paused` / `discover` / `resolve` / `scan`）、`domains`（根域种子）、`networks`（网段种子）、派生的 `suffixes`、`included_roots`、`network_domains`、`excluded_domains`、`authorized_cidrs`、`excluded_cidrs`、`resolver_id`、`ports`、`modules`（`ct_crtsh`、`local_inventory`、`dns_graph`、`tls_san`、`bruteforce`、`permutation` 的开关与周期；后两者默认关闭）、`active`（主动枚举授权确认、字典、QPS、单次查询预算）、`root_inclusion`（默认 `auto`，可选 `auto_passive` / `manual`）、`max_auto_roots_per_day`（默认 1000，范围 1～100000）与 `budget`（深度、复查/复扫/重试周期、批量）。
- **域名资产（Elasticsearch `<dns_record_index>-domain-asset-v1`，权威存储）**：文档 ID 为 `{scope_id}:{domain}`；字段含状态（`candidate` / `resolved` / `unresolved` / `excluded` 等）、来源集合、置信度、深度、首次/最近发现、最近解析、解析地址、CNAME、是否在授权网段、调度时间点。写入使用 `_bulk` 脚本化 upsert，在 ES 内合并来源、保留最早首次发现并重算置信度；不设总量上限。PostgreSQL 不保存逐域名数据。
- **运行**：模块运行复用 `domain_discovery_job`（新增 `scope_id`、`scope_revision`、`module`、`run_trigger`），沿用租约、重试与证据快照。扫描任务通过 `domain_scope_task` 记录，完成后回写资产。

### 被动回流与关联根域

- **`dns_graph`**：读取范围内已有资产（深度 < `budget.max_depth`、非排除）在本地 DNS 记录中的引用：CNAME/NS/MX/SRV 目标、SOA 主名称服务器、HTTPS/SVCB 目标、SPF `include:` / `redirect=`。目标在范围内 → 新资产（深度 = 来源深度 + 1，来源 `dns_graph`）；在范围外 → 取其可注册域（公共后缀表，私有后缀即共享托管不计）作为关联根域。
- **`tls_san`**：读取授权网段与网段种子内当前端点的证书名称（`tls_names`），范围内名称入库为资产（深度 1，来源 `tls_san`），范围外名称的可注册域为强关系关联根域。
- **`web_harvest`**：读取授权网段与网段种子内当前端点已保存的页面内容（`http_body`，每次最多 20,000 个端点），提取 `http(s)://`、`//` 链接的主机名。范围内名称入库为资产（深度 1，来源 `web_harvest`）；范围外名称只在至少 2 个不同端点链接到同一可注册域时记录为**弱**关联根域（页面链接不证明归属，不会被自动纳入），共享基础设施与范围排除之外才记录。不抓取任何新页面。
- **`inventory_query`**（种子 `inventory_queries`，≤10 条、每条 ≤512 字符，保存时按全局搜索语法校验）：以范围所有者的数据可见性（管理员为全局视图，其他用户仅自己的资产）执行这些搜索语句，读取命中端点证书中的名称。范围内名称入库为资产（深度 0，来源 `inventory_query`，权重 50）；范围外名称的可注册域按**强**关系记录，由范围的纳入策略处理——语句由所有者书写，视为对归属的声明，请确保只命中属于自己的资产。只有配置了查询时才调度。仅配资产查询而没有根域/网段的范围是合法的，范围随关联根域纳入逐步形成。
- **`reverse_ptr`**（主动，需网段种子）：对 `networks` 的每个地址做 PTR 反向解析。IPv4 按 /24 切块（更小的网段保持原样）、IPv6 仅支持 /120 及更小（更宽的网段被跳过并在运行摘要标记截断），完全落入 `excluded_cidrs` 的块被丢弃；每个 `dns_enum` 任务（`mode=ptr`，≤8 块、≤2048 个地址）以对应反向区（`in-addr.arpa`/`ip6.arpa`）为 `dns_targets`，受 QPS 与单次查询预算约束。命中的主机名范围内入库为资产（来源 `reverse_ptr`），范围外名称的可注册域按**强**关系（其地址落在种子网段）交给纳入策略。SQL 守卫对此类任务只放行反向区目标。
- **关系强度**：强 = 同证书 SAN 位于范围网段内；CNAME/NS/MX/SRV/SOA 目标本身解析到范围网段；根域下已有名称解析到范围网段。弱 = 仅 SPF/HTTPS 引用或目标未落在范围网段。
- **纳入策略**（`root_inclusion`）：`auto`（默认）自动纳入强关系根域；`auto_passive` 同样纳入但标记 `passive_only`（主动模块不对其运行）；`manual` 全部等待人工。自动纳入还需：根域不在内置/全局共享基础设施表（CDN、云厂商、邮件/DNS 托管、PKI 等；运行时命名空间 `domain_discovery` 的 `shared_infrastructure` 可追加）、不在范围排除与全局 DNS 排除中、深度不超过 `max_depth`、24 小时内自动纳入数不超过 `max_auto_roots_per_day`（超出者标记 `daily_quota` 并保持待处理）。
- 自动/人工纳入只扩大发现与解析边界，**不提升修订号**（在途任务仍然有效），端口扫描仍要求 IP 落在范围授权网段。撤销会把根域移出 `included_roots`、提升修订号（作废在途作业与任务）并把该后缀下资产置为 `excluded`；再次纳入时恢复。
- `GET /api/domain-scopes/{id}/related-roots?status=`、`POST /api/domain-scopes/{id}/related-roots/{root}`（`{"action":"include"|"ignore"|"revoke"}`，审计 `domain_related_root.*`）。表单保存（PUT）不会改动已纳入的关联根域。

### 主动枚举（字典爆破与变异）

- **授权**：`modules.bruteforce` / `modules.permutation` 默认关闭；保存配置与任务生成时还要通过 `ensure_scan_authorized`。仅对范围后缀内的父域查询。
- **字典**：内置精简字典（`source/wordlists/subdomains-small.txt`，约 600 个标签）或用户上传（`POST /api/discovery-wordlists?name=`，请求体为每行一个 DNS 标签的 UTF-8 文本，≤20 MiB / 200 万行，非法行整体拒绝；按规范化内容的 SHA-256 去重；`GET` 列表、`DELETE` 仅上传者与管理员且被范围引用时返回 409）。`active.wordlist_id` 为空即内置字典。
- **`bruteforce`**：按后缀拆成每任务 ≤2,000 个标签的 `dns_enum` 扫描任务；**`permutation`**：对已有资产的标签生成环境词前后缀、数字邻居与环境子标签变体（排除已知名称与排除域名），按后缀分组为 `names` 模式任务。每次运行受 `active.max_queries_per_run`（默认 200,000，每名按 A+AAAA 计 2 次，另含每任务 3 个泛解析探测）与 100 任务上限约束，超出标记 `partial`；每任务 `max_qps`（默认 100，≤1000）。
- **执行与回收**：任务以 `dns_enum` 档位派发给声明该能力的扫描器（无可用扫描器/队列满时作业重试）。扫描器随机探测泛解析并丢弃完全落入泛解析答案的命中，只上传真实命中；服务端放行父域之下的任意名称。任务完成后调度器按 `last_task_id` 取回命中，写为资产（来源 `bruteforce` / `permutation`，置信度随解析成功提高）并直接回写解析结果。
- 与计划的差异：字典切片随任务内联下发（不再提供扫描器下载接口）；泛解析探测与过滤只在扫描器内完成，服务端不保存 `domain_wildcard_zone`；AXFR、PTR、`web_harvest`、`nsec_walk` 与扫描器本地 `dns.enum_*` 开关尚未实现。

### 生命周期与变化

- 资产的 `status_changed_at` 记录每次状态迁移（新建、解析成功、连续 3 次无法解析后的 `unresolved`、排除/恢复、`stale`），`diff` 接口据此回答"新增了什么、什么消失了"。
- 超过 `budget.stale_days`（默认 30，1～3650）未被任何来源看到且不是 `resolved`/`excluded` 的资产由调度器每 30 分钟扫描一次标记为 `stale`。

### 变化通知

- 调度器每个范围至多每小时汇总一次窗口内的"新增域名"（`first_seen_at` 落在窗口内且未被排除）与"失联域名"（窗口内迁入 `unresolved`/`stale`、此前解析成功过、窗口前已存在），发出一条 `domain.change` 事件，列出最多 20 个样例及总数；没有变化不发事件。
- 范围创建后 24 小时为预热期，只推进窗口水位不发通知，避免首次发现把种子衍生的名字全部播报。水位 `domain_scope.change_notified_at` 与事件去重键同事务提交，重启或多实例不会重复通知。
- 事件复用资产监控邮件模板（规则名为范围名），站内收件人为范围所有者，类别为“监控”，深链为范围工作台“变化”标签。外部渠道须订阅 `domain.change` 且最低级别为 info。悬挂 CNAME（疑似子域接管）通知尚未实现。

### 命令行

`cyberspace-mapping-server domain-scope list [--json]`、`show <ID>`、`run <ID> [--module <M>…]`、`roots <ID> [--status S]`、`wordlists`。仅需 PostgreSQL；`run` 只排队作业，由运行中的服务器执行并写入审计（`actor=cli`）。

### 调度

`domain-scope-scheduler` 每 5 秒运行（会话级 advisory lock 保证单实例）：撤销修订已变化的作业与任务 → 清理已删除范围的资产 → 应用新修订的种子与排除 → 回写已完成任务 → 按周期排队模块作业 → 为到期资产生成 DNS 解析任务（`dns_records`）→ 为授权网段内已解析资产生成端口扫描任务（`port_only`）。任务以范围所有者身份创建，`generation_strategy='domain_scope'`；`dns_scan_task_enabled` 在领取、续租与入库时校验范围修订、模式、域名边界与 IP 授权（范围授权网段 ∩ 平台 DNS 后续扫描策略）。全局上限由运行时命名空间 `domain_discovery` 管理（运行策略 → 域名发现全局限额，保留 30 个历史版本）：`enabled` 总开关、`max_active_runs`（1–64，默认 8）、`max_active_dns_tasks` / `max_active_port_tasks` / `max_active_enum_tasks`（1–1000，默认 100）、`tasks_per_tick`（1–100，默认 8）与 `shared_infrastructure`（追加的共享基础设施域名，≤1000）。调度器与模块作业每轮直接读取已发布文档，下一轮生效；文档无效时回退内置默认值。

### 权限

所有者管理自己的范围（需 `allows_automatic_scan`，即管理员或旧版普通用户）；解析/扫描模式保存与生成任务时均校验扫描授权。`search_all_data` 可查看全部范围与资产列表，`read_all_assets` 可查看他人范围的资产详情，修改他人范围仅限管理员。受限用户在具备 `read_results` 时可只读访问。

### 旧版配置下线

旧规则通过兼容版本的启动迁移导入发现范围，完成后会在 `domain_scope_migration` 写入 `legacy_automatic_domain`。使用过旧策略的实例需要在切换到移除兼容代码的后端前完成这一步，让旧作业和扫描任务结束，并核对迁移后的范围和资产。

新版后端启动并更新 DNS 任务校验后，可手动执行 [`retire_automatic_domain.sql`](../source/database/retire_automatic_domain.sql)。脚本在同一事务内核对迁移标记、待处理或运行中的旧任务、两张旧表的行数，再删除旧配置键、SQL 函数、表和索引。脚本遇到未完成任务或非空旧表时会回滚。已迁移的范围、历史作业和配置修订可继续查询。

### API

- `GET/POST /api/discovery-wordlists`、`DELETE /api/discovery-wordlists/{id}`（字典管理）。
- `GET/POST /api/domain-scopes`；`GET/PUT/DELETE /api/domain-scopes/{id}`（PUT 需 `revision`）。
- `POST /api/domain-scopes/{id}/runs`（`modules` 可选）；`GET /api/domain-scopes/{id}/runs`；`GET /api/domain-scopes/{id}/overview`。
- `GET /api/domain-assets/search?q=&scope=&sort=&order=&after=&size=` 支持 `domain`、`domain.suffix`（名称后缀）、`suffix`（所属根域）、`label`、`status`、`source`、`confidence`、`depth`、`first_seen`、`last_seen`、`last_resolved`、`ip`（地址或网段）、`cname`、`authorized`、`scope`。`after` 使用上一页返回的 `next`。字段可带 `domain_asset.` 前缀。搜索页的“域名资产”模式调用该接口。 [查询语法](SEARCH_SYNTAX.md#10-域名资产搜索)
- `GET /api/domain-scopes/{id}/assets/{domain}`；`POST .../assets/import`（1～10000）；`POST .../assets/resolve`（1～500）。
- `GET /api/domain-scopes/{id}/diff?since=`（`24h`/`7d`/`2w` 或 RFC 3339，最多回溯 90 天）：返回新增资产、状态变化与消失（`unresolved`/`stale`）资产，各最多 200 条与总数。
- `GET /api/domain-scopes/{id}/export?q=&format=csv|json`：按查询语法同步导出，最多 50,000 行（超出时响应头 `X-Export-Truncated: true`），写入审计 `domain_scope.export`。
- `GET /api/domain-scopes/{id}/related-roots`、`POST …/related-roots/{root}`、`GET/POST /api/discovery-wordlists`、`DELETE /api/discovery-wordlists/{id}`。
- SSE：`/api/domain-scopes/events`、`/api/domain-scopes/{id}/events`。

迁移脚本 `source/database/migrate_domain_scope.sql` 幂等。PostgreSQL 集成测试：`STORAGE_TEST_DATABASE_URL=... cargo test --lib domain_scope -- --ignored`。

## 使用

1. 输入明确种子域，默认不向上扩大到注册域。例如 `api.example.com` 只查询该名称和其后代。
2. 勾选“补充完整证书与关联域名”后，按返回证书 ID 获取证书并解析 DNS SAN。搜索 JSON 的 name_value 仅是查询匹配名称，页面不会把它当成完整 SAN。
3. 后台作业完成后查看域名、子域名、同证书关联或证书通配模式。每条名称均能关联证书来源；域名链接仅查看当前用户已有完整 SAN 证据，不自动请求外部服务或递归发现。
4. 选择最多 500 个具体域名执行“DNS 验证”。任务为现有 dns_records profile；通配模式不能直接提交，命中域名排除规则的目标禁止提交。重复提交同一作业中的域名复用已有任务。解析记录和状态在对应任务详情中查看。

后端访问固定的 `https://crt.sh/`，校验 TLS 证书并禁止重定向。管理员可在「域名发现 → 设置 → 域名发现出站代理」配置和测试连接。快速查询和发现范围的 crt.sh 模块使用同一配置，默认跟随全局网络代理；全局使用系统代理时读取服务进程环境。可选直接连接或指定 HTTP、HTTPS、SOCKS5、SOCKS5H 代理。代理认证信息加密保存，指定代理失败时不会回退直连。DNS 验证仍由支持 dns_records 的扫描器执行。

## 关系与完整性

- 子域名按点标签边界判断；相似后缀不是子域。
- 同证书关联只来自解析出的完整 DNS SAN；不按相同签发者、共享 IP 或相同组织字段推断归属。
- `*.example.com` 单独显示为证书通配模式，不展开虚构主机；去掉通配符后的名称也不会被当成已发现主机。
- 证书有效期、查询时间、DNS 观测时间是不同维度。过期证书仍能提供历史线索，不表示域名失效。
- 部分源查询或证书补充失败会显示 partial，已有结果可查看。数量截断、SAN 补充失败和上游错误单独展示；不会宣称是完整域名清单。

## 预算与恢复

每个用户最多 3 个活动作业、每小时 20 次新作业，全局最多 100 个活动作业。进行中的同种子同模式作业会复用；成功/部分结果默认缓存 24 小时；强制刷新仍有 5 分钟同查询冷却。每个作业内并行发出根域和子域搜索，取得证书 ID 后按并发上限下载证书。外部查询共享 100 秒作业预算，租约 3 分钟，最多尝试 3 次，按次数乘 30 秒退避。重启后过期租约可以恢复。

在「域名发现 → 设置 → 证书透明度」调整 crt.sh 并发和响应上限。通用发现和证据上限仍在「运行策略 → 扫描与解析 → 发现与证据上限」配置。网页和 CLI 使用同一数据库、校验和修订历史。

| 参数 | 默认 | 范围 |
| --- | ---: | ---: |
| 单次发现的去重名称数 `discovery_names` | 10,000 | 1–20,000 |
| 每份快照的证书 SAN 名称总量 `certificate_names` | 20,000 | 1–40,000，至少等于 `discovery_names` |
| 每个 crt.sh 搜索 JSON 响应大小 `ct_response_mib` | 32 MiB | 1–64 MiB |
| 每个 crt.sh 搜索响应的处理行数 `ct_source_rows` | 50,000 | 1–100,000 |
| 每份快照的证书记录数 `ct_certificates` | 1,000 | 1–2,000 |
| 每个作业的 crt.sh 请求并发数 `ct_concurrency` | 8 | 1–16 |
| 单条系统线索或 Web 技术栈证据摘录 `evidence_excerpt_bytes` | 1,024 字节 | 128–4,096 字节 |

```sh
cyberspace-mapping-server --config ./config.toml limits show
cyberspace-mapping-server --config ./config.toml limits set --ct-response-mib 48 --ct-certificates 1500 --ct-concurrency 8 --change-reason '扩大域名发现快照'
cyberspace-mapping-server --config ./config.toml limits reset
docker compose exec server /opt/cyberspace-mapping/bin/cyberspace-mapping-server --config-source env limits show
```

每个作业在首次领取时固定上限，重试沿用该快照。新设置对后续领取的作业和后续技术证据处理生效。完成结果仍可按作业查询。需要用更高预算重新发现时，新建或强制刷新作业，仍受现有冷却约束。

请求并发数设为 1 时串行请求。勾选补充完整 SAN 时，每个作业最多下载 100 张证书，每张最多 1 MiB。超过下载上限的证书仍保留搜索结果。每个候选域名最多附带 50 条证书引用。证书关系最多合并最近 20 个匹配快照，并采用当前证书记录、名称和 SAN 预算。部分结果会标记触达的上限。自动库存枚举分批读取，只有完整结果才能清理消失的候选。

## 存储与权限

PostgreSQL 的 domain_discovery_job 保存作业、所有者、租约、配额和摘要；domain_discovery_dns_target 保存 DNS 提交的幂等关联。Elasticsearch 的 `<dns_record_index>-discovery-v1` 保存有界作业证据快照，以作业 UUID 为文档 ID，记录所有者、种子、名称、证书指纹和完整性。证据独立于 DNS RR 索引，不能制造 DNS response 或 TTL。ES 写入使用尝试次数的外部版本，防止过期执行覆盖新尝试；完成状态在写入后更新。取消后的结果不会通过作业读取接口公开。

这是首版的有界快照模型，不引入图数据库。关系查询在用户拥有的已完成作业范围内聚合；管理员也默认只读取自己的发现。公开 CT 证据不会扩大内部扫描结果的可见范围。所有写接口沿用登录和 CSRF 保护，创建与 DNS 提交写入审计。外部错误只保留固定分类。

初始化 SQL 与 `source/database/migrate_domain_discovery.sql` 均幂等。备份需要同时保留 PG 作业元数据与 ES 证据索引；只恢复 PG 时，已完成作业的证据读取会报告不可用，不伪造空结果。首版不自动清理历史证据，运维可按作业/证据关联制定保留策略。

## API

- POST /api/domain-discovery/jobs：seed、include_related、refresh；返回 job 与 reused。
- GET /api/domain-discovery/jobs：当前用户最近 100 个作业。
- GET /api/domain-discovery/jobs/{id}：作业摘要。
- `GET /api/domain-discovery/jobs/{id}/results` 返回证据、排除项和已提交的 DNS 任务。`page=0` 启用每页 100 条的分页，支持 `search` 和 `relation`，返回 `pagination`、当前页名称及证书元数据。`certificate_id` 与 `page` 可按页读取该作业证书的名称。省略分页参数可读取完整快照。支持 `truncation_reasons` 的作业会同时返回触达的预算。
- POST /api/domain-discovery/jobs/{id}/cancel：取消排队或执行中的发现；不能撤回已发出的外部查询。
- POST /api/domain-discovery/jobs/{id}/dns-tasks：domains 数组，1–500 项，必须属于该作业的具体发现名称。
- GET /api/domains/{domain}/relations：当前用户已存域名及其子域的已有证书关系，返回来源作业与完整性；根域本身不在 SAN 时仍能展示已发现的子域。

## 验证

Rust 测试覆盖匹配身份与完整 SAN 的区别、子域边界、通配模式、跨域证据、大小限制和用户隔离；PostgreSQL 测试使用独立 schema。前端工具测试覆盖排除、通配项、重复提交和 500 项选择上限。实际部署仍需确认 crt.sh 可访问性及来源限流；本地 fixture 不能证明外部服务当前可用。

## 作业结束通知

快速发现创建作业支持 `notify_on_completion`（默认 false）。开启后，成功、部分完成、失败或取消均给作业所有者发送一条站内任务通知，链接直接打开对应发现作业；用户的站内接收偏好仍生效。通知事件与 `notified_at` 同事务写入，按作业 ID 去重，后台每轮最多处理 20 个已结束作业。复用进行中的作业会更新其通知选项；复用已结束结果不会重新发送历史通知。关联根域支持选择当前页、批量纳入/忽略/撤销；逐项沿用服务端权限检查和审计，失败时保留未处理的选择。

任务详情结果改为端口记录游标分页（默认 20 条，按 IP 分组显示当前页）；DNS 对比按问题分组游标分页，漏洞结果独立游标分页。详情页不建立 SSE 连接，运行中的逻辑任务每 10 秒查询当前页。任务结束后，若所选执行的资产投影仍在等待、运行或重试，或当前页 Web/OS 识别仍待完成，则继续同频率刷新；这些更新全部完成后停止。页面隐藏时暂停请求，离开页面后清理刷新计时器；其他页面或执行的结果可切换查看，亦可手动刷新。
