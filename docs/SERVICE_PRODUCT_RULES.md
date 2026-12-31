# 服务产品规则包

[服务产品识别](SERVICE_PROTOCOLS.md#服务产品识别) · [搜索语法](SEARCH_SYNTAX.md)

服务端统一管理 TLS 证书、HTTP 管理页、JARM 参考样本和需要关联证据的专用判定。规则保存在 PostgreSQL，启动时加载已发布版本；Web 编辑先保存草稿，发布后无需重启，默认只影响新进入识别流程的数据。扫描器继续只负责采集证据。

## 统一规则库与 Web 管理

管理员进入 **设置 → 识别规则**，可筛选、增加、修改、停用或移除规则，下载单条规则或完整规则包。JARM 有独立表单，证书和 HTTP 规则支持匹配条件 JSON；专用判定器支持修改说明名称、HTTPS 引用来源和启停状态，其字段关联条件由程序执行。

操作顺序：**编辑或导入 → 校验／样本回放 → 保存草稿 → 发布规则**。保存草稿不会影响识别。发布前显示新增、修改和移除数量，并用 radio 选择应用范围，默认「只影响最新」；发布递增 `ruleset_revision`，生成完整包 SHA-256。一次识别固定使用同一内存快照，在途识别继续使用原版本。其他服务实例约每两秒只检查版本及摘要，变化时才读取并编译完整规则包；页面的「当前实例已加载」只表示处理该请求的实例，不能代替全实例健康检查。

草稿使用 `generation` 检查并发修改。发生冲突时先下载本地草稿，再重新加载，避免覆盖其他管理员的修改。版本历史保留发布人、时间、说明和完整内容；「载入草稿」仅替换草稿，检查后再次发布，恢复内容会获得更高的新版本号。

完整包导入会替换草稿；单条下载使用 `{ "group": "rules|jarm_rules|native_rules", "rule": {...} }` 片段，重新导入时追加至对应分类，重复 ID 会被拒绝。要更新已有规则，使用编辑或完整包导入。规则包上限 512 KiB。Web 回放上传上限 1 MiB，最多 256 个样本，格式沿用本文后面的离线回放格式。离线 CLI 回放文件上限仍为 16 MiB，同样最多 256 个样本。

### 首次导入与启动加载

首次启动从 `[product_rules].file` 指定的文件导入；未指定则使用随程序提供的默认包。相对路径以配置文件目录为基准；环境变量 `NM__PRODUCT_RULES__FILE` 的相对路径以工作目录为基准。首次导入文件缺失或校验失败会阻止启动。

规则库初始化后，数据库成为唯一持久化来源。重启加载数据库已发布版本，配置文件不会再次覆盖 Web 修改，程序升级也不会自动覆盖用户规则。升级默认规则时，在测试环境导出新版默认包，合并到现用完整包后导入、回放并发布。需要数据库备份覆盖规则库和版本历史。

结构初始化新增 `product_rule_version`、`product_rule_library` 和 `product_rule_backfill` 三张表，服务启动自动执行幂等 SQL，无需单独手工迁移。SQL 源文件为 `source/database/migrate_product_rules.sql`，也纳入全新数据库初始化脚本。

### 发布模式与存量更新

| 发布页 radio | 行为 |
| --- | --- |
| **只影响最新（默认）** `new_only` | 仅新进入服务端识别流程的数据使用新规则，不创建存量任务 |
| **更新已有识别结果** `existing` | 更新当前资产索引的服务识别结果，包括此前未命中的服务；不更新历史任务投影 |
| **手动更新所有** `all` | 更新当前资产及历史任务索引中的全部服务识别投影 |

「所有」指实际保存识别结果的投影，不是重新遍历每一条不可变原始观测。已不被任何投影引用的旧观测不会影响已保存结果，因此不需要读取。详情保持保存时的结果和规则版本，规则过期仅标记 `stale`，不会在打开页面时偷偷按新规则重算。极旧的无识别元数据记录保留随程序提供的基线规则兼容读取，不使用新发布的用户规则。

选择 `existing` 或 `all` 后发布会明确创建后台任务；没有草稿变更时，也可点击「按已发布版本更新存量」，使用所选模式重新执行。发布应用范围不会成为下一次发布的默认值。

同一观测的重传或默认投影重放也保留已保存的识别结论，不会因为评估器或规则版本升高而改写结果。
新的服务观测照常使用当前规则；显式选择 `existing` 或 `all` 的任务通过独立写入路径更新结果。
Web/系统内置识别队列同样停止自动历史补录，详见 [技术栈维护](WEB_DETECTION_DEVELOPMENT.md#队列存储与更新)。

首次初始化规则库不创建回填任务。升级时取消旧实现遗留的自动全量任务，只有用户明确选择的任务才执行。升级需同时更新所有服务端实例，避免旧进程继续使用原自动回填逻辑。新版本发布将旧版本任务标记为已替代，避免多个版本反复遍历。

更新使用独立后台 worker，与正常扫描投影分开调度，单任务通过数据库租约保证多实例协作。每页默认 512 条投影（可选 64–2000），页间隔通过数据库在各实例之间共同执行，默认 100ms（可选 0–10000ms）。较大的页面与更短间隔可能提高吞吐，同时增加 ES 压力。页大小、间隔均可在发布页配置。

性能路径：PIT + `_shard_doc` 分页、关闭总数统计，使用索引中的 `product_rules_stamp` 跳过已更新结果；只取投影所需字段。每 64 个引用批量 `_mget` 或 `ids` 查询获取证据，允许两个取证批次预取，复用同页相同证据的识别结果；仅缺少观测引用的旧数据走批量 `_msearch` 兼容路径。普通结果不进行逐条 PG 查询或额外唯一性查询。写入按 `projection_bulk_max_bytes` 限制拆分，继续使用既有 Bulk 并发和重试预算。

任务按服务观测时间字段分成 32 个稳定切片，分页检查点保存到 PG。PIT 过期时只重开未完成切片；已有更新由版本标记及脚本保护跳过，不会因合并段或重启沿用失效的 `_shard_doc` 游标。可以暂停、继续、取消；当前已发出的批次可能完成，已更新结果保留。重新开始会生成新的 `run_id`，旧任务操作不能控制新任务。

页面显示检查的投影数量、实际更新数量、跳过数量和最近错误；重试可能再次检查部分投影，因此检查数不是独立观测总数。证据缺失、歧义或单条更新超出字节上限时跳过。原始数据、OS/Web 富化、挖矿确认及原观测时间均保留。ES 未就绪时任务等待；搜索经过 ES 自然刷新后可见，不为每页强制刷新。

完整离线索引重建继续使用独占存储运行锁，并校验规则版本及摘要。

### 管理 API

`mode` 接受 `new_only`、`existing`、`all`；单独启动存量任务只接受后两者。发布省略模式时默认 `new_only`，页大小默认 512，页间隔默认 100ms。

所有接口均要求管理员，写操作沿用会话与 CSRF 校验，草稿保存、发布和恢复记录统一审计。

| 方法与路径 | 行为 |
| --- | --- |
| `GET /api/product-rules/status` | 轻量发布版本、generation、当前实例摘要及任务进度，不包含正文、草稿或版本历史 |
| `GET /api/product-rules` | 已发布包、草稿、generation、最近 100 个版本、当前实例摘要、应用模式及任务进度 |
| `PUT /api/product-rules/draft` | `{generation, document: "完整 JSON 文本", reason}`；校验并保存草稿 |
| `POST /api/product-rules/validate` | `{document: "完整 JSON 文本", fixtures?: [...]}`；校验或回放，不写入 |
| `POST /api/product-rules/publish` | `{generation, reason, mode?, page_size?:512, delay_ms?:100}`；默认不回填，版本由服务器递增 |
| `POST /api/product-rules/restore/{revision}` | `{generation, reason}`；历史内容载入草稿，仍需发布 |
| `GET /api/product-rules/download` | 下载生效完整包；可指定 `revision` 或 `draft=true` |
| `POST /api/product-rules/backfill` | `{revision, mode, page_size?:512, delay_ms?:100}`；为当前发布版本创建或重新开始更新 |
| `POST /api/product-rules/backfill/{pause,resume,cancel}` | `{revision, run_id}`；控制当前任务，过期操作返回 409 |

## 本次扩充的内置规则

规则包修订为 **15**（判定器修订为 **9**）。默认包包含 30 条声明式条件规则（覆盖 TLS 叶证书、HTTP 管理页、HTTP 响应、TCP Banner 与 C2 专项探测）、14 条 JARM 参考规则和 5 条受控专用判定配置。其中 Sliver mTLS 要求同 SNI 证书与 JARM；已命中的 Cobalt Strike 与 Sliver 候选还可由 `c2_cobalt_http`（NanoHTTPD 404 线序轮廓）和 `c2_sliver_mtls`（空 CA `CertificateRequest`）只读专项探测附加佐证。已经使用数据库发布规则包的实例可合并、发布新版规则，并按需处理历史观察。

| 产品 ID | 规则 ID | 适用证据 |
| --- | --- | --- |
| `metasploit` | `metasploit_default_self_signed_leaf` | Metasploit 默认自签名叶证书（`CN=MetasploitSelfSignedCA`，同时可由历史 Metasploit JARM 样本佐证） |
| `darkcomet` | `darkcomet_default_v51_banner` | DarkComet v5.1 默认服务端首包 TCP Banner（RC4 加密 `IDTYPE` 对应的 12 字节 ASCII 十六进制 `BF7CAB464EFB`） |
| `viper` | `viper_management_html` | Viper Web UI 标题 `VIPER`、`body > div#root` 与同源 UmiJS 脚本／样式资源组合 |
| `havoc` | `havoc_ws_active_probe` | 授权启用的 `c2_havoc_ws` 只读 WebSocket 探测返回的 `X-Havoc: true` 或 `X-IsHavocFramework: true` 响应头 |
| `gophish` | `gophish_management_html` | GoPhish 管理登录页标题、`/images/logo_purple.png`、用户名/密码与 `csrf_token` 表单组合 |
| `gophish` | `gophish_admin_http_response` | 同一 HTTP 响应中同时存在 `Server: gophish` 与 `gophish` Cookie 名称（不保留 Cookie 值） |
| `havoc` | `havoc_default_http_headers` | Havoc C2 默认监听配置响应头 `X-Havoc: true` 或 `X-IsHavocFramework: true` |
| `pupy` | `pupy_observed_leaf` | Infoblox 研究确认的历史 Pupy RAT TLS 叶证书 SHA-256 |
| `withsecure_c3` | `withsecure_c3_management_html` | 已发布的 C3 Web Controller 页面构建。标题、脚本禁用提示、挂载节点及构建入口来自同一份完整 HTML |
| `poshc2` | `poshc2_default_leaf` | 默认自签名叶证书，两侧 DN 含上游的完整字段组合 |
| `caldera` | `caldera_legacy_management_html` | 4.x 默认标题、Logo 和表单结构 |
| `caldera` | `caldera_magma_management_html` | 5.x Magma 标题、挂载节点、同源图标和模块脚本路径 |
| `hookbot` | `hookbot_management_html_icon` | 面板标题及该观察中同源 favicon 的公开样本摘要 |
| `supershell` | `supershell_management_direct_html` | 直接返回的 200 登录页，匹配标题、表单元素、Logo 和登录脚本 |
| `adaptixc2` | `adaptixc2_docker_default_leaf` | 上游 Docker 模板的默认自签名证书和两侧 DN 组合 |
| `deimosc2` | `deimosc2_management_html` | 管理页专有标题、挂载节点及同源图标结构 |
| `brute_ratel` | `brute_ratel_observed_leaf` | Unit 42 研究公布的历史叶证书 SHA-256 |
| `covenant` | `covenant_management_html` | 默认管理页标题、挂载节点和 Covenant 专用样式及 Blazor 资源 |
| `nimplant` | `nimplant_management_html` | 上游发布页面标题（忽略 ASCII 大小写）、同源双 favicon 和 Next.js 页面结构 |
| `merlin` | `merlin_legacy_distributed_leaf` | 上游 v0.6.4 源码校验的历史测试叶证书 SHA-1 |
| `sliver` | `sliver_mtls_listener_profile` | 公开 mTLS JARM 与同 SNI 下的空颁发者、ECDSA、两年或三年有效期等叶证书模板 |

Caldera 以同一个产品 ID 展示两个版本的界面。Covenant 模板所用的单个 `<base href="/">` 保持同源，其他 `base[href]` 使页面退出匹配。Brute Ratel 和 Merlin 规则只覆盖特定历史叶证书。产品候选用于核实端口上的部署证据。

Pupy 的匹配范围限于公开样本中的叶证书。WithSecure C3 的匹配范围限于对应页面构建，改版后可能需要补充样本。规则使用已有 TLS 或 HTTP 观察，保留可回放的样本及其近似反例。[回放样本](examples/product-rules-fixtures.json)

## 导出、校验和启用

```bash
cyberspace-mapping-server product-rules export > builtin-product-rules.json
cp builtin-product-rules.json product-rules.json
# 修改 product-rules.json，并增加 ruleset_revision
cyberspace-mapping-server product-rules validate --file product-rules.json --against builtin-product-rules.json
cyberspace-mapping-server product-rules test --file product-rules.json --fixtures docs/examples/product-rules-fixtures.json
```

三个子命令可离线运行。省略 `--file` 时校验或回放内置包。在后续修改时，`--against` 使用上一份实际启用的规则包。离线校验输出修订号、条数和原始文件字节的 SHA-256。Web 导入会规范化 JSON，数据库保存规范化后的完整包及摘要，核对运行摘要时应下载对应的已发布包。修改文件内容时应增加修订号，包括回退到先前条件的情况。

```toml
[product_rules]
file = "product-rules.json"
```

首次导入时，相对路径以配置文件所在目录为基准。环境模式使用 `NM__PRODUCT_RULES__FILE`，相对路径以进程工作目录为基准。容器可只读挂载导入文件。省略配置或使用空字符串时以默认包初始化。首次导入使用完整包内容，保留现有条件时需一并放入文件。仅首次导入时，文件缺失或校验失败会阻止启动；之后始终加载数据库已发布版本。

已有规则库可从新版服务端导出默认包，将需要的规则合并到现用包，再在 Web 导入、校验和发布。v11 的 `landing_path` 条件由新版服务端解析。[RAT 证书范围](SERVICE_PROTOCOLS.md#rat-默认证书) · [Supershell 管理端](SERVICE_PROTOCOLS.md#supershell-管理端)

服务启动和运行时加载的 `ProductRulesLoaded` 事件记录数据库来源、修订号和摘要；Web 详情可核对加载状态。详情的 `product_identification.ruleset_revision` 与 `ruleset_sha256` 可核对实际执行过的规则包。

## 自定义 JARM 规则

在同一 JSON 的顶层添加可选的 `jarm_rules`。以下片段表示一条含两个指纹的参考规则。示例指纹用于说明格式，实际配置应填写已采集的完整指纹。

```json
{
  "jarm_rules": [
    {
      "id": "lab_gateway_tls",
      "name": "实验室网关 TLS",
      "fingerprints": [
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
      ],
      "source_url": "https://inventory.example/jarm/lab-gateway",
      "corroborates": ["sliver"]
    }
  ]
}
```

| 字段 | 含义 |
| --- | --- |
| `id` | 稳定的规则 ID，与包内产品规则、其他 JARM 规则和专用判定器共享校验 |
| `name` | 端口详情显示的名称，最多 160 字节 |
| `fingerprints` | 1 至 32 个完整的 62 位十六进制指纹，匹配时统一为小写。拒绝全零和重复指纹（包括停用规则） |
| `source_url` | 可选的无凭据 HTTPS 引用链接 |
| `corroborates` | 可选的 C2 产品 ID 列表，最多 16 个。可引用同一规则包的 C2 产品，以及内置代码识别的 `cobalt_strike`、`asyncrat_family`、`qakbot` 和 `sliver` |

一个规则包最多包含 256 条 JARM 规则，默认的 14 条历史样本也在此列表内。成功采集的指纹精确命中时，端口详情显示「自定义 JARM 线索」。省略 `corroborates` 时，规则独立提供线索。已有候选与 JARM 来自同一次服务观测，且证据中的非空 SNI 一致时，指定的候选才额外记录一条 JARM 佐证。JARM 缺失、部分采集、全部拒绝或成功未命中时，证书和管理页继续按原有证据判定。

Web 可直接新增 JARM，或导入合并后的完整包，校验、保存并发布即可。默认历史样本同样允许编辑、停用和下载。`origin` 为 `builtin` 或 `custom`，决定参考线索的展示标签；`overlap` 可保存研究中的指纹重合数，`evidence_id` 可保留既有佐证证据 ID。修改这些字段不会把 JARM 单独提升为 C2 归属结论。

版本 1 旧包首次导入时自动升级为版本 2，补齐默认历史 JARM 和专用判定器；原 `rules` 和自定义 JARM 保留。版本 2 是完整包，缺失或空的列表不会自动补回默认规则。内置包内容修订为 15，判定器修订为 9。存量结果按摘要和判定器修订识别过期。C2 专项只读探测默认开启，并发上限与块级预算默认不限制（`0`），可通过服务端 CLI `scanner-config set-c2-probe <scanner_id>|--all --enabled true|false` 统一下发，无需手工修改各扫描节点本地配置文件。

## 字段和条件

| 字段 | 含义 |
| --- | --- |
| `schema_version` | 文件结构版本，当前为 `2`；兼容导入版本 `1` |
| `ruleset_revision` | 内容修订号，最小值为 `6`；Web 发布由服务端递增 |
| `rules[].enabled` | 是否启用，省略为 `true`；停用规则仍执行结构校验 |
| `native_rules` | 专用判定器列表，包含稳定 `id`、说明 `name`、`enabled` 和 `references`；不能添加未知执行器 |
| `rules[].id` | 稳定的规则 ID，在包内唯一，直接进入候选证据 |
| `product` | 包含 `id`、`name` 和可选的 `component`，同一产品 ID 的名称和组件须一致 |
| `source` | `tls_leaf`、`http_management_page`、`http_response`、`tcp_banner` 或 `c2_probe` |
| `basis` | 证书使用 `certificate_template` 或 `historical_certificate_heuristic`，HTTP 使用 `http_management_fingerprint`，TCP Banner 使用 `protocol_banner_fingerprint`，C2 专项探测使用 `active_probe_fingerprint` |
| `match` | 匹配条件树 |
| `references` | HTTPS 参考链接数组，第一项随证据展示 |
| `prefilter` | 可选的 HTTP 正文原始子串，区分大小写，用于跳过无关页面 |

产品 ID 和规则 ID 以小写字母开头，可包含小写字母、数字、下划线和连字符。内置 Rust 规则使用的产品 ID，以及已退役的 `nginx`、`apache_http_server`、`openssh`，均为保留 ID。

```json
{
  "all": [
    { "field": "subject_dn", "op": "eq", "value": "CN=Example Console" },
    {
      "any": [
        { "field": "issuer_dn", "op": "eq", "value": "CN=Example CA" },
        {
          "all": [
            { "field": "self_signed", "op": "eq", "value": false },
            { "field": "signature_algorithm", "op": "eq", "value": "ecdsa_sha256" }
          ]
        }
      ]
    },
    {
      "none": [
        { "field": "issuer_dn", "op": "eq", "value": "CN=Test CA" },
        { "field": "subject_dn", "op": "contains", "value": "Demo" }
      ]
    }
  ]
}
```

每个分组只能有一个 `all`、`any` 或 `none` 键，值为非空数组。这个示例等价于 `A AND (B OR (C AND D)) AND NOT (E OR F)`。缺失字段为未知。只要有明确为真的分支，`any` 就为真。只有每一条分支都明确为假，`none` 才为真。整个表达式为真时产生 `suspected` 候选。

普通条件用 `field` 和 `op`。等值 `eq` 使用 `value`，集合 `in` 使用 `values`。文本支持 `eq_ignore_ascii_case`、`contains` 和 `regex`。可选 `evidence_key` 用于设置证据摘要中的字段名称。

- `tls_leaf` 支持 `subject_dn`、`issuer_dn`、`self_signed`、`signature_algorithm`、`fingerprint_sha1`、`fingerprint_sha256`、`validity_end`、`certificate_request`（布尔值，是否要求客户端证书）、`validity_days`（整型）、`public_key_algorithm`（规范小写如 `rsa`/`ecdsa`/`ed25519`）、`public_key_bits`（整型）、`serial_number`、`san_count`（整型）、`san_entry`（多值匹配 DNS/IP SAN）与被动 `ja3s`（BSD-3-Clause 32 位小写 MD5，仅在扫描器提供或具备有序扩展 ID 时计算）。布尔与整型字段分别使用 JSON 布尔值与整数。证书摘要使用小写十六进制。ECDSA 别名规范为 `ecdsa_sha256`、`ecdsa_sha384` 或 `ecdsa_sha512`。
- `http_management_page` 支持 `title`、`landing_path`、`direct_response`、`favicon_md5`、`element`、`element_text` 和 `element_attribute`。元素相关字段需要 `selector`，属性条件还需要 `attribute`。`element` 只使用 `exists`。元素文本合并空白，多个符合选择器的元素中任意一个命中即可。元素存在性可由完整 DOM 判定。文本或属性取值缺失时按未知处理。`landing_path` 读取同源校验通过的最终落地 URL 的路径部分，直接响应和无落地证据的情况按未知处理。 `direct_response` 为布尔值，直接的 200 HTML 响应为真，已核对的跳转落地页为假。`favicon_md5` 仅从同源并能关联到该响应的网页富化字节计算。
- `http_response` 支持 `header`（需指定规范化后的响应头名称 `header`，禁止直接匹配 `set-cookie` 值）、`header_exists`（`op: "exists"`，可配合 `none` 判断缺失响应头）、`header_order`（按线序逗号拼接的小写头名列表）、`cookie_name`（仅提取 `Set-Cookie` 名称部分，不保存 Cookie 值）、`status_code`（整型）、`status_line`、`content_length`（整型）与 `body_sha256`（完整未截断且 ≤ 64 KiB 正文的 SHA-256），适用于任意状态码的完整 HTTP/HTTPS 响应。
- `tcp_banner` 支持 `banner`、`banner_hex`（仅读取扫描器在剔除 NUL 字节前保留的原始前 64 字节小写十六进制，不从截断/清洗后的文本反推）与 `banner_len`（整型）。
- `c2_probe` 支持 `probe_id`、`confirmation`、`status_code`、`header`、`header_exists`、`header_order`、`ja3s` 与 `detail`（需通过 `attribute` 指定结果字段名），用于匹配服务端授权启用的二阶段只读 C2 专项探测（`havoc_ws`、`cobalt_strike_http_404`、`sliver_mtls_probe`）返回的证据。
- 条件组始终在单一证据条目内求值。HTTP 响应完整性与同源检查由取证层执行。规则中的链接与标记只用于本地比对和解释。

## 回放和搜索验证

回放文件是 JSON 数组。每项含 `name`、原始 `data`、`expected_rule_ids` 和可选的 `observed_at`、`expected_status`、`expected_coverage`、`expected_paths`、`expected_jarm`。预期规则 ID 列表按集合比较，未命中用空数组。`expected_jarm` 提供预期的 `status` 和可选的历史 `sample_id`，自定义命中时可把 `sample_id` 设为对应的自定义规则 ID。只给 `status` 时要求该观测无参考样本。命令列出候选组件、规则 ID、原始路径和 JARM 观测，任何样本不符时返回非零退出码。证书与 JARM 的组合回放使用合成观测验证证据关联。[回放样本](examples/product-rules-fixtures.json)

新扫描使用当前已发布的内存规则。资产详情保留对应投影已保存的识别结果。搜索读取已保存投影，仅在明确选择存量更新时由后台任务重算。重建期间固定进程内规则快照，续跑要求规则版本、摘要和内置判定逻辑版本与断点一致。旧版本已开始的重建应使用原程序完成后再升级。验证新增规则时核对 `product = 产品ID`，删除规则时核对旧候选已从重放后的投影消失。[投影升级与回滚](SERVICE_PROTOCOLS.md#存储升级与回滚)
