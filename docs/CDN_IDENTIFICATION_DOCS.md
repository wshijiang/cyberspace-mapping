# CDN 识别

## 1. 功能概述与架构

本功能为网络测绘系统提供 **IP、端点（ip:port）、域名** 三粒度的 CDN / 云 WAF / 边缘代理识别能力，核心判定逻辑为服务端纯函数（只依赖观测数据与不可变规则快照），规则与官方 IP 段更新无需升级扫描器。

### 1.1 数据流与架构

```mermaid
flowchart LR
  subgraph Scanner["Network-Mapping-Scanner"]
    WC["web_content：无 SNI 默认证书探测 (tls_default_cert)"]
    DNS["dns：A/AAAA/CNAME 观测"]
  end
  subgraph Server["network-mapping"]
    ING["result_ingest / projection"]
    WD["web_detection（Web 响应证据）"]
    CDN["cdn::infer (纯函数)"]
    M["CdnMatcher (Arc 原子快照)"]
    FEED["feeds：官方源拉取 / 手工上传"]
    REBUILD["rebuild：cdn_revision_job 增量重算"]
    POLICY["cdn::policy：scan_policy 与网段拆分"]
    SCHED["domain_scope / target_generated / task_generation"]
  end
  ES[("Elasticsearch")]
  PG[("PostgreSQL (cdn_* 表 + runtime_configuration)")]
  UI["network-mapping-vue"]

  WC --> ING
  DNS --> ING
  ING --> WD --> CDN
  ING --> CDN
  M --> CDN
  CDN --> ES
  FEED --> PG --> M
  FEED --> REBUILD --> ES
  M --> POLICY --> SCHED
  ES --> UI
  PG --> UI
```

---

## 2. 判定模型与证据规则

### 2.1 类型与状态
- **类型 `kind`**：`cdn`、`waf`、`edge_proxy`、`cloud_hosting`（通用云托管 ASN 仅作参考，**永不**判为 CDN）。
- **状态 `status`**：`confirmed`（已确认，≥80）/ `likely`（很可能，50–79）/ `suspected`（疑似，20–49）/ `none`（无正面证据，<20 或仅 `cloud_hosting`）/ `unknown`（证据不足）/ `expired`（此前的识别已失效）。
- **正面判定**：`is_cdn = (status ∈ {confirmed, likely}) && (kind ∈ {cdn, waf, edge_proxy})`。
- 端点重算、后续扫描或域名解析得出 `none` / `unknown` 且没有匹配厂商时，既有的 `confirmed`、`likely` 或 `suspected` 厂商标签可以保留为 `expired`。过期记录保留原厂商和证据，`is_cdn` 更新为 `false`，供页面展示和按状态检索。新证据再次命中时可恢复为当前判定。

### 2.2 证据强度与计分
| 强度 | 分值 | 典型信号 |
| --- | --- | --- |
| `strong` | 60 | 官方 CDN 专用 IP 段（带 `dedicated: true` 时单条直接 ≥80 判 `confirmed`）；专用 CNAME 后缀；厂商唯一 HTTP 响应头 |
| `medium` | 35 | CDN 专用 ASN；边缘默认/共享 TLS 证书（含无 SNI 默认证书）；`via` 标记；IP 反向沉淀 |
| `weak` | 10 | 通用云托管 ASN（`cloud_hosting`）；弱特征 CNAME 后缀（待真实样本校验的国内厂商） |

- 按 `provider` 分组，同一 `signal` 取最高强度去重累加，上限 100。
- **并列优先级**：`ip_range` > `cname_suffix` > `header`/`body` > `asn` > `tls_name`/`tls_issuer` > `geo_dispersion` > `ip_reverse_hint` > `port_profile`。
- **多层 CDN (`layered = true`)**：IP 落在厂商 A 专用段，同时 HTTP 头或正文命中其他厂商时，其他厂商的强响应证据降为 `medium`，主厂商按汇总分数及并列规则选择。
- **响应证据待验证 (`conflict = true`)**：主厂商仅命中 HTTP 响应头或正文，且没有 IP 段、ASN、CNAME 佐证时，保留厂商线索并将分数封顶为 `79`。页面通过「覆盖缺口」汇总这些端点。
- **防自增循环**：`ip_reverse_hint` 仅作 `medium` 证据，且不会回写 `ip_provider`。
- **域名接入度 `cdn_fronting`**：`full`（全部解析地址命中 CDN）、`partial`（部分命中）、`none`（未命中或未解析）。

### 2.3 内置厂商目录（26 个）
- **国际 CDN/WAF/边缘（11 个）**：`cloudflare`, `cloudfront`, `fastly`, `akamai`, `google_edge`, `azure_frontdoor`, `imperva`, `sucuri`, `bunny`, `cdn77`, `gcore`。
- **国内 CDN/边缘（11 个）**：`aliyun_cdn`, `tencent_cdn`, `tencent_cos`（`edge_proxy`）, `wangsu`, `huawei_cdn`, `baidu_cdn`, `volcengine_cdn`, `qiniu`, `upyun`, `ksyun`, `chinacache`。
- **通用云参考（4 个，`cloud_hosting`）**：`aws_cloud` (16509/14618), `aliyun_cloud` (37963/45102), `tencent_cloud` (45090/132203), `google_cloud` (15169/396982)。
- **Web 检测协同**：`src/web_detection.rs` 的 `RULESET_REVISION = 11`（`2026-12-21.11`）使用 `cdn_provider` / `cdn_strength` 规则元数据，供 `cdn_rule_metadata(rule_id)` 读取。相关响应头规则覆盖 Cloudflare、CloudFront、Fastly、Akamai、Imperva、Sucuri、Bunny、Azure Front Door、Aliyun CDN、Tencent CDN/EdgeOne、Wangsu 和 CDN77。

### 2.4 Matcher 实现要点（`src/cdn/matcher.rs`）
- **区间拆分 + 二分查找**：重叠 CIDR 在编译期拆分为有序无重叠区间（优先级：`dedicated` > 更长前缀 > 后加载规则），查询复杂度 `O(log n)`。
- **IPv4-mapped IPv6**：`::ffff:a.b.c.d` 自动转换为 IPv4 后匹配 IPv4 区间。
- **通配后缀**：支持单星号多标签前缀模式（如 `kunlun*.com`、`tdnsv*.com`、`eo.dnse*.com`、`cdnhwc*.com`）。
- **自定义覆盖**：`override_rule_id` 可禁用任意内置规则而无需改代码。

---

## 3. 存储设计

### 3.1 Elasticsearch 映射（`dynamic: strict`）
`cdn` 对象同步写入以下索引模板/兼容映射：
- `scan_observation_template` & `scan_observation_compatibility_mapping`（历史快照）
- `scan_endpoint_index_definition` & `index_mapping_update`（执行端点 & 当前端点）
- `domain_asset`（额外包含 `cdn_fronting: keyword`）

```json
"cdn": {
  "type": "object",
  "dynamic": "strict",
  "properties": {
    "status": {"type": "keyword"},
    "is_cdn": {"type": "boolean"},
    "provider": {"type": "keyword"},
    "providers": {"type": "keyword"},
    "kind": {"type": "keyword"},
    "score": {"type": "short"},
    "signals": {"type": "keyword"},
    "layered": {"type": "boolean"},
    "conflict": {"type": "boolean"},
    "ip_provider": {"type": "keyword"},
    "evidence": {"type": "object", "enabled": false},
    "range_revision": {"type": "long"},
    "rule_revision": {"type": "long"},
    "web_ruleset_revision": {"type": "long"},
    "evaluated_at": {"type": "date"}
  }
}
```
- `evidence` 最多 8 条，每条 `excerpt` 按 UTF-8 字符边界截断至 ≤ 256 字节。
- `append_projection_update` 在 `sameEvidence` 且现有 `cdn` 三个版本号均不低于新文档时保留旧结果，避免旧版本重放回退；`web_detection` 租约回填在更新 `web` 时同步重算 `cdn`。

### 3.2 PostgreSQL（`source/database/migrate_cdn_identification.sql`）
| 表 | 用途 |
| --- | --- |
| `cdn_provider` | 厂商目录（内置 + 自建 `self_operated`） |
| `cdn_dataset` | 官方拉取/手工上传数据集，部分唯一索引 `cdn_dataset_one_active` 保证每个 `source` 仅有一个 `active` |
| `cdn_custom_rule` | 自定义规则（支持新增段/ASN/后缀/证书及 `override_rule_id` 禁用内置规则） |
| `cdn_revision_job` | 租约式重算任务，保存候选条件、日期范围、分页游标、访问和写入计数及失败状态 |
| `cdn_matcher_revision` | 规则匹配器版本，用于规则、数据集激活与重算之间的版本协调 |

运行时设置存储在 `runtime_configuration` 表的 `cdn` 命名空间（`feeds_enabled`, `refresh_interval_hours`, `auto_activate`, `max_change_ratio`, `scan_policy`, `multi_view_dns`）。

### 3.3 增量重算（`src/cdn/rebuild.rs`）
- 后台 worker `cdn-rebuild` 以 120 秒租约领取任务，先按版本、变更规则或用户指定日期筛选候选，再通过 PIT、`search_after` 和 `_shard_doc` 分页读取 `current_endpoint` 或 `domain_asset` 所需字段。每页最多 512 个文档，每轮最多处理 32 页，并按时间预算续跑。
- 端点和域名分别用 `infer_endpoint` / `infer_domain` 更新当前索引。日期范围依据系统时区，界面结束日期包含当天。端点按 `last_seen` 筛选，域名按 `last_seen_at` 或 `last_resolved_at` 筛选。
- 规则修改和数据集激活会排入相应重算任务。管理员可查看访问、写入进度及失败原因，取消待执行或正在运行的任务，或重新排队。已写入的识别结果会保留。
- 历史观测索引不随 IP 段变化回写，保留 ingest 时快照。

---

## 4. 扫描调度联动与域名发现防污染

### 4.1 扫描调度策略（`src/cdn/policy.rs`）
默认策略（可在 `/setting/cdn` 修改）：
| 任务来源 | 默认值 | 行为 |
| --- | --- | --- |
| `manual`（手动/搜索） | `full` | 仅标注 CDN，不改变用户显式扫描范围 |
| `domain_scope`（域名范围端口任务） | `web_ports` | 若整批目标均为专用非自建 CDN IP，端口降级为 `80,443,8080,8443`（Cloudflare 追加备用端口 `2052,2053,2082,2083,2086,2087,2095,2096,8880`）；`skip` 时过滤 CDN IP |
| `automatic`（自动目标/策略生成） | `web_ports` | 网段命中专用非自建 CDN 段时降级为 Web 端口；`skip` 时跳过该段 |
| `monitor`（监控任务） | `web_ports` | 配置预留 |

域名范围端口任务和自动生成路径会在 `generation_metadata.cdn_policy_applied` 中记录 `{ "downgraded": N, "skipped": M }`。查看实际端口范围时，以任务的 `task_port` 为准。

### 4.2 域名资产发现防污染
- `domain_scope::related::shared_infrastructure` 自动并入 `active_matcher().shared_infrastructure_roots()`，避免共享名单与 CDN 规则库分叉。
- `elasticsearch::domain_assets::certificate_names_in_networks` 排除 `cdn.is_cdn: true` 端点，防止共享边缘证书 SAN 污染 `tls_san`。
- `domain_scope::feedback::network_relations` 将非自建 CDN 专用段加入 `must_not`，防止虚假 `authorized_ip` 强关联。
- `domain_scope::scheduler::resolutions` 在计算 `in_authorized_network` 时排除非自建 CDN 专用 IP。

### 4.3 多视角 DNS

`multi_view_dns` 默认关闭。管理员可在「扫描策略与设置」启用，并设置 ECS 客户端网段及任务上限。服务端在域名发现范围内调度 `cdn_probe` DNS 任务，使用支持多视角 DNS 的扫描器收集不同视角的解析结果。服务器把这些观测作为域名 CDN 识别的补充证据。

---

## 5. 扫描器侧改造（`Network-Mapping-Scanner/`）

- 新增配置项 `service_detection.web_content.cdn_probe`（默认 `true`），同步更新 `config.toml` 与 `src/public_config_fields.txt`。
- `src/scan/engines/web_content.rs` 新增 `probe_default_tls_cert`：仅在 `scheme == "https"` 且 `cdn_probe == true` 时，复用 `sem` 与 `deadline` 执行最多 1 次**无 SNI** OpenSSL 握手（`set_use_server_name_indication(false)`），提取 `{ subject, issuer, san, sha256, self_signed }` 写入 `web_assets` 证据的 `tls_default_cert` 子对象，供服务端规则匹配默认边缘证书。

---

## 6. 接口、搜索 DSL、导出与 CLI 参考

### 6.1 管理 HTTP API（`/api/cdn/*`）
| 方法与路径 | 权限 | 说明 |
| --- | --- | --- |
| `GET /api/cdn/providers` | 已登录 | 厂商列表 |
| `POST /api/cdn/providers`、`PUT /api/cdn/providers/{id}`、`DELETE /api/cdn/providers/{id}` | 管理员 | 管理厂商及自建 CDN 标记 |
| `GET /api/cdn/lookup` | 已登录 | 传入 `ip`（可配 `asn`、`headers`）或 `domain`（可配 `cname`），使用当前规则诊断所填证据 |
| `GET /api/cdn/rules` / `POST /api/cdn/rules` | 管理员 | 列出 / 新增自定义规则（记审计 `cdn_rule.create`） |
| `GET /api/cdn/rules/all` / `POST /api/cdn/rules/batch` | 管理员 | 列出完整规则目录 / 批量新增自定义规则 |
| `PUT /api/cdn/rules/{id}` / `DELETE /api/cdn/rules/{id}` | 管理员 | 修改 / 删除规则（记审计 `cdn_rule.update` 或 `cdn_rule.delete`） |
| `GET /api/cdn/datasets` | 管理员 | 数据集列表（含 `diff_summary`） |
| `POST /api/cdn/datasets/refresh` | 管理员 | 经全局出站代理拉取官方源 |
| `POST /api/cdn/datasets/upload?source=...` | 管理员 | 上传 Azure Service Tags JSON / CIDR 文本 / 规则数组（≤ 8 MiB） |
| `POST /api/cdn/datasets/{id}/activate` / `reject` | 管理员 | 激活（自动排队增量重算） / 拒绝暂存数据集 |
| `GET /api/cdn/settings` / `PUT /api/cdn/settings` | 管理员 | 读写 `cdn` 运行时配置 |
| `POST /api/cdn/rebuild` | 管理员 | 排入全量、日期范围或历史 Web 证据补算任务 |
| `GET /api/cdn/rebuild/status` | 管理员 | 查看当前任务、进度、失败和最近完成时间 |
| `POST /api/cdn/rebuild/cancel` / `POST /api/cdn/rebuild/restart` | 管理员 | 取消或重新排队 |
| `GET /api/cdn/coverage` | 管理员 | 汇总响应证据待验证端点、厂商和 ASN 的前 20 个分组，以及历史 Web 证据补算候选数 |

`rebuild` 请求体的 `scope` 可为 `all`、`range` 或 `web_backfill`。`range` 还需提供 `start_date`、`end_date`（`YYYY-MM-DD`）和当前系统 `timezone`。在线诊断只评估提交的证据，域名诊断可传逗号分隔的 CNAME 链。

### 6.2 搜索 DSL、统计、导出与 Open API
- **全局搜索 DSL**：`cdn=true`（别名 `cdn.is_cdn`）、`cdn.provider=cloudflare`、`cdn.kind=waf`、`cdn.status IN (confirmed,likely)`。
- **域名资产查询**：`cdn=true`、`domain_asset.cdn.provider=aliyun_cdn`、`cdn_fronting=partial`。
- 全局搜索和域名资产均支持 `cdn.status = expired`，用于检索保留历史证据的过期标签。
- **搜索统计**：`SearchStatisticsGroup::CdnProvider`（`cdn_provider`）。
- **CSV 导出**：新增 `cdn`、`cdn_provider`、`cdn_kind`、`cdn_status` 列。
- **Open API**：`FIELDS` 新增 `"cdn"`（对外投影自动剔除内部 `evidence` 数组），`docs/open-api/openapi.json` 已重新生成。

### 6.3 服务端 CLI
```bash
cyberspace-mapping-server cdn lookup 104.16.132.229 --asn AS13335
cyberspace-mapping-server cdn lookup www.example.com --cname a.cloudfront.net
cyberspace-mapping-server cdn datasets list
cyberspace-mapping-server cdn datasets refresh
cyberspace-mapping-server cdn datasets activate 42
cyberspace-mapping-server cdn rules list
cyberspace-mapping-server cdn rules add --provider cloudflare --signal ip_range --strength strong --value 203.0.113.0/24
cyberspace-mapping-server cdn rules disable --rule-id cloudflare-ipv4-official
cyberspace-mapping-server cdn rebuild
```

示例中的 `42` 为数据集 ID，请按 `datasets list` 的结果替换。

## 7. 控制台操作与运维

在 `/setting/cdn` 的「厂商管理」「规则」配置厂商和规则，在「数据集」查看官方源或手工上传记录。官方周期刷新默认关闭，启用后默认每 24 小时刷新。官方源刷新使用全局出站代理设置。Azure Front Door 的 Service Tags 数据可上传官方 JSON，服务端提取 `AzureFrontDoor.Frontend` 条目。

自动激活检查的是新旧条目总数变化比例，默认阈值为 50%。超过阈值的数据集留在 `staged`，核对 `diff_summary` 和源数据后可以手工激活。

在「覆盖缺口」查看缺少 IP 段、ASN 或 CNAME 佐证的端点。端点数按 `IP:端口/协议` 统计，不同 IP 数为估算；厂商和 ASN 分组反映这批待验证端点。确有可信的厂商专用证据时，可在「规则」补充对应规则。从「搜索」或资产详情查看单条记录的厂商、状态和证据。

「补算历史 Web 证据」针对已有 Web CDN/WAF 标记、尚未写入 `cdn.status` 的当前端点。规则更新后需要重新计算当前资产时，可用「重新识别」选择全部数据或指定日期，再查看进度。已经失效的厂商标签在资产页显示为过期，可用 `cdn.status = expired` 单独查看。
