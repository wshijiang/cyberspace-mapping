# 自动标签策略规划（Auto-Tagging Policy）

本文档为资产标签体系（`asset_tag` / `asset_ip_tag`）规划统一的自动标记策略，覆盖威胁情报恶意 IOC、IP/CIDR 网段、ASN/ASN 段以及域名后缀等自动化打标能力。

---

## 1. 设计目标与核心原则

1. **人工研判优先**：人工打标（`source = 'manual'`）始终优先于自动打标。自动策略不会覆盖人工标签的过期时间，也不会对已被人工标记为 `benign` 的 IP 自动打上 `malicious` 标签（反之亦然），严格保持现有 `malicious` / `benign` 互斥约束。
2. **可追溯与时效管理**：每条自动打标记录均保存打标时间（`assigned_at`）、过期时间（`expires_at`，默认 6 个月）与来源标识（`source` / `rule_id`）。过期后**不物理删除**，前端根据 `expires_at` 实时展示“已过期”状态，无需额外定时清理或全量重建 Elasticsearch。
3. **高性能与有界负载**：
   - 规则匹配在内存中采用前缀树（CIDR Radix Tree / LPM）、有序区间二分查找（ASN 段）和反转标签 Trie（域名后缀）实现，避免逐条资产查询数据库；
   - 批量入库（扫描结果 / 离线 IOC 导入）采用集合化 SQL 与 `search_index_outbox` 去重，避免放大 ES 写入。
4. **演进兼容**：复用现有 `asset_tag`、`asset_tag_category`、`asset_ip_tag` 及搜索语法（`tag = "..."`、`tag.kind = malicious`），不引入第二套标签系统。

---

## 2. 支持的自动标签规则类型

| 规则类型 (`match_kind`) | 匹配对象与输入格式示例 | 匹配算法与边界约束 | 典型场景 |
| --- | --- | --- | --- |
| **威胁情报恶意 IOC**（已实现） | 已接纳且 `verdict = malicious` 的 `ip` / `ip_port` | 精确 IP 提取与批量 upsert；默认 6 个月过期 | 恶意 C2、恶意 DNS、攻击基础设施自动标红 |
| **IP / CIDR 段** (`ip_cidr`) | IPv4/IPv6 CIDR 或起止区间，如 `10.20.0.0/16`、`2001:db8::/32`、`198.51.100.1-198.51.100.50` | 规范化为无重叠有序 CIDR / IP 区间；内存 Radix Tree 或有序数组二分查找（`O(log N)`） | 办公出口、生产网段、云厂商/托管商段、高危防弹主机网段 |
| **ASN / ASN 段** (`asn_range`) | 单个 ASN（`AS4134`）或 ASN 区间（`AS400000-AS409999`） | 解析为 `u32` 闭区间 `[start, end]`，合并重叠区间后二分查找；读取资产 `asn_number` | 运营商归属、主流云厂商、高危/防弹托管 ASN |
| **域名后缀** (`domain_suffix`) | 规范化小写后缀，支持精确后缀（`.gov.cn`）、单标签通配符 `*`（`.gov.*`）和两位国家/地区顶级域 `??`（`.gov.??`） | 按点分段反转构建后缀 Trie；严格按单标签边界匹配（`.gov.*` 命中 `www.gov.cn`、`gov.uk`，**绝不命中** `gov.example.cn` 或 `mygov.cn`；`.gov.??` 仅命中两位 ccTLD）；基于关联域名（`dns_resolved_address` / TLS `tls_names`）映射到解析 IP | 政务/教育机构资产、集团主域名资产、高危滥用 TLD |

> **说明**：对于共享宿主（如 CDN / 虚拟主机），域名后缀规则建议增加“跳过已识别 CDN IP”开关（复用现有 `crate::cdn` 识别结果），避免把某个业务域名的标签错误扩散到公共 CDN 边缘节点。

---

## 3. 数据模型规划

### 3.1 `asset_ip_tag` 扩展（部分已落地）

- 已新增列：
  - `assigned_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`：打标 / 最近刷新时间
  - `expires_at TIMESTAMPTZ`：过期时间；`NULL` 表示永不过期（人工标签默认 `NULL`，自动标签默认 `NOW() + INTERVAL '6 months'`）
  - `source VARCHAR(32) NOT NULL DEFAULT 'manual'`：来源（`manual`、`intel_ioc`、`policy_rule`）
- 后续策略引擎可扩展：
  - `rule_id BIGINT REFERENCES asset_tag_rule(id) ON DELETE SET NULL`：记录触发本次自动打标的规则 ID（便于审计和按规则回溯）。

### 3.2 新增策略表 `asset_tag_rule`

```sql
CREATE TABLE IF NOT EXISTS asset_tag_rule (
    id BIGSERIAL PRIMARY KEY,
    name VARCHAR(64) NOT NULL,
    description VARCHAR(256),
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    priority INT NOT NULL DEFAULT 100,             -- 数值越小优先级越高
    match_kind TEXT NOT NULL CHECK (match_kind IN ('ip_cidr', 'asn_range', 'domain_suffix')),
    match_values JSONB NOT NULL,                   -- 规范化后的匹配条目数组
    options JSONB NOT NULL DEFAULT '{}'::JSONB,    -- 如 {"skip_cdn": true}
    tag_id BIGINT NOT NULL REFERENCES asset_tag(id) ON DELETE CASCADE,
    ttl_months INT NOT NULL DEFAULT 6 CHECK (ttl_months BETWEEN 0 AND 120), -- 0 表示不过期
    revision BIGINT NOT NULL DEFAULT 1,
    created_by INT REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
```

---

## 4. 冲突处理与过期语义

1. **互斥保护**：
   - 目标 IP 若已有任意有效 `benign` 标签，则跳过所有 `malicious` 自动规则；反之亦然。
   - 若多条自动规则同时命中同一 IP 且风险属性冲突（一条 `malicious`、一条 `benign`），按 `priority` 从小到大裁决，低优先级冲突规则跳过并记录审计/统计计数。
2. **数量上限保护**：
   - 遵循单 IP 最多 20 个有效标签（`MAX_TAGS_PER_IP`），已达上限时不再新增自动标签（仅允许刷新已存在标签的 `assigned_at` / `expires_at`）。
3. **过期与续期**：
   - **默认 TTL**：6 个月（规则可自定义 `ttl_months`，`0` 表示永久有效）。
   - **续期**：资产再次命中同一规则（如再次扫描到该 IP 属于该网段/ASN，或威胁情报再次确认该恶意 IOC）时，刷新 `assigned_at = NOW()` 与 `expires_at = GREATEST(expires_at, NOW() + ttl)`。
   - **过期展示**：过期后保留数据库与 ES 记录不自动删除；前端统一根据 `expires_at <= now` 渲染虚线描边 + `（已过期）` 徽标，并在悬停提示中展示打标时间与过期时间。
   - **人工解绑**：管理员可随时手动解绑自动标签；如后续需要“解绑后不再被同一规则重复打标”，可按需增加 `(ip_address, rule_id)` 抑制表。

---

## 5. 执行链路与性能控制

1. **实时触发点（热路径，内存匹配）**：
   - **威胁情报入库/审核通过**（`threat_intel/batch.rs`、`storage.rs`）：批量集合化写入 `asset_ip_tag`。
   - **扫描结果入库**（`result_ingest/storage.rs`）：在 `load_asset_tags` 之前，利用内存缓存的已编译规则快照（按 `revision` 增量刷新），对本批次 IP 的 IP 段、ASN 段和关联域名执行一次纯内存匹配，将命中结果批量 `INSERT ... ON CONFLICT` 写入 `asset_ip_tag`，再与人工标签一同写入当前批次的观察文档，无需额外 ES `_update_by_query`。
   - **域名解析入库**（DNS 发现结果写入时）：若启用了 `domain_suffix` 规则，对新解析出的 `(domain, ip)` 执行后缀 Trie 匹配并批量写入 `asset_ip_tag` + `search_index_outbox`。
2. **存量回填（规则新建/修改时，后台低优先级任务）**：
   - 规则变更不阻塞 HTTP 请求，而是写入后台回填任务表（复用 `product_rule_backfill` / `os_detection_backfill` 类似的分批游标与工作预算机制）。
   - 支持 **Dry-run 试运行**：管理员保存或启用规则前，可先在当前资产样本上估算命中 IP 数量及冲突跳过数量，确认无误后再启用并触发回填。

---

## 6. 分阶段实施路线

- **Phase 1（当前分支已完成）**：
  - `asset_ip_tag` 支持 `expires_at` 与 `source`；
  - 恶意 IOC（`ip` / `ip_port`）接纳/审核通过后自动打上 `恶意IOC` 标签，记录打标时间并默认 6 个月过期；
  - 前端 `AssetTags` / `AssetDetail` / `TagManagement` 保留并清晰展示过期标签及时间信息；
  - 优化威胁情报记录分页查询慢 SQL。
- **Phase 2（IP 段与 ASN 段规则引擎）**：
  - 新增 `asset_tag_rule` 表、规则管理 API 与内存编译索引（CIDR 前缀树 + ASN 区间二分）；
  - 接入 `result_ingest` 实时打标与后台分批回填。
- **Phase 3（域名后缀规则与 CDN 过滤）**：
  - 接入后缀 Trie 匹配与 `skip_cdn` 选项，联动 DNS 解析和 TLS 证书域名。
- **Phase 4（Web 策略中心与 Dry-run）**：
  - 在“标签管理”新增“自动标签策略”页签，支持规则 CRUD、优先级排序、试运行预览、命中统计与审计追踪。
