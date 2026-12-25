# 域名直连探测（SNI + Host）与 `domain_endpoint` 资产模型

本文档说明平台在**仅域名可达资产（多虚拟主机共享 IP、CDN / 反代前置域名、非标端口 Web/TLS 服务）**场景下的完整采集、存储、去重、搜索与安全策略设计及实现。

## 1. 背景与解决的问题

在传统 IP/CIDR 测绘流水线中，资产身份与探测目标均绑定在 `(ip, port, protocol)` 上，导致三类核心缺口：

1. **同 IP 多域名虚拟主机漏采与覆盖**：不带 TLS SNI 和 HTTP `Host` 请求共享 IP，往往只返回默认站点、403 或不匹配证书；即使按不同域名探测，现有 `current_endpoint_index` 按 `(scope, ip, port, protocol)` 覆盖，无法并存多个虚拟主机结果。
2. **CDN 前置域名漏采**：`dns_follow_up` 要求解析 IP 命中全端口扫描的 `authorized_cidrs`，且域名发现会跳过第三方专用 CDN IP，导致大量 CDN 前置站点既不进 IP 扫描也没有域名层采集。
3. **DNS 上下文丢失与无 A/AAAA 域名处理缺失**：此前 `dns_resolved_address` 仅存 IP 集合，丢弃了 `domain -> ip` 映射、CNAME 链与 `HTTPS`/`SVCB` 记录提示；按 `domain=` 搜索只能反查 IP 再查裸 IP 端点，容易发生“张冠李戴”。

本方案在 **Scanner（0.1.25+）** 与 **Server（0.1.34+）** 协同引入：
- 扫描器逐目标 **SNI + Host** 探测能力（`zgrab2`、`web_content`、`jarm` 及 `domain_probe` profile）；
- 服务端结构化 DNS 绑定（`CNAME` 链、`HTTPS`/`SVCB` hint、无 A/AAAA 域名保留）与分层端口/授权策略；
- 独立且去重瘦身的 **`domain_endpoint`** Elasticsearch 索引（主键 `(domain, scheme, port)`）与双视角搜索 DSL。

---

## 2. 端到端完整流程

```mermaid
flowchart TD
    A["用户创建域名任务\nPOST /api/task/create-dns\n(scan_profile=domain_probe 或开启 domain_probe_enabled)"] --> B["创建父任务\ntask_kind='dns', scan_profile='dns_records'"]
    B --> C["Scanner 执行 DNS 查询\nA / AAAA / CNAME / HTTPS / SVCB / SRV ..."]
    C --> D["Server DNS 入库 (result_ingest/dns.rs)\n1. 归档 dns_observations + dns_records\n2. 解析 CNAME 链与 HTTPS/SVCB hints\n3. 写入 dns_resolved_binding"]
    D --> E{"域名是否有可用 IP?\n(A/AAAA 或允许的 hint)"}
    E -- "否 (无 A/AAAA)" --> F["仅保留 DNS 记录与域名绑定\n含 CNAME 链 / HTTPS / SVCB hint\n不强行生成 IP 或探测任务"]
    E -- "是" --> G["策略决策与端口聚合\n1. 反查 current_endpoint_index 已知开放 Web/TLS 端口\n2. 合并用户端口 + HTTPS/SVCB/SRV 端口\n3. 按 IP 归属分层降级 (源站 / Cloudflare / 通用 CDN / 公网策略)\n4. 安全 IP 校验 + 每地址族采样 (默认 1 主 + 最多 2 备)"]
    G --> H["按地址族 (ipv4/ipv6) 生成子任务\ntask_kind='domain_probe', scan_profile='domain_probe'\nscan_plan.version=5, domain_probe_targets=[...]"]
    H --> I["Scanner 领取并执行 domain_probe\n(跳过 masscan, 按 IP 礼貌限速)\n1. 安全网段二次校验 (防 SSRF)\n2. zgrab2 CSV 第2列传 domain (SNI + Host)\n3. 主 IP 全端口失败自动回退 fallback_ips\n4. web_content 用 PinnedResolver 锁定 IP,\n   Host=domain 抓落地页/favicon/JS\n5. 可选 JARM (SNI=domain)"]
    I --> J["上传 DomainEndpoint 观测\n(protocol_version=4, kind='domain_endpoint')"]
    J --> K["Server 入库 (result_ingest/domain_probe.rs)\n1. 严格校验 (domain, ip, port) 属于下发任务\n2. 抽取 title / http_status_code / headers / tls_* / tls_hostname_match\n3. 抽取 web_assets (icon_md5 / js_md5) 并按 icon_md5 去重存图\n4. 运行 web_detection (tech) + cdn 联合推断 (CNAME+Header+TLS+IP)\n5. 原始 data 写 observation 流; 瘦身当前态 upsert 到 domain_endpoint 索引"]
    K --> L["搜索与展示\nPOST /api/search/v2 (asset_type='domain_endpoint')\n原生查询 domain / domain_suffix / sni / title / cert /\nicon_md5 / js_md5 / tech / ip / cdn_flag / status_code"]
```

---

## 3. 分层授权、端口与采样策略

### 3.1 为什么与 `dns_follow_up.authorized_cidrs` 解耦

- `dns_follow_up` 面向 **masscan 全端口扫描 + 漏洞扫描**，必须严格限制在 `authorized_cidrs` 白名单内，且应跳过第三方 CDN IP。
- `domain_probe` 面向 **已授权域名的应用层直连探测**（不发 masscan），独立受运行时配置命名空间 `domain_probe` 管控：

| 配置项 | 默认值 | 说明 |
| --- | --- | --- |
| `enabled` | `true` | 是否允许服务端生成并下发 `domain_probe` 子任务 |
| `allow_private_ips` | `false` | 默认拒绝私网地址（RFC1918/ULA），防止恶意 DNS 解析诱发内网 SSRF |
| `excluded_cidrs` | `[]` | 显式禁止 `domain_probe` 触碰的网段（优先级最高） |
| `default_ports` | `"80,443"` | 未显式指定端口时的默认 Web 探测端口 |
| `allowed_public_ports` | `"80,443,8080,8443,8000,8888,9443,2052,2053,2082,2083,2086,2087,2095,2096,8880"` | 未命中 `authorized_cidrs` 的公网 IP 允许直连的受控端口白名单 |
| `max_ports_per_target` | `16` | 单个 `(domain, ip)` 目标最多探测端口数 |
| `max_targets_per_task` | `100` | 单个 `domain_probe` 子任务最多包含的目标条目数 |
| `max_ips_per_family` | `1` | 每个域名在每个地址族（IPv4/IPv6）默认采样探测的主 IP 数量 |
| `max_fallback_ips` | `2` | 主 IP 探测全部失败时，附带给 Scanner 自动回退的备用 IP 上限 |
| `use_svcb_ip_hints` | `false` | 是否允许在无 A/AAAA 时使用 `HTTPS`/`SVCB` 的 `ipv4hint`/`ipv6hint`（默认仅归档不主动直连） |

> 无论如何配置，双端（Server 生成前 + Scanner 建连前）均硬编码拒绝回环、零网络、链路本地（含云元数据 `169.254.169.254`）、多播、IPv4-mapped IPv6 等非安全地址。

### 3.2 按 IP 归属的分层端口决策（支持非 80/443 与非 Web 服务）

当域名解析到 IP 后，端口选择并非写死 `80,443`，而是按以下优先级聚合与裁剪：

1. **收集候选端口**：
   - 用户任务显式指定的 `domain_probe_ports` / `port`（若未指定则取 `default_ports`）；
   - 该域名 DNS 记录中 `HTTPS`/`SVCB` 声明的 `port` 与 `SRV` 声明的 `port`；
   - **已有 IP 开放端口反哺**：反查 `current_endpoint_index` 中该 IP 已发现的开放 Web/TLS 服务端口（如 `8443`、`9443`、`8883`），解决“先有 IP 端口扫描、后有 DNS 解析”场景。
2. **按 IP 归属应用策略**（复用 `crate::cdn::policy`）：
   - **命中 `dns_follow_up.authorized_cidrs` 且非第三方专用 CDN 的源站 IP**：允许保留完整候选端口集合（受 `max_ports_per_target` 限制），并可探测非 HTTP 的 SNI/TLS 服务。
   - **命中 Cloudflare 专用 CDN IP**：自动收敛到 `CLOUDFLARE_WEB_PORTS` ∪ `HTTPS`/`SVCB` 提示端口。
   - **命中其他第三方专用 CDN IP**：自动收敛到 `CDN_WEB_PORTS`（`80,443,8080,8443`）∪ `HTTPS`/`SVCB` 提示端口。
   - **未命中 `authorized_cidrs` 的普通公网安全 IP**：收敛到 `allowed_public_ports` ∪ `HTTPS`/`SVCB` 提示端口。

### 3.3 多 A/AAAA 采样与回退

- 同一域名解析出多条 A 或 AAAA 记录时，全量 IP 写入 `resolved_ips` 保留完整事实。
- 实际探测按地址族分别采样前 `max_ips_per_family` 个作为主目标 IP，后续最多 `max_fallback_ips` 个作为 `fallback_ips` 下发。Scanner 仅在主 IP 全部端口连接失败时自动顺延尝试备用 IP，兼顾防漏采与防流量放大。

---

## 4. Scanner 端探测与协议设计

### 4.1 逐目标 SNI + Host 打通

1. **zgrab2**：
   - `ProbeAttempt` 新增 `domain: Option<String>`；
   - `build_zgrab_input()` 在有 `domain` 时输出 `"{ip},{domain},{module},{port}\n"`，让 zgrab2 直连第 1 列 IP、同时发送第 2 列作为 TLS ClientHello SNI 与 HTTP `Host` 请求头；
   - `parse_zgrab_line()` 保留 JSON 输出的 `domain` 字段，彻底避免同 `ip:port` 多域名证据串台；
   - 普通 IP 任务的 `service_probe_options.server_name` 也同步透传给 `zgrab2` 与 `web_content`。
2. **`web_content` 富化**：
   - 构造请求基准 URL 为 `{scheme}://{domain}[:port]/`（`http:80` / `https:443` 省略默认端口，避免 `Host: example.com:443` 触发反代/WAF 400）；
   - 通过 `PinnedResolver(SocketAddr::new(ip, port))` 强制锁定 TCP 连接目标 IP，确保重定向、落地页、favicon 和外链 JS 抓取全部携带正确 SNI 与 `Host`，且永不向第三方 IP 漂移。
3. **`domain_probe` 阶段与计划版本 `5`**：
   - `ScanPlan` 版本 `5`（`profile = "domain_probe"`）仅含 `stages: [{"type": "domain_probe", "required": true}]`，跳过 masscan；
   - Scanner 在心跳 `scan_capabilities` 中上报 `plan_versions` 含 `5`、`profiles` 含 `"domain_probe"`、`stages` 含 `"domain_probe"` 以及 `http_sni_host: true`；
   - 服务端调度器按能力门控派发，旧版扫描器不会领取 `domain_probe` 任务。

### 4.2 上传协议（`protocol_version = 4`）

包含 `domain_endpoint` 观测的上传批次使用 `protocol_version = 4`（其余批次保持 `3` 向后兼容）：

```json
{
  "kind": "domain_endpoint",
  "domain": "app.example.com",
  "sni": "app.example.com",
  "scheme": "https",
  "ip": "203.0.113.10",
  "port": 443,
  "protocol": "tcp",
  "service": "https",
  "http_status_code": 200,
  "banner": "200 OK",
  "source": "domain_probe",
  "data": { "schema_version": 2, "evidence": [...] },
  "observed_at": 1766660000000
}
```

---

## 5. 数据模型与防冗余存储设计

### 5.1 为什么双索引分离且不会造成冗余膨胀

1. **按协议属性分流**：`ssh`、`mysql`、`redis`、`rdp`、`smb` 等不区分 SNI/Host 的纯 IP 层协议**只存现有 IP 端点索引**，绝不按域名复制进 `domain_endpoint`；只有 SNI/Host 敏感协议（`http`、`https`、`http3`、`tls`、`dot`、`doh`、`smtps`、`imaps`、`pop3s`、`ftps`、`mqtts`、`ldaps`、`amqps`）才写入 `domain_endpoint`。
2. **单写不双写**：`domain_probe` 结果只写 `domain_endpoint` 索引，不往 IP `current_endpoint_index` 重复写入。
3. **大对象剥离与去重**：
   - **原始 `data` JSON** 仅保存在按月自动过期的 `scan_observation` 数据流，`domain_endpoint` 当前态只保存轻量 `observation_ref`；
   - **favicon 二进制** 单独存储在按 `icon_md5` 内容寻址的 `<dns_record_index>-domain-favicon-v1` 索引中（千个同图标域名仅存 1 份图片字节），`domain_endpoint` 文档只存 `icon_md5`、`favicon_url` 与尺寸/类型元数据；
   - **`http_body`** 仅保留用于检索与预览的裁剪上限，大幅降低索引体积。

### 5.2 PostgreSQL 新增表与约束

- `scan_task`：`scan_profile` 约束新增 `'domain_probe'`；`task_kind` 约束新增 `'domain_probe'`。
- `dns_resolved_binding`：记录 `(execution_id, task_id, domain, ip_address, record_source, cname_chain, svcb_hints)`；无 A/AAAA 但有 CNAME / HTTPS / SVCB 的域名以 `ip_address = NULL` 保留。
- `domain_probe_generation`：记录 DNS 执行派生 `domain_probe` 子任务的幂等状态（`succeeded` / `no_eligible_target` / `blocked_policy`）。

### 5.3 Elasticsearch `domain_endpoint` 索引结构

- 索引名：`<dns_record_index>-domain-endpoint-v1`（默认 `network-mapping-dns-records-v1-domain-endpoint-v1`，与现有 `*-domain-asset-v1` 命名一致；去重图标索引为 `<dns_record_index>-domain-favicon-v1`）
- 资产身份键：`endpoint_key = "{domain}|{scheme}|{port}"`
- 文档 `_id`：`sha256("{scope_type}\0{scope_id}\0{domain}\0{scheme}\0{port}")`
  - 同 IP 多域名各自独立文档、互不覆盖；
  - CDN 节点 IP 轮换时原地更新 `ip` 并合并 `resolved_ips`，不产生僵尸重复资产。
- 核心搜索字段：
  - 身份：`domain`、`domain_reversed`、`sni`、`http_host`、`scheme`、`port`
  - 网络与归属：`ip`、`resolved_ips`、`asn`、`asn_number`、`as_org`、`isp`、`country_code`、`country_name`、`region_name`、`city_name`
  - DNS 与 CDN：`cname_chain`、`svcb_hints`、`cdn`（含 `is_cdn` / `provider` / `kind` / `status`）、`cdn_flag`、`cdn_fronting`
  - HTTP：`http_status_code`、`title`（+ `title.raw` / `title_contains`）、`http_headers`、`http_header`、`http_body`、`final_url`
  - 证书：`tls_mode`、`tls_version`、`tls_cipher_suite`、`tls_subject`、`tls_issuer`、`tls_names`、`tls_serial_number`、`tls_not_before`、`tls_not_after`、`tls_fingerprint_sha256`、`tls_self_signed`、`tls_hostname_match`
  - Web 资产与指纹：`icon_md5`、`favicon_url`、`favicon_meta`、`js_name`、`js_md5`、`web`（`tech`）、`products`、`jarm`
  - 生命周期：`first_seen`、`first_seen_ms`、`last_seen`、`observed_at_ms`、`task_id`、`execution_id`、`observation_ref`

同时在现有 `current_endpoint_index` 增量补齐 `tls_sni`、`http_host`、`http_status_code` 三个可选字段（additive mapping，无需重建索引），使普通 IP 任务指定 `service_probe_options.server_name` 时也可检索。

---

## 6. 搜索语法与双视角查询

用户侧完全沿用现有 DSL，无需学习新语法，并新增 `sni`、`scheme`、`http.status`（别名 `status_code`）、`cdn_flag`（别名 `cdn`）、`cert` 字段：

```text
domain="app.example.com" && http.status=200
domain_suffix="example.com" && tech="nginx" && cdn_flag=true
sni="pay.example.com" && cert~="Let's Encrypt"
icon_md5="d41d8cd98f00b204e9800998ecf8427e" && port=443
```

### 双视角语义与“先 IP 后 DNS”闭环

`POST /api/search/v2` 新增可选参数 `asset_type`（默认 `"ip"`，可选 `"domain_endpoint"`）：

1. **`asset_type = "ip"`（IP 资产视角，默认兼容）**：
   - `domain=` / `domain_suffix=` 继续通过 `dns_record_index` 反查关联 IP，查出该域名对应主机的全部已知开放端口（含 SSH/MySQL 等非 Web 服务，以及先扫 IP 后补 DNS 的历史结果）。
2. **`asset_type = "domain_endpoint"`（域名端点视角）**：
   - `domain=` 原生命中 `term: {"domain": ...}`，`domain_suffix=` 原生命中 `prefix: {"domain_reversed": ...}`，毫秒级精准定位虚拟主机自身结果，不受 `domain_result_too_broad` 限制；
   - **先 IP 后 DNS 兜底线索**：当按具体 `domain="foo.example"` 查询 `domain_endpoint` 结果为 0 时，服务端自动检查 `dns_record_index` 与 `current_endpoint_index`，若存在 DNS 解析或关联 IP 已知端口，在响应中返回 `dns_clue`（含 `resolved_ips`、`cname_chain`、`known_open_ports`），提示尚未执行域名直连探测并支持按需发起 `domain_probe`，绝不伪造裸 IP 默认站点污染域名资产。

---

## 7. API 参考

### 7.1 创建带域名直连探测的 DNS 任务

```http
POST /api/task/create-dns
Content-Type: application/json

{
  "domains": ["app.example.com", "admin.example.com"],
  "scan_profile": "domain_probe",
  "port": "80,443,8443",
  "level": 2,
  "dispatch_mode": "automatic",
  "remark": "虚拟主机与 CDN 站点直连探测"
}
```

也支持在现有 `service_inventory` / `full_scan` 域名任务中附加 `"domain_probe_enabled": true` 与 `"domain_probe_ports": "80,443,8443"`，同时执行授权网段 IP 扫描与域名直连探测。

### 7.2 搜索 `domain_endpoint`

```http
POST /api/search/v2
Content-Type: application/json

{
  "query": "domain_suffix=\"example.com\" && cdn_flag=true",
  "asset_type": "domain_endpoint",
  "limit": 20,
  "offset": 0
}
```

### 7.3 读取去重后的域名站点 Favicon

```http
GET /api/assets/domain-favicon?icon_md5=<32位十六进制MD5>
```

### 7.4 运行时配置 `domain_probe` 策略

- `GET /api/config/runtime/domain_probe`
- `PUT /api/config/runtime/domain_probe`（管理员权限，乐观锁 `expectedRevision`）
