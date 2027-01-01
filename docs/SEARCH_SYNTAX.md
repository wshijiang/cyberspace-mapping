# 资产搜索语法与 API

本文档描述 Network-Mapping 高级搜索的结果语义、查询语法、字段、标签行为、API、限制和
兼容策略。前端搜索页的测绘模式使用 `POST /api/search/v2`，统计模式使用
`POST /api/search/statistics`。旧版单条件搜索接口暂时保留。

## 1. 搜索结果语义

### 1.1 默认结果单位

每条结果表示一个当前可见的服务端点：

```text
(IP 地址, 端口)
```

因此下面的条件要求同一个端点同时满足端口和服务条件：

```text
port = 443 AND service = "https"
```

返回结果仍包含资产级信息，包括 ASN、ISP、AS 组织、国家、城市和该 IP 的全部有效标签。

每条已授权结果另含 `intel` 自动情报：`available` 表示情报查询是否成功，`risk` 为
`malicious`、`suspicious` 或空，`matches` 保存来源与证据。IP:端口只匹配该端点，IP
证据可匹配同 IP 端点；未命中不表示正常。自动情报与人工 `tags` 独立，现有 `tag`
语法仍查询人工标签，当前没有 `intel.*` 搜索字段。精确 IOC 查询、有效期及审核规则见
[威胁情报说明](THREAT_INTELLIGENCE.md)。

### 1.2 当前状态来源

高级搜索只读取当前用户有权访问且 execution 状态为 `succeeded` 的 observation：

- 普通用户只能搜索自己任务产生的数据；
- 管理员可以搜索全部用户的数据；
- 端口、协议和扫描器取该端点最新 observation；
- 服务和 Banner 取该端点最新的 `service` observation；`source` 在存在服务 observation
  时取该服务来源，否则取端点最新 observation 来源；
- `first_seen`、`last_seen` 是可访问成功 execution 中该端点的首次和末次观察时间；
- IP 情报取当前用户可访问的最新记录；
- 标签按 IP 全局绑定，不属于某一次扫描任务。

扫描器当前只报告发现的开放端口，因此搜索结果表示“曾被成功执行观察到的当前端点视图”，
不会因后续扫描没有发现某端口就自动推断该端口已经关闭。

## 2. 快速开始

搜索单个 IP：

```text
192.0.2.10
```

搜索 CIDR 内的资产：

```text
192.0.2.0/24
```

搜索指定端口：

```text
port = 443
```

组合资产、服务和标签：

```text
ip IN 192.0.2.0/24
AND port IN (80, 443)
AND service ~ "http"
AND tag = "生产环境"
```

搜索最近七天观察到的中国 HTTPS 端点：

```text
country = CN
AND service = "https"
AND last_seen >= now-7d
```

## 3. 语法规则

搜索页会在历史卡片中提示当前可用的字段、运算符和值。输入 `service =`、`tech = v`、
`tag = "生` 或 `service IN (` 时，可按 ↑ / ↓ 选择候选，再按 → 或 Enter 填入。候选行末
说明字段和运算符的含义，例如 `port =` 对应「端口等于」。未加引号的值是候选前缀时会
自动显示匹配项。完整表达式没有待补全内容时显示搜索历史，例如 `tech = vue`。也可在
末尾按 Ctrl + Space 主动查看值推荐。标有「已观测」的候选来自
可见端点，其他候选来自标签目录、固定枚举或常用示例。
观测值仅覆盖高频候选。端口值和其他未列出的合法值均可直接输入和搜索。详见[字段值推荐接口](#84-字段值推荐)。

### 3.1 表达式结构

简化语法如下：

```text
expression     := or_expression
or_expression := and_expression (OR and_expression)*
and_expression:= unary_expression (AND unary_expression)*
unary_expression := NOT unary_expression
                  | ( expression )
                  | predicate
                  | EXISTS(field)
                  | has_endpoint(expression)

predicate      := field operator value
                | field IN value
                | field IN (value, value, ...)
                | field NOT IN (value, value, ...)
                | field:value
```

字段名和关键字不区分大小写。字符串值可以使用单引号或双引号；包含空格、逗号、括号或
关键字的值必须加引号：

```text
tag = "核心生产资产"
banner ~ 'Welcome to nginx'
```

字符串内使用反斜杠转义引号或反斜杠：

```text
tag = "业务方标记：\"重点\""
```

条件之间必须显式写出 `AND` 或 `OR`，当前不支持以空格表示隐式 AND：

```text
# 正确
port = 443 AND service = "https"

# 错误
port = 443 service = "https"
```

### 3.2 逻辑优先级

优先级从高到低为：

1. 括号；
2. `NOT`；
3. `AND`；
4. `OR`。

以下两个查询等价：

```text
country = CN OR port = 443 AND service = "https"
country = CN OR (port = 443 AND service = "https")
```

需要先执行 OR 时必须使用括号：

```text
(country = CN OR country = SG) AND port = 443
```

### 3.3 运算符

| 运算符 | 含义 | 示例 |
|---|---|---|
| `=` | 不区分大小写精确匹配 | `service = "https"` |
| `!=` | 不等于或不存在指定标签 | `tag != "已下线"` |
| `~` | 不区分大小写的文字包含 | `banner ~ "nginx"` |
| `!~` | 不包含指定文字 | `service !~ "unknown"` |
| `>` | 大于 | `port > 1024` |
| `>=` | 大于等于 | `last_seen >= now-7d` |
| `<` | 小于 | `port < 1024` |
| `<=` | 小于等于 | `first_seen <= "2026-08-01T00:00:00Z"` |
| `IN` | 属于集合；对 IP 也表示属于 CIDR | `port IN (80, 443)` |
| `NOT IN` | 不属于集合 | `country NOT IN (US, RU)` |
| `EXISTS(field)` | 字段存在且非空 | `EXISTS(banner)` |

`~` 和 `!~` 是字面包含操作。搜索值中的 `%`、`_` 不会被当作 SQL 通配符，系统会转义后
作为普通字符搜索。当前不支持用户提供正则表达式。

### 3.4 冒号简写

为兼容旧版和方便输入，可以使用 `field:value`：

```text
port:443
service:https
banner:nginx
tag:生产环境
```

冒号会根据字段转换为不同操作：

- `service`、`banner`、`title`、`http_body`、`http.header`、`http.header.<name>`、`js_name`、`tls_subject`、`tls.issuer`、`tls.san`、`isp`、`org`、`city`、
  `scanner`：转换为包含匹配 `~`；
- 其他字段：转换为精确匹配 `=`；
- `ip` 的值为 CIDR 时，按网段包含关系处理。

### 3.5 域名关联搜索

`domain`（别名 `dns.domain`）是资产级字段。搜索会在当前 DNS RR 索引中查找匹配的
域名，收集其 `A`/`AAAA` 地址，并最多跟随 8 层 `CNAME` 后，以得到的 IP 筛选当前可见的
服务端点。结果单位仍是 `(IP 地址, 端口)`，不会把 DNS 记录复制进资产搜索索引：

```text
domain = "www.example.com"
domain ~ "example.com" AND port = 443
domain IN ("api.example.com", "www.example.com") AND service = "https"
```

`domain:` 等同于包含匹配。支持 `=`、`!=`、`~`、`!~`、`IN` 和 `NOT IN`；不支持
`EXISTS(domain)` 或范围比较。域名不允许写在 `has_endpoint(...)` 内。

`domain.suffix = "example.com"` 按 DNS 标签边界匹配 `example.com` 及其任意层级的子域，例如 `api.dev.example.com`。测绘搜索从本地当前 DNS 记录查找这些名称，再沿用 A/AAAA 地址与 CNAME 链匹配端点。`domain.suffix:example.com` 是简写，也支持 `!=`、`IN` 和 `NOT IN`。较宽的查询触及 DNS 记录或 CNAME 上限时，可改用更具体的后缀。

```text
domain.suffix = "example.com" AND port = 443
domain.suffix IN ("example.com", "example.net")
```

测绘结果与 IP 资产详情都通过 `domains` 字段返回当前 `A` 或 `AAAA` 记录指向该 IP 的域名。测绘结果中每个 IP 最多返回 8 个名称，资产详情最多返回 50 个。普通用户按 DNS 记录最后一次观察的任务归属读取，具有相应全局搜索或资产详情权限的用户可读取各自入口的全局 DNS 关联。

域名搜索依赖 Elasticsearch DNS RR 索引。DNS 记录超过 10000 条、CNAME 链的唯一域名超过
1000 个时，接口返回 HTTP `422` 和 `DOMAIN_RESULT_TOO_BROAD`，请改用精确域名或增加其他
条件；索引不可用时返回 HTTP `503`，不会回退到 PostgreSQL 并返回不完整结果。

对于复杂查询建议使用完整运算符，语义更明确。

## 4. 字段参考

### 4.1 资产级字段

资产级字段属于 IP，不随结果端口变化。

| 字段 | 类型 | 支持操作 | 说明 |
|---|---|---|---|
| `ip`、`network` | IP/CIDR | `=`、`!=`、`IN`、`NOT IN` | `network` 是 `ip` 的别名 |
| `domain`、`dns.domain` | 域名 | `=`、`!=`、`~`、`!~`、`IN`、`NOT IN` | 经当前 A/AAAA 与 CNAME 链关联到 IP；仅 Elasticsearch |
| `domain.suffix` | 域名后缀 | `=`、`!=`、`IN`、`NOT IN` | 按 DNS 标签边界匹配根域及子域，并关联对应 IP |
| `asn` | 文本 | `=`、`!=`、`~`、`!~`、`IN`、`NOT IN` | `AS4134` 与 `4134` 精确匹配等价 |
| `isp` | 文本 | `=`、`!=`、`~`、`!~`、`IN`、`NOT IN` | ISP 名称 |
| `org`、`as_org` | 文本 | `=`、`!=`、`~`、`!~`、`IN`、`NOT IN` | AS 组织；`as_org` 是别名 |
| `country`、`country_code` | 两位代码 | `=`、`!=`、`IN`、`NOT IN` | 例如 `CN`、`US` |
| `city`、`city_name` | 文本 | `=`、`!=`、`~`、`!~`、`IN`、`NOT IN` | 城市名称 |
| `tag` | 文本 | `=`、`!=`、`~`、`!~`、`IN`、`NOT IN` | 标签名称 |
| `tag.id` | 正整数 | `=`、`!=`、`IN`、`NOT IN` | 稳定标签 ID |
| `tag.kind` | 枚举 | `=`、`!=`、`IN`、`NOT IN` | `info`、`malicious`、`benign` |

示例：

```text
ip IN 2001:db8::/32 AND country = CN
asn IN (4134, AS4837)
org ~ "Cloud"
tag.kind = malicious
```

IPv6 可以直接使用；在复杂表达式中也可以加引号：

```text
ip = 2001:db8::10
ip IN "2001:db8::/32"
```

### 4.2 端点与服务字段

以下字段默认作用于当前 `(IP, port)` 结果行：

| 字段 | 类型 | 支持操作 | 说明 |
|---|---|---|---|
| `port` | 1–65535 | 比较、`IN`、`NOT IN` | 开放端口 |
| `protocol` | 文本 | `=`、`!=`、`~`、`!~`、`IN`、`NOT IN` | 例如 `tcp` |
| `service` | 文本 | `=`、`!=`、`~`、`!~`、`IN`、`NOT IN` | 最新服务识别结果 |
| `banner` | 文本 | `=`、`!=`、`~`、`!~`、`IN`、`NOT IN` | 最新服务 Banner |
| `title`、`http.title` | 文本 | `=`、`!=`、`~`、`!~`、`IN`、`NOT IN` | 最新 HTTP 页面标题 |
| `http_body`、`http.body` | 文本 | `=`、`!=`、`~`、`!~`、`IN`、`NOT IN` | 截断后的最新 HTTP 正文，仅用于搜索 |
| `http.header`、`header`、`http_header` | 文本 | `=`、`!=`、`~`、`!~`、`IN`、`NOT IN`、`EXISTS` | 归一化后的 HTTP 响应头行（`name: value`），冒号简写为包含匹配，最少 2 个字符 |
| `http.header_name`、`header_name`、`http_header_name` | 文本 | `=`、`!=`、`~`、`!~`、`IN`、`NOT IN`、`EXISTS` | 归一化后的 HTTP 响应头名称（小写连字符，如 `x-powered-by`），支持字段值推荐 |
| `http.header.<name>`、`header.<name>`、`http_header.<name>` | 文本 | `=`、`!=`、`~`、`!~`、`IN`、`NOT IN`、`EXISTS` | 按指定响应头名称匹配其值（大小写不敏感，下划线自动归一为连字符），`EXISTS(http.header.<name>)` 判断该头是否存在 |
| `icon_md5`、`icon`、`web.icon` | 文本 | `=`、`!=`、`~`、`!~`、`IN`、`NOT IN`、`EXISTS` | favicon 内容 MD5（32 位十六进制，大小写不敏感），与 Hunter `web.icon` / 360 Quake `favicon.hash` 同算法 |
| `js_name`、`js.name` | 文本 | `=`、`!=`、`~`、`!~`、`IN`、`NOT IN`、`EXISTS` | 页面引用的外部 JS 路径；冒号简写为包含匹配 |
| `js_md5`、`js.md5` | 文本 | `=`、`!=`、`~`、`!~`、`IN`、`NOT IN`、`EXISTS` | 外部 JS 内容 MD5，与 FOFA `js_md5` 同算法 |
| `tls_subject`、`tls.subject` | 文本 | `=`、`!=`、`~`、`!~`、`IN`、`NOT IN` | 最新 TLS 证书 Subject |
| `tls.issuer` | 文本 | `=`、`!=`、`~`、`!~`、`IN`、`NOT IN` | 最新 TLS 证书签发者 |
| `tls.names`、`tls.san` | 文本 | `=`、`!=`、`~`、`!~`、`IN`、`NOT IN` | 证书名称及 DNS/IP SAN |
| `tls.mode` | 枚举 | `=`、`!=`、`IN`、`NOT IN` | `direct`、`implicit` 或 `starttls` |
| `tls.version` | 文本 | `=`、`!=`、`~`、`!~`、`IN`、`NOT IN` | 协商出的 TLS 版本 |
| `tls.cipher`、`tls.cipher_suite` | 文本 | `=`、`!=`、`~`、`!~`、`IN`、`NOT IN` | 协商出的密码套件 |
| `tls.serial`、`tls.serial_number` | 文本 | `=`、`!=`、`~`、`!~`、`IN`、`NOT IN` | 叶子证书序列号 |
| `tls.fingerprint`、`tls.fingerprint_sha256` | 文本 | `=`、`!=`、`~`、`!~`、`IN`、`NOT IN` | 叶子证书 SHA-256 指纹 |
| `tls.self_signed` | 布尔 | `=`、`!=` | 是否为自签名证书 |
| `tls.not_before`、`tls.not_after` | 时间 | `=`、`!=`、`>`、`>=`、`<`、`<=` | 叶子证书有效期 |
| `source` | 文本 | `=`、`!=`、`~`、`!~`、`IN`、`NOT IN` | observation 来源 |

示例：

```text
port >= 8000 AND port <= 8999
protocol = tcp AND port IN (22, 80, 443)
service = "https" AND banner ~ "nginx"
title ~ "camera" AND http.body ~ "hikvision"
http.header ~ "X-Powered-By: PHP"
http.header.server ~ "nginx" AND EXISTS(http.header.set-cookie)
http.header_name = "x-jenkins"
NOT EXISTS(http.header.strict-transport-security) AND service = "https"
icon_md5 = "22eeab765346f14faf564a4709f98548"
js_name ~ "jquery" AND port = 443
js_md5 = "82ac3f14327a8b7ba49baa208d4eaa15"
tls.subject ~ "example.com"
service = "smtps" AND tls.self_signed = true
service = "smtp" AND tls.mode = starttls
tls.not_after < "2026-10-01T00:00:00Z"
tls.san = "mail.example.com"
EXISTS(service) AND NOT EXISTS(banner)
```

Banner、标题、HTTP Body、HTTP 整条响应头（`http.header`）和 TLS Subject 查询值最少需要两个字符；
`http.header_name`、`http.header.<name>` 及其他文本值长度必须在 1–128 个字符之间。搜索结果列表不会返回完整 HTTP Body 和完整响应头索引字段。

**网页资产字段的数据来源**：`icon_md5`、`js_name`、`js_md5` 来自扫描器的网页内容
富化（`[service_detection.web_content]`，默认开启，可在扫描器配置页或服务器 CLI
`scanner-config set-web-content` 调整开关与上限，创建任务时也可单独关闭）。扫描器
对识别为 http/https 的端点并发抓取 favicon（原始字节上限默认 64KB，服务端计算
MD5）、同源外部 JS（默认每页最多 10 个，只记录路径与 MD5，不保存 JS 内容），并在
原探测遇到重定向或空正文时补抓落地页正文。历史数据没有富化证据时，`js_name` 仍可
从已存正文被动提取路径（无哈希）；`icon_md5` 与图标展示需要重新扫描。

### 4.3 扫描器字段

| 字段 | 类型 | 支持操作 | 说明 |
|---|---|---|---|
| `scanner`、`scanner_name` | 文本 | `=`、`!=`、`~`、`!~`、`IN`、`NOT IN` | 最新端点 observation 对应的扫描器名称或 ID |

```text
scanner ~ "上海" AND port = 443
```

### 4.4 时间字段

| 字段 | 类型 | 支持操作 | 说明 |
|---|---|---|---|
| `first_seen` | 时间 | `=`、`!=`、`>`、`>=`、`<`、`<=` | 首次观察时间 |
| `last_seen` | 时间 | `=`、`!=`、`>`、`>=`、`<`、`<=` | 最近观察时间 |
| `tls.not_before` | 时间 | `=`、`!=`、`>`、`>=`、`<`、`<=` | 证书生效时间 |
| `tls.not_after` | 时间 | `=`、`!=`、`>`、`>=`、`<`、`<=` | 证书失效时间 |

支持 RFC 3339：

```text
last_seen >= "2026-08-01T00:00:00+08:00"
```

支持相对当前时间：

```text
last_seen >= now-30m
last_seen >= now-24h
last_seen >= now-7d
last_seen >= now-4w
```

相对时间单位：`m` 分钟、`h` 小时、`d` 天、`w` 周。数值必须为正整数。

## 5. 标签查询语义

标签通过 `asset_tag` 目录定义，通过 `asset_ip_tag` 绑定到 IP。同一个标签会应用到该 IP 的
所有端口和历史任务。

### 5.1 同时拥有多个标签

```text
tag = "公网" AND tag = "核心资产"
```

含义是同一个 IP 同时拥有两个标签。服务端为每个条件生成独立的存在性判断，不会要求一条
标签记录同时拥有两个名称。

### 5.2 排除标签

```text
tag != "已下线"
```

含义是该 IP 不存在名为“已下线”的有效标签。没有任何标签的资产也可以满足该条件。

以下写法等价：

```text
tag != "已下线"
NOT tag = "已下线"
```

### 5.3 标签集合和分类

```text
tag IN ("生产环境", "预发布环境")
tag.kind = malicious
tag.kind IN (malicious, info)
```

`tag.kind` 的值必须使用小写 `info`、`malicious` 或 `benign`。

## 6. 跨端点资产条件

普通端点条件必须由同一结果行满足：

```text
port = 443 AND service = "https"
```

搜索“同一个 IP 同时存在 80 和 443 两个端点”时，必须使用 `has_endpoint`：

```text
has_endpoint(port = 80) AND has_endpoint(port = 443)
```

搜索 80 端口，并要求同一 IP 还存在 HTTPS 443 端点：

```text
port = 80 AND has_endpoint(port = 443 AND service = "https")
```

`has_endpoint(...)` 内只允许使用端点字段：

```text
port, protocol, service, banner, title, http_body, http.header, http.header_name, http.header.<name>, icon_md5, js_name, js_md5, tls.*, source
```

资产字段应写在函数外部：

```text
# 正确
tag = "生产环境" AND has_endpoint(port = 443)

# 错误
has_endpoint(tag = "生产环境" AND port = 443)
```

`has_endpoint` 不能嵌套。只使用 `has_endpoint` 而不指定外层端口时，会返回满足资产条件的
全部端点；如果只希望展示某个端点，应同时增加外层 `port` 或 `service` 条件。

## 7. 常用查询示例

### 7.1 Web 服务

```text
port IN (80, 443, 8080, 8443)
AND (service ~ "http" OR banner ~ "nginx" OR banner ~ "apache")
```

### 7.2 暴露的数据库服务

```text
service IN (mysql, postgresql, mongodb, redis)
OR port IN (3306, 5432, 27017, 6379)
```

### 7.3 最近出现的高位端口

```text
port > 1024 AND first_seen >= now-24h
```

### 7.4 指定网段内的恶意资产

```text
ip IN 10.20.0.0/16 AND tag.kind = malicious
```

### 7.5 有服务名但没有 Banner

```text
EXISTS(service) AND NOT EXISTS(banner)
```

### 7.6 同时提供 SSH 和 HTTPS

```text
has_endpoint(port = 22 AND service ~ "ssh")
AND has_endpoint(port = 443 AND service ~ "https")
```

### 7.7 按 favicon / JS 指纹找同类资产

```text
icon_md5 = "22eeab765346f14faf564a4709f98548" AND country = CN
js_name ~ "jquery" AND js_name ~ "bootstrap"
js_md5 IN ("82ac3f14327a8b7ba49baa208d4eaa15", "900150983cd24fb0d6963f7d28e17f72")
EXISTS(icon_md5) AND port = 8443
```

`icon_md5` 可直接粘贴 Hunter `web.icon` / Quake `favicon.hash` 的值；`js_md5` 与
FOFA `js_md5` 一致。搜索结果页「网页 / TLS」列头部、资产详情与任务详情会展示已抓取
的 favicon（没有则不展示），悬停可复制哈希并一键发起 `icon_md5` 搜索。

## 8. HTTP API

### 8.1 请求

```text
POST /api/search/v2
Content-Type: application/json
```

接口要求有效登录 Session 和 CSRF Token。前端统一 HTTP 客户端会自动附加
`X-CSRF-Token`。

请求体：

```json
{
  "query": "country = CN AND port = 443 AND tag = \"生产环境\"",
  "limit": 50,
  "offset": 0,
  "sort_field": "last_seen",
  "sort_order": "desc"
}
```

| 参数 | 必填 | 默认值 | 范围 | 说明 |
|---|---|---|---|---|
| `query` | 是 | 无 | 最多 2048 字符 | 搜索表达式 |
| `limit` | 否 | 50 | 1–100 | 每页条数 |
| `offset` | 否 | 0 | `offset + limit ≤ 10000` | 分页偏移；最多浏览前 10000 条 |
| `sort_field` | 否 | `last_seen` | `last_seen`、`first_seen`、`ip`、`port` | 排序字段 |
| `sort_order` | 否 | 时间字段为 `desc`，IP/端口为 `asc` | `asc`、`desc` | 排序方向 |

排序在 Elasticsearch 中针对全部匹配结果执行，然后分页。默认结果按最近扫描时间降序、IP 升序、端口升序排列。同值时使用固定的端点键维持确定顺序；首次发现时间缺失的结果排在末尾。排序字段和方向只接受上述枚举值，非法值或超出分页窗口返回 HTTP `400`。索引在两次翻页之间若有更新，偏移分页仍可能出现重复或遗漏；需要遍历全部结果时请使用[后台导出](DATA_EXPORT.md)（「全部」范围经 PIT + search_after 稳定遍历，不受 10k 窗口限制），或在搜索页「导出」modal 中选择本页/全部并调整导出字段。

### 8.2 成功响应

```json
{
  "query_type": "advanced",
  "query": "country = CN AND port = 443",
  "items": [
    {
      "ip_address": "192.0.2.10",
      "port": 443,
      "protocol": "tcp",
      "service": "https",
      "banner": "nginx",
      "icon_md5": "22eeab765346f14faf564a4709f98548",
      "favicon_url": "https://192.0.2.10/favicon.ico",
      "favicon": { "content_type": "image/x-icon", "size": 1150 },
      "js_names": ["/static/js/app.js"],
      "scanner_name": "scanner-east-1",
      "scan_time": 1787270400000,
      "asn": "4134",
      "isp": "Example ISP",
      "as_org": "Example Network",
      "country_code": "CN",
      "country_name": "China",
      "region_name": "Shanghai",
      "city_name": "Shanghai",
      "tags": [
        {
          "id": 1,
          "name": "生产环境",
          "kind": "info",
          "description": null
        }
      ]
    }
  ],
  "total": 1,
  "limit": 50,
  "offset": 0,
  "sort_field": "last_seen",
  "sort_order": "desc",
  "took_ms": 42,
  "es_took_ms": 18,
  "es_wall_ms": 24,
  "dns_took_ms": 6,
  "intel_took_ms": 4
}
```

`scan_time` 是 `last_seen` 的 Unix 毫秒时间戳。`sort_field` 和 `sort_order` 回显实际使用的排序设置。

`icon_md5` / `favicon_url` / `favicon` / `js_names` 为网页资产字段，无富化数据时省略或为空。
`favicon` 只含元数据（`content_type`、`size`）；图标字节经
`GET /api/assets/favicon?ip=<ip>&port=<port>[&protocol=<tcp|udp>]` 中继读取（服务端只读
Elasticsearch 存储、不访问目标，`Cache-Control: private, max-age=86400`，`ETag` 为
`icon_md5`，无图标返回 404），搜索响应不内联 base64 以控制体积。资产详情端口列表
（`GET /api/assets/ports`）同样返回 `icon_md5`、`favicon`、`js_names`、`js_md5s`。

`took_ms` 是服务端处理本次搜索的总耗时（毫秒），从进入搜索处理开始计时，包含
Elasticsearch 查询、情报标注、自动目标生成评估、联测合流与域名关联补充。`es_took_ms` 是
主搜索路径的 Elasticsearch 自报耗时（各响应 `took` 字段之和，毫秒），涵盖主查询与
`has_endpoint(...)`/`domain` 条件的扩展解析查询。复合聚合分页与 DNS 记录检索可能发起多次
Elasticsearch 请求。两者差值可近似反映服务端附加处理（情报标注、
生成评估等）与网络往返开销。`es_wall_ms` 是主 Elasticsearch 调用的墙钟耗时
（毫秒，含网络往返与响应解析）。`dns_took_ms` 是查询已有 DNS 记录的累计耗时，包含域名条件
解析和结果域名查找。`intel_took_ms` 是威胁情报标注的累计耗时（毫秒，含联测新增端点的
补充标注）。搜索页在结果摘要中展示 `took_ms`，悬停「· 耗时」可见总耗时、ES 服务端、ES 往返、
DNS耗时和情报标注。旧版服务端
不返回这些字段，前端自动隐藏或回退单行展示。

### 8.3 语法错误

语法、字段、类型或操作符校验失败时返回 HTTP `422`：

```json
{
  "code": "SEARCH_SYNTAX_ERROR",
  "message": "条件之间需要使用 AND 或 OR",
  "span": {
    "start": 11,
    "end": 18
  }
}
```

`span` 是前端 JavaScript 字符串使用的 UTF-16 起止位置，可直接传给输入框的
`setSelectionRange(start, end)`。

分页参数错误返回 HTTP `400`；数据库或连接池异常返回 HTTP `500`。关闭 PostgreSQL
回退且 Elasticsearch 不可用时返回 HTTP `503`。响应不会暴露内部 SQL、认证信息和底层错误。

### 8.4 字段值推荐

```text
GET /api/search/values?field=service
```

需要有效登录及读取结果权限。接口只接收 `field` 参数，取值为下表中的规范 DSL 字段名。
缺少字段、字段超出推荐范围或存在额外参数时返回 HTTP `400`。前端会将 `country_code`、
`web.tech` 等别名转换为规范名称。

| 类型 | 观测字段 |
|---|---|
| 资产与端点 | `asn`、`country`、`protocol`、`service`、`source` |
| TLS | `tls.mode`、`tls.version`、`tls.cipher`、`tls.self_signed` |
| 操作系统 | `os.family`、`os.distribution`、`os.version`、`os.confidence`、`os.status`、`os.score` |
| Web 与产品 | `web.status`、`tech`、`product` |

```json
{
  "values": ["https", "http", "ssh"],
  "retry_after_ms": 120000
}
```

服务端对当前端点投影做聚合，沿用资产搜索的可见范围。管理员读全局投影，其他账号读取
自己的用户投影。接口返回最多 48 个按频次排序的字符串值。`tech` 和 `product` 返回 ID，
`product` 过滤已退役的产品 ID。端点详情、计数和分片不完整的结果均不返回。接口只读，
直接查询现有索引，适用范围为当前用户可见的整批端点，输入框里的其他搜索条件不会改变排名。

每个服务进程按可见范围和字段最多缓存 1,024 项。成功结果缓存 120 秒。到期后，仍在
10 分钟有效期内的上一批候选会立即返回，并在后台刷新。同一项合并为一次聚合，每个进程
最多同时刷新 4 项，Elasticsearch 聚合超时为 350 毫秒，HTTP 请求超时为 1 秒。冷请求
可等待这次有时限的刷新，前端同时展示已有的常用建议。失败或无刷新名额时，重试间隔为
10 秒，缺少可用缓存时返回空列表。浏览器会按 `retry_after_ms` 复用内存中的列表，并在
本地匹配输入前缀。接口响应带有 `Cache-Control: private, no-store`。

### 8.5 搜索统计

使用与测绘模式相同的搜索表达式，汇总当前端点投影中所有匹配的可见端点。需要有效会话、
CSRF 请求头和读取结果权限。管理员读取全局投影，其他账号读取自己的用户投影。统计只读取
现有索引，不触发联测或自动生成扫描任务。

```http
POST /api/search/statistics
Content-Type: application/json
```

```json
{
  "query": "country = CN AND port IN (80, 443)",
  "group_by": "service"
}
```

`group_by` 必填，可选 `service`（识别服务）、`port`（端口号）、`protocol`（传输协议）、
`country`（国家／地区代码）、`asn`（自治系统编号）、`isp`（网络运营商）、`tech`（技术栈 ID）
和 `cdn_provider`（CDN 厂商）。端口分组按端口号合并，TCP 和 UDP 端点分别计入端点总数。
技术栈按 ID 统计使用该技术的端点数。同一端点在每个技术分组中最多计一次，可计入多个技术分组。
没有已识别技术的端点计入 `missing_count`。

用 `cdn.is_cdn = true` 筛选 CDN 端点后，可以按 `asn` 分组。每组可返回 `isp`，取该组匹配
端点中最常见的非空运营商名称。缺少 ASN 的端点计入 `missing_count`。

```json
{
  "query": "country = CN AND port IN (80, 443)",
  "group_by": "service",
  "data": {
    "total": 12,
    "buckets": [
      {"key": "https", "count": 8},
      {"key": "http", "count": 3}
    ],
    "missing_count": 1,
    "count_error_upper_bound": 0
  },
  "took_ms": 18,
  "es_took_ms": 7,
  "es_wall_ms": 16,
  "dns_took_ms": 4
}
```

`total` 是精确的端点数，不受结果分页或 10,000 条浏览窗口限制。 `buckets` 最多返回 10 个
已知分组，按端点数降序排列。 `key` 始终为字符串，包括端口号。 `missing_count` 单独计数，
不占用 Top 10 名额。页面用分组端点数除以 `total` 计算占比。技术栈分组的占比之和可能超过
100%。分片聚合误差上界
`count_error_upper_bound` 大于 0 时，已知分组的排名和计数可能近似。

`took_ms` 是服务端处理统计请求的总耗时，`es_took_ms` 是 Elasticsearch 自报的耗时，
`es_wall_ms` 是 Elasticsearch 查询路径的墙钟耗时，`dns_took_ms` 是域名条件解析所用的
DNS 记录查询耗时。各项均以毫秒计。涉及 `has_endpoint` 或域名条件时，Elasticsearch 耗时包含条件扩展。

请求参数无效返回 HTTP `400`。语法错误沿用 [语法错误响应](#83-语法错误)，含 UTF-16
位置。索引不可用、查询超时或分片失败返回 HTTP `503`，不返回部分结果。
成功响应带有 `Cache-Control: private, no-store`。

## 9. 查询限制与安全

服务端执行以下限制：

| 限制 | 数值 |
|---|---:|
| 查询长度 | 2048 字符 |
| 逻辑/函数嵌套 | 12 层 |
| 条件数量 | 50 个 |
| 单个 `IN` 列表 | 100 个值 |
| 文本值长度 | 1–128 字符 |
| Banner/标题/HTTP Body/TLS Subject 值长度 | 2–128 字符 |
| 每页结果 | 1–100 条 |
| 最大 offset | 10000 |

查询字符串不会作为 SQL 或 Elasticsearch JSON 片段执行：

- 字段和操作符必须来自服务端白名单；
- PostgreSQL 搜索值使用绑定参数，Elasticsearch 查询由受控 AST 生成；
- `%`、`_` 在包含搜索中作为普通字符；
- 用户权限过滤由服务端固定注入，搜索语法不能覆盖；
- 当前不开放任意 `scan_observation.data` JSON 路径和正则搜索。

## 10. 域名资产搜索

域名发现（发现范围）产生的域名资产保存在独立的 Elasticsearch 索引中，不属于上述端点搜索结果。搜索页选择“域名资产”模式，或直接调用接口：

```text
GET /api/domain-assets/search?q=<语句>&scope=<范围 ID，可选>&sort=first_seen&order=desc&size=50&after=<上一页返回的 next>
```

语法与上文相同（`字段 运算符 值`、`AND`/`OR`/`NOT`、括号、`IN (...)`、`EXISTS(字段)`），直接输入关键词按域名包含匹配。字段可带 `domain_asset.` 前缀，如 `domain_asset.status = resolved`。

| 字段 | 说明 |
|---|---|
| `domain`（`name`） | 域名，支持 `*.example.com` |
| `domain.suffix` | 域名名称的后缀，包含根域本身与子域。支持 `=`、`!=`、`IN`、`NOT IN` |
| `suffix`（`root`） | 所属根域 |
| `label` | 域名标签 |
| `status` | `candidate` / `resolved` / `unresolved` / `wildcard_only` / `stale` / `excluded` |
| `source` | 发现来源：`seed`、`manual`、`ct_crtsh`、`local_inventory`、`dns_graph`、`tls_san`、`bruteforce`、`permutation`、`related_root` |
| `confidence`、`depth` | 置信度（0–100）、发现深度 |
| `first_seen`、`last_seen`、`last_resolved` | 时间字段，支持相对时间如 `now-7d` |
| `ip`（`address`）、`cname` | 解析结果；`ip` 支持 CIDR |
| `authorized` | 是否解析到范围授权网段 |
| `scope` | 发现范围 ID |

可见范围沿用现有权限：只能搜索自己可见的发现范围；拥有 `search_all_data` 可搜索所有范围，列表项的 `detail_allowed` 表示是否可打开资产详情（他人范围需 `read_all_assets`）。结果使用 `search_after` 游标分页，响应的 `next` 为空表示没有更多结果。

## 11. 兼容旧版搜索

`POST /api/search/v2` 接受旧版单条件输入：

| 旧输入 | 等价高级语法 |
|---|---|
| `192.0.2.10` | `ip = 192.0.2.10` |
| `192.0.2.0/24` | `ip IN 192.0.2.0/24` |
| `port:443` | `port = 443` |
| `service:https` | `service ~ "https"` |
| `banner:nginx` | `banner ~ "nginx"` |

以下旧接口暂时保留，供尚未迁移的客户端使用：

```text
GET /api/search/ip
GET /api/search/network
GET /api/search/port
GET /api/search/service
GET /api/search/banner
```

这些 GET 接口也接受相同的可选 `sort_field`、`sort_order` 查询参数，并遵守相同的分页窗口限制；未传参数时保持原有默认顺序。

新客户端应只使用 `/api/search/v2`，避免把查询拆分为互斥的搜索类型。

## 12. 当前边界与后续方向

当前版本尚未提供：

- 正则表达式；
- 任意 JSON 路径查询；
- 标签命名空间和端口级标签；
- facets 聚合；
- 保存查询和变化订阅；
- 游标分页。

如果新增 TLS、HTTP、证书等扫描字段，应先将稳定字段加入后端字段注册表并建立对应索引，
不应直接开放用户控制的 JSON 路径或 SQL 表达式。

## 操作系统线索字段

`os.family`、`os.distribution`、`os.version`、`os.confidence`、`os.status`、`os.score`
属于端点字段，均支持 `service.os.*` 同义写法。`os.score` 为 0–100 的整数规则得分，
不表示概率；`os.version` 仅来自明确的服务系统字段，可能为空。

```text
os.family = linux AND os.distribution = ubuntu
os.status = conflict
has_endpoint(os.family = windows) AND has_endpoint(port = 445)
```

字段含义及过期行为见[操作系统识别](OS_DETECTION.md)。资产级宿主机摘要不作为这些
端点条件的匹配对象；新数据在后台处理期间可显示 `pending`。

## Web 技术栈字段

`tech`（别名 `web.tech`）属于端点字段，支持 `=`、`!=`、`IN`、`NOT IN` 和 `EXISTS`。
使用组件 ID，或 `ID@版本` 精确限定同一组件。版本大小写保持原样，组件 ID 大小写不敏感。
`web.status` 查询 `pending/identified/unknown/partial/unsupported/not_web`。

```text
tech = elasticsearch
tech = "elasticsearch@8.19.0"
tech = nginx
tech = "jquery@3.7.1"
tech IN (wordpress, drupal)
has_endpoint(port = 8443 AND tech = nextjs)
web.status = partial
```

名称与版本由同一 ES nested 查询关联。否定条件包含尚未识别的端点；需要时附加
`web.status = identified`。不支持 `tech ~` 或独立的非关联版本字段。
证据范围与过期语义见 [Web 框架与组件识别](WEB_DETECTION.md)。

Web 技术目录现支持 `tech = minio`、`tech = s3`、`tech = gitlab` 和 `tech = git`；
产品身份与协议能力分别判断，证据要求见 [技术目录](WEB_TECHNOLOGY_CATALOG.md)。

## 服务产品

`service` 保持应用协议语义；`product` 查询 `products[]` 中已保存的 C2 部署候选和挖矿软件声明，候选的实际用途仍需复核。`tech` 继续查询 Web 技术栈，例如 `tech = nginx` 和 `tech = apache`。支持 `=`、`!=`、`IN`、`NOT IN`、`EXISTS(product)`，值为产品 ID 或 `ID@版本`。版本条件与 ID 在同一 nested 产品内匹配，当前 C2 候选的版本为空，XMRig 可查询自报版本，否定表示没有对应产品，并不表示目标正常。

```text
service = https AND product = cobalt_strike
product IN (sliver, qakbot)
product IN (bitrat, quasarrat, orcusrat, venomrat_branch)
product IN (fennec_rat, chaos_rat)
product = supershell
product IN (poshc2, caldera, hookbot, adaptixc2)
product IN (deimosc2, brute_ratel, covenant, nimplant, merlin)
product IN (mythic, empire)
product = "xmrig@6.24.0"
```

当前产品范围、候选含义、API 字段与存量数据进入搜索的方法见[服务产品识别](SERVICE_PROTOCOLS.md#服务产品识别)。

### JARM 指纹

`jarm` 匹配端点投影中成功取得的完整 62 位十六进制指纹，接受大小写输入。支持 `=`、`!=`、`IN`、`NOT IN` 和 `EXISTS(jarm)`。否定条件只匹配持有有效指纹的端点。下面的完整值为 Sliver mTLS 的公开参考样本。

```text
jarm = "28d28d28d00028d00043d28d28d43d47390d982d099a542ccbc90628951062"
EXISTS(jarm)
has_endpoint(product = sliver AND jarm = "28d28d28d00028d00043d28d28d43d47390d982d099a542ccbc90628951062")
```

单独命中表示 TLS 指纹相同。端点投影从该次产品观察取得指纹，更新的服务观测没有有效指纹时当前搜索不返回旧值。存量有效指纹可通过[重建端点投影](SERVICE_PROTOCOLS.md#存储升级与回滚)进入搜索。

### JA3S 指纹

`ja3s` 匹配端点投影中成功提取的完整 32 位十六进制被动 TLS `ServerHello` 指纹（BSD-3-Clause JA3S），接受大小写输入。支持 `=`、`!=`、`IN`、`NOT IN` 和 `EXISTS(ja3s)`，且需要服务识别查看权限。

```text
ja3s = "ec74a5c51106f0419184d0dd08fb05bc"
EXISTS(ja3s)
has_endpoint(product = sliver AND ja3s = "ec74a5c51106f0419184d0dd08fb05bc")
```
