# 数据管理 · 后台导出（搜索语句 → CSV）

[文档中心](README.md)

用户可通过 Web 管理端或服务器 CLI，把**搜索语句匹配的资产端点数据**交给后台导出：服务器 worker 执行查询、流式写入 CSV 文件并保存至服务器本地、S3 兼容对象存储或两个位置，Web 端可选下载来源。导出与资产搜索使用同一 DSL、同一数据范围规则，适合大批量结果离线分析。

- Web 入口：侧边栏「**数据管理 → 导出**」（`/data/export`）；搜索页结果区「**导出**」按钮（可选本页/全部、调整字段）。
- CLI 入口：`cyberspace-mapping-server export …`（与 `import` 同级）。**CLI 仅创建/查看/取消任务，文件下载仅 Web 提供。**

## 架构与口径

- **后台执行**：Web 与 CLI 都只在 PostgreSQL 创建任务（`data_export_task`），由服务器进程内的导出 worker 认领执行（租约模式，与数据导入一致）。服务器离线时任务保持待执行，启动后自动继续；租约过期的运行中任务从头重跑（导出只读、幂等）。
- **与搜索同口径**：同一搜索 DSL（`parse_and_compile_elasticsearch`）、同一排序定义。创建任务时**快照数据范围**（管理员 `global`，普通用户 `user` 级），后台执行期间角色变化不影响结果口径。
- **只读本地索引**：导出查询 `current_endpoint` 索引，**不触发联测**。联测完成的数据本就自动入库，会被后续导出自然覆盖；搜索页展示态中尚未入库的联测端点不在导出范围内。匹配条数以本地索引 count 为准（`POST /api/data-export/preview`），与搜索页 total（可能含联测合并新增）可能有差异。
- **突破 10k 浏览窗口**：搜索页分页受 `offset + limit ≤ 10000` 限制；「全部」导出使用 Elasticsearch **PIT + search_after** 分批遍历（排序含 `endpoint_key` tie-breaker，全序稳定），不受该窗口限制，行数上限由 `max_rows` 约束。PIT id 若被 ES 轮换，逐批跟随最新 id 并在结束时清理。
- **拒绝不完整结果**：「本页」与「全部」导出均校验 ES 响应的 `timed_out` 与失败分片（`allow_partial_search_results=false` + 响应校验），不完整响应直接使任务失败，不会写出半份 CSV 后标记完成。
- **流式写入**：逐批拉取、缓冲写入文件，内存占用与结果规模无关；边写边累计 SHA-256 与文件大小。

## 导出范围与字段

创建任务时选择：

| 范围 | 说明 |
|---|---|
| `page`（本页） | 导出当前分页窗口（`offset`/`limit`，`offset + limit ≤ 10000`），与搜索页所见一致 |
| `all`（全部） | 导出语句匹配的全部端点；创建时按预览 count 校验 `max_rows`，worker 首批兜底校验 |

字段目录由 `GET /api/data-export/schema` 下发（单一事实来源，Web modal 与 CLI 共用），列顺序与标签对齐搜索页原「导出当前页 CSV」表头：基础（IP/端口/协议/服务/Banner/网页标题/扫描时间/标签/数据来源）、系统（8 列 OS 推断）、技术栈（5 列 Web 推断）、TLS（11 列证书信息）、归属（ASN/AS 组织、位置）。默认全选；可任意勾选子集（至少 1 个），列顺序按目录固定。

CSV 格式：UTF-8 带 BOM、CRLF 行尾、RFC4180 引号；单元格公式注入防护（`= + - @` 或制表符/换行开头前置 `'`），与前端既有导出规则一致。时间列按系统时区设置（「设置 → 常规」）格式化为 `YYYY-MM-DD HH:mm:ss`。「数据来源」列恒为「本地」（见上文口径）。

## 数据集：域名资产

除默认的资产端点（`dataset=endpoints`）外，创建任务与预览接口支持 `dataset=domain_assets`，导出域名发现（发现范围）的域名资产：

- 查询语法为[域名资产语法](SEARCH_SYNTAX.md#10-域名资产搜索)；可见范围沿用发现范围权限——普通用户只导出自己的范围，拥有 `search_all_data` 或管理员可导出所有范围。创建时把可见范围 ID 快照进任务过滤器，之后范围权限变化不改变既有任务口径。
- 仅支持 `scope=all`，字段目录见 `GET /api/data-export/schema` 的 `data.domain_assets`（域名、发现范围、状态、来源、置信度、深度、根域、解析地址、CNAME、授权网段内、首次发现、最近发现、最近解析）；`fields` 省略时导出全部列。
- 按 `domain, scope_id` 做 `search_after` 分页，不依赖 PIT；同样受 `max_rows` 约束，创建时按匹配数校验。工作台“后台导出全部”调用该接口，同步导出（≤50,000 行）仍保留。
- CLI 目前只创建端点数据集任务。

## HTTP API

所有接口要求有效登录 Session 与 CSRF Token。任务按所有权隔离：普通用户仅可见/操作本人任务，管理员可见全部。写操作与下载记审计（category `data_export`）。

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/data-export/schema` | 字段目录 + 默认字段 + 限制（`max_rows`、`retention_days`） |
| POST | `/api/data-export/preview` | `{query}` → `{matched_total}`（本地索引 count）；语法错误返回与搜索同构的 `422 {code, message, span}` |
| POST | `/api/data-export/tasks` | 创建任务，见下方请求体 |
| GET | `/api/data-export/tasks` | `?limit&offset&status`；普通用户仅本人，管理员全部 |
| GET | `/api/data-export/tasks/{id}` | 详情（含进度 `exported_rows`/`matched_total`） |
| GET | `/api/data-export/tasks/{id}/download` | 仅 `completed`；可选 `?source=local\|s3`，默认本地优先 |
| GET | `/api/data-export/tasks/{id}/download-link` | 验证指定副本并返回下载 URL；S3 直连链接有效期 60 秒 |
| GET / PUT | `/api/data-export/settings` | 管理员查看或更新全局导出设置；更新时提交 `expected_revision` 和 `document` |
| GET / PUT | `/api/data-export/settings/s3` | 管理员查看或保存 S3 连接；提交 `expected_revision` 和 `connection`，可另传 `credentials` 更新凭据；`connection: null` 恢复部署默认连接 |
| POST | `/api/data-export/settings/test-s3` | 管理员验证测试对象的写入、读取和删除 |
| POST | `/api/data-export/tasks/{id}/cancel` | `pending`/`running` → `cancelled`（worker 批间检查生效） |
| DELETE | `/api/data-export/tasks/{id}` | 仅终态任务；删除任务后由后台清理副本 |

创建请求体：

```json
{
  "query": "country = CN AND port = 443",
  "scope": "all",
  "offset": 0,
  "limit": 50,
  "sort_field": "last_seen",
  "sort_order": "desc",
  "fields": ["ip", "port", "service", "title", "scan_time"]
}
```

`scope` 缺省 `all`；`fields` 缺省全部字段；`offset`/`limit` 仅 `scope=page` 有效。状态机：`pending → running → completed | error | cancelled`。响应不回显服务器文件路径（路径仅 CLI `status` 可见）。

## CLI

仅需 PostgreSQL；任务由运行中的服务器执行。

```bash
# 创建（管理员身份用于授权与审计）
cyberspace-mapping-server export create --admin admin \
  --query 'country = CN AND port = 443' --fields ip,port,service,title --wait

# 本页窗口导出
cyberspace-mapping-server export create --admin admin --query 'port = 80' \
  --scope page --offset 0 --limit 50

# 查看（CLI 不提供下载）
cyberspace-mapping-server export list [--status running] [--owner alice] [--json]
cyberspace-mapping-server export status <task-id> [--json]

# 取消
cyberspace-mapping-server export cancel <task-id> --admin admin
```

导出设置和 S3 连接也可以通过 CLI 管理，所有管理子命令都需要 `--admin`。

```bash
cyberspace-mapping-server export settings show --admin admin
cyberspace-mapping-server export settings set --admin admin --local true --s3 true --batch-size 2000 --workers 2 --upload-concurrency 4

cyberspace-mapping-server export s3 show --admin admin
cyberspace-mapping-server export s3 set --admin admin --region us-east-1 --bucket network-mapping-exports \
  --endpoint https://s3.example.invalid --prefix exports --path-style \
  --proxy-mode custom --proxy-url http://proxy.example.invalid:8080
cyberspace-mapping-server export s3 credentials set --admin admin < s3-credentials.json
cyberspace-mapping-server export s3 credentials use-aws-chain --admin admin
cyberspace-mapping-server export s3 test --admin admin
cyberspace-mapping-server export s3 reset --admin admin
```

`settings set` 只更新传入的字段。`s3 set` 保存整套连接，可选 `--download-endpoint` 或 `--proxy-download`。配置可以先保存并测试，再通过 `settings set --s3 true` 启用。没有部署默认连接时，先取消 S3 保存位置，再执行 `s3 reset`。

`--wait` 阻塞轮询直至终态并打印进度。CLI 创建的任务匹配条数由 worker 首批统计（创建时不做 ES 预览），超 `max_rows` 时任务失败并给出中文原因。

## 配置

```toml
[data_export]
enabled = true
directory = "./data-export"   # CSV 存放目录；相对路径相对配置文件目录解析
max_rows = 1000000            # 单任务「全部」导出行数上限
batch_size = 2000             # 首次初始化导出设置时使用的逻辑批次行数（1..=100000）
lease_seconds = 120           # worker 租约（≥10）
retention_days = 30           # 终态任务文件与记录保留天数
```

首次部署默认只保存到服务器本地。管理员可在「数据管理 → 导出 → 导出设置」勾选一个或两个位置，调整每批读取行数、每个服务进程同时执行的任务数（默认 1，范围 1–64）和每任务的 S3 分片上传并发数（默认 2，范围 1–128）。保存位置、批大小和上传并发会随新任务快照。历史任务按创建时的副本位置下载。

每批读取范围为 1–100000 行。逻辑批次内部通过 `search_after` 分段读取，每次 ES 请求最多 10000 行，并逐段流式写入 CSV；每个逻辑批次结束或任务读完时更新进度。大批次不会一次缓冲整个批次，但进度刷新会变少。端点批量导出只读取所选 CSV 列的依赖字段，保留排序、范围过滤、PIT 和首批准确计数。

`GET /api/data-export/settings` 返回 `data.limits`（`batch_size`、`workers`、`upload_concurrency`），前端据此显示范围和校验提示；旧服务端未返回时沿用旧上限，避免前端误放行。非法输入显示字段错误，点击保存会给出原因，失败时保留输入。

提高并发上限不会提高默认值。任务并发按服务进程计算，上传并发按每个任务计算，二者可能叠加；高并发会增加 ES/数据库负载、连接数及网络带宽使用，需依据实际部署资源逐步调整。批次扩大主要减少进度写入次数，不保证降低 ES 查询耗时。

在 Web「导出设置 → 管理 S3 连接」或 CLI 中保存并测试连接，然后勾选 S3 保存位置。两处修改共用数据库配置，保存后无需重启。也可以通过 `[data_export.s3]` 提供部署默认连接，以下示例适用于使用路径式地址的兼容产品。

```toml
[data_export.s3]
region = "us-east-1"
bucket = "network-mapping-exports"
prefix = "exports"
endpoint = "https://s3.example.invalid"
path_style = true
# download_endpoint = "https://download.example.invalid"
# proxy_download = true
# proxy_mode = "system" # system / direct / custom
# proxy_url = "http://proxy.example.invalid:8080" # 自定义代理地址
```

AWS S3 通常可省略 `endpoint`，并使用默认的虚拟主机式地址。S3 兼容产品可选「自定义 Access Key」，配置 Access Key ID、Secret Access Key 和可选的 Session Token。CLI `credentials set` 从标准输入读取 JSON，对应字段为 `access_key_id`、`secret_access_key`、`session_token`（可省略）。网页和 CLI 加密保存凭据，查看时只返回凭据来源。留空可保留已保存的凭据；更换时同时填写两项密钥。也可选择服务器 AWS 凭据链，例如工作负载角色或服务进程的 `AWS_ACCESS_KEY_ID`、`AWS_SECRET_ACCESS_KEY` 和可选的 `AWS_SESSION_TOKEN`。存储桶应保持私有，凭据仅授权导出前缀下的对象读写、删除和分片中止。对启用了对象版本控制的桶，可在导出前缀设置生命周期，清理非当前版本和未完成的分片上传。

S3 出站代理与其他模块共用代理策略。可跟随全局（`system`）、直连（`direct`）或自定义（`custom`）。自定义支持 HTTP、HTTPS、SOCKS5 和 SOCKS5H。含凭据的自定义代理地址可在网页填写，CLI 使用 `--proxy-mode custom --proxy-url-stdin` 从标准输入读取。保存时加密，查看时只显示脱敏地址。编辑自定义连接时留空可保留已保存的代理。

代理用于服务端的连接测试、上传、下载探测、服务端转发下载及清理。浏览器直连使用客户端自己的网络。显式选择跟随全局的任务会使用当前全局出站代理。

默认由浏览器通过短时签名直连对象存储。若上传地址无法从浏览器访问，可指定供应商配置的 HTTPS `download_endpoint`，或设 `proxy_download = true` 从服务器流式转发。既有对象仍使用原始地址和桶；迁移时需保持旧位置、代理和凭据可用，直至旧副本到期。

仅选 S3 时也需要可写的本地目录作为生成和上传的暂存区。多实例部署应让各实例在同一绝对路径访问共享导出目录。超过保留期或手动删除的任务由后台清理副本。系统维护模式期间不认领新任务。

## 安全与限制

- 所有权隔离 + 创建时范围快照；下载路径只来自数据库记录，文件名服务端生成。
- 审计事件：`data_export.create/cancel/delete/download`（Web）与 `cli.create/cli.cancel`（CLI）。
- 使用 `max_rows`、批大小和并发上限约束资源；PIT 在任务结束或失败时关闭。
- 双位置任务上传失败时保留已生成的本地副本，并在列表显示 S3 上传失败。仅选 S3 的任务在上传失败时标为失败。
- 通过独立的执行尝试记录追踪暂存文件和对象，任务取消、过期或重领后可重试清理。
- 导出为只读操作，不修改资产数据；情报标注列暂未纳入字段目录（后续迭代）。

## 本机开发数据基准（2026-12-16）

### 测量范围

使用机器上已安装的 PostgreSQL 18.7 和 Elasticsearch 9.6.0，没有使用镜像进行测量。现有端点索引包含 12,512,588 条文档，其中管理员全局范围为 6,256,294 条。固定查询 `port = 443` 匹配 **84,948 条**；保留 `last_seen desc, ip asc, port asc, endpoint_key asc` 排序。

对比修改前 `fd32ae2` 与修改后 `e46a50c`，向两个版本复制相同的 opt-in 基准入口，使用同一 Rust 工具链、Release `opt-level=3` 编译。核对了两个可执行文件的测试列表，防止共用 Cargo 缓存时误用同一个版本。单任务场景按基线/当前、当前/基线交错运行三轮，以下报告中位数；批次和并发场景各运行一轮，只用于观察趋势。

计时覆盖真实 HTTP 预览、HTTP 创建任务、租约认领、`execute_task`、CSV 写入及 `sync_all`、完成登记、HTTP 下载。身份由测试注入为已认证管理员，worker 手动认领执行，因此**不包含实际登录/Session/CSRF 中间件、正常的 2 秒轮询及排队等待、浏览器处理和 S3 上传**。PG 使用本机实例中的独立 `nm_export_bench_*` schema，避免认领原有任务；业务资产始终从现有 ES 索引只读获取。输出位于项目所在 NVMe 文件系统，下载核对 SHA-256 后立即删除。

正式对照共 19 组、50 次完整导出，累计处理 4,247,400 行（重复导出同一组 84,948 条资产，并非这么多条不同资产）。所有同字段组合在版本、批次、并发间的行数与 SHA-256 一致。测试 schema 和 CSV 均已清理，原有 5 个导出任务未被认领或改写。原始结果保留在本地忽略目录 `docs/benchmarks/export-native-2026-12-16/`，不包含资产 CSV。

### 修改前后

每批 2000 行、单任务，三轮中位数：

| 指标 | 修改前：5 列 | 当前：5 列 | 修改前：全部 39 列 | 当前：全部 39 列 |
|---|---:|---:|---:|---:|
| 预览至下载完成 | 10.653 s | **4.934 s** | 11.002 s | **6.081 s** |
| 基准进程峰值 RSS | 351.3 MiB | **54.1 MiB** | 350.8 MiB | **110.1 MiB** |
| 基准进程 CPU 时间 | 4.640 s | **0.389 s** | 4.964 s | **1.393 s** |
| ES 进程 CPU 时间增量 | 6.76 s | **4.82 s** | 6.47 s | **4.75 s** |
| worker 内 ES HTTP/解析累计墙钟耗时 | 10.307 s | **4.610 s** | 10.321 s | **5.397 s** |
| ES 分片累计 query 时间 | 951 ms | 951 ms | 946 ms | 943 ms |
| ES 分片累计 fetch 时间 | 4604 ms | **3281 ms** | 4592 ms | **3430 ms** |

5 列为 IP、端口、服务、标题、扫描时间，CSV 为 4,705,579 字节；全字段 CSV 为 27,341,516 字节。端到端耗时分别下降 **53.7%** 和 **44.7%**。分片累计时间与 HTTP 墙钟时间的测量边界不同，不能直接相减得到应用耗时。进程 CPU/RSS 包含基准初始化，ES 增量可能含本机其他活动。

当前 5 列场景预览、创建、下载的中位耗时分别约 36、8、8 ms；CSV 写入、格式化、PIT 管理和进度落库等非批量查询部分合计约 262 ms。剩余主要成本仍在 ES 读取文档及返回数据，优先优化这一段比先改 CSV 拼接更有效。

### 批次与并发

以下均为当前实现、5 列，单轮观测：

| 逻辑批次 | 同时导出数 | 全轮耗时 | 每任务延迟中位数 | 合计吞吐 | 基准进程峰值 RSS |
|---|---:|---:|---:|---:|---:|
| 2000 | 1 | 4.934 s（三轮中位数） | 4.934 s | 约 17,217 行/s | 54.1 MiB |
| 10000 | 1 | 4.207 s | 4.207 s | 20,191 行/s | 83.9 MiB |
| 100000 | 1 | 4.155 s | 4.155 s | 20,443 行/s | 83.1 MiB |
| 10000 | 4 | 4.977 s | 4.822 s | 68,267 行/s | 125.5 MiB |
| 10000 | 8 | 6.501 s | 6.116 s | 104,528 行/s | 132.8 MiB |
| 10000 | 16 | 10.101 s | 10.052 s | 134,555 行/s | 197.2 MiB |

- 10000 与 100000 的物理 ES 请求均最多 10000 行，差异主要在进度写入频率；单轮约 1.2% 的差异不足以认定 100000 更快。此样本分别写进度约 9 次和 1 次，扩大逻辑批次没有消除 ES 读取成本。
- 从 8 增至 16 路并发，吞吐增加约 29%，单任务中位延迟增加约 64%；ES CPU 时间从 42.29 s 增至 107.24 s，每份导出成本也增加。高并发有吞吐收益，但不能作为改善单任务延迟的方法。
- 本机可先以每批 10000、任务并发 4–8 进行实际负载观察；更重视整批吞吐时再评估 16。上限 64 是允许配置的边界，本次没有验证 64 路满载能力，也没有验证 128 路 S3 上传的收益。

### 能否继续优化

**可以，优先考虑只包含可等价标量列的读取快路径。** 当前 `_source.includes` 虽减少返回量，ES 仍需读取并解析完整 `_source`；官方文档说明了这一限制以及 `docvalue_fields` 的用途：[Search fields](https://www.elastic.co/guide/en/elasticsearch/reference/8.19/search-fields.html)。

额外的只读原型保留相同查询、排序和 PIT，对 IP、端口、扫描时间三列进行完整 84,948 行遍历与流式 CSV 哈希。对照普通 `_source.includes` 与 `_source: false`、`stored_fields: "_none_"`、`docvalue_fields`，交错三轮，结果如下：

| 三列原型指标 | `_source.includes` | 列式读取且关闭 stored fields |
|---|---:|---:|
| 取数、解析、CSV 生成中位耗时 | 4.973 s | **1.827 s** |
| 累计 Elasticsearch took 中位数 | 4244 ms | **1087 ms** |
| ES 响应字节数 | 25,067,704 | **18,867,263** |
| 行数与 CSV SHA-256 | 一致 | 一致 |

这是 **三列读取原型约 2.72 倍的提升**，不是完整 HTTP/worker 导出提升，也不是默认 39 列的保证；原型不含 PG、文件落盘和下载。以上为前轮原型；本轮已接入的受保护快路径及真实 worker 端到端复测见下文。

实现需要按列和映射选择快路径并保留回退：本机 `title` 为 `text`，`title.raw` 会小写且忽略超长值，`service` 也有小写规范化，不能用这些 doc values 静默替换原文。IP 表示方式、空值、多值、日期精度、旧导入数据同样需要结果等价验证。对于全字段导出，可以再评估不可变数据解析和 CSV 缓冲复用；本次非查询部分占比较小，应先测出收益再实施。只按 `_shard_doc` 导出会改变已有排序，本次没有用改变排序来计算性能收益。

### 复现与局限

基准代码为 `src/data_export/worker/benchmarks.rs`，仅在测试构建中存在，默认 ignored。使用本机开发配置，不要把凭据写入命令行或结果文档。

1. 在当前仓库和 `fd32ae2` 的隔离工作树中分别准备同一份 `worker/benchmarks.rs`；旧工作树的 `worker.rs` 增加 `#[cfg(test)] mod benchmarks;`。
2. 两边分别执行 `cargo test --release --locked --lib --no-run`，将输出的测试可执行文件各保存一份为 `current-test`、`baseline-test`。建议使用不同的 `CARGO_TARGET_DIR`，避免文件时间戳导致跨工作树误复用待测 crate；本次已强制重编译并核对可执行文件的测试列表。
3. 在当前仓库运行：

```bash
python3 scripts/benchmark-data-export.py \
  --config test-resource/config.toml \
  --baseline /tmp/nm-export-bench/baseline-test \
  --current /tmp/nm-export-bench/current-test \
  --output docs/benchmarks/export-native-2026-12-16 \
  --csv-directory target/export-benchmark \
  --es-pid 2635

# 单独复现只读三列原型，不需要 Rust 可执行文件。
python3 scripts/benchmark-data-export.py \
  --config test-resource/config.toml \
  --output docs/benchmarks/export-native-columnar \
  --columnar-only
```

将配置、可执行文件和 ES Java PID 替换为当前本机的实际值。脚本拒绝非 loopback 的 PG/ES；完整 worker 基准需要创建和清理独立 schema 的权限，三列原型仅需 ES 读取与 PIT 权限。脚本和测试不更新资产索引、不清空缓存、不改写已有任务；中断进程时应检查本次遗留的 `nm_export_bench_*` schema 和输出目录。

本次保留了本机缓存和服务运行状态，没有清空 ES/操作系统缓存，不能当作严格冷缓存或低配置部署保证。首次完整当前样本为 10.860 s，而后交错热态中位数为 4.934 s，说明缓存状态影响明显。并发场景使用相同查询，会共享热缓存；不同查询和冷数据的结果可能更差。本机有 16 个逻辑 CPU，其他后台活动没有被强制停止。用户最初的 16 秒告警没有原始 DSL，本次代表性查询不等于重现该 Trace；S3、真实鉴权/准入队列和 64 路满载也未测量。

## 标量列快路径与端到端复测（2026-12-16）

后台端点「全部」导出现在会自动为 **IP、端口、扫描时间、数据来源的非空子集**选择列式读取；「本页」和域名导出不变。混入标题、服务、系统、技术栈等其他列时继续读取原文。无需配置开关、版本号调整或数据回填。

### 结果等价与回退

- 快路径使用 `docvalue_fields` 并关闭 `_source` 和 stored fields，保留同一查询、范围过滤、排序、PIT、`search_after`、准确计数与行数上限。
- IP 不直接使用规范化后的 doc value。已有 `endpoint_key` 的未规范化 keyword 保存 `原始 IP|端口|协议`，解码后校验地址、端口、键格式及每个字段的单值性，再恢复原始 IP 文本。因此大写/展开式 IPv6、IPv4 映射 IPv6 不会静默改写。时间仍经过原来的 CSV 格式化函数。
- 每次导出先检查具体索引的 stored source 模式、字段类型、doc values、normalizer、脚本、空值替代等映射条件；打开 PIT 后复核索引 UUID。别名、数据流、合成 source、元数据权限不足或不兼容映射均使用原路径。没有全局缓存或跨任务复用兼容性判断。
- 某页缺少标量值、存在多值、旧键格式或身份不一致时，不写出这一页的快路径结果。使用最新 PIT 和原游标重读整页，并对该任务后续页持续使用原路径。ES 超时/失败分片依然使任务失败，不通过回退掩盖不完整结果。
- 日志 `DataExportReadMode` 记录初始策略，`DataExportReadFallback` 记录任务内策略变化，不记录资产内容。

索引元数据仅在候选标量导出中检查；其他字段的任务不会增加这些请求。兼容性检查需要读取索引 settings/mapping 的权限，缺少权限时仍可沿用原有搜索权限导出。与原文恢复相关的 source 模式说明见 [Source index settings](https://www.elastic.co/docs/reference/elasticsearch/index-settings/source)。

### 本机真实链路对照

仍使用本机 PG 18.7、ES 9.6 和原开发数据，查询 `port = 443`，每次 84,948 条。基线为 `dc2ce93` 的原文读取实现，两个版本使用相同标量基准入口和 Release 构建。共 16 组、22 次完整导出，累计 1,868,856 行，所有相同字段组合的行数及 CSV SHA-256 一致。日志确认所有本轮当前版本的标量样本完整使用 `doc_values`，其他列控制组使用 `source`。

三列为 IP、端口、扫描时间。每批 2000、单任务，交错三轮中位数：

| 指标 | 优化前 | 标量快路径 |
|---|---:|---:|
| 预览、创建、worker、落盘、下载完成 | 4.787 s | **1.737 s** |
| 基准进程 CPU 时间 | 0.341 s | 0.392 s |
| ES 进程 CPU 时间增量 | 4.51 s | **1.37 s** |
| 基准进程峰值 RSS | 52.8 MiB | 54.1 MiB |
| ES HTTP/解析累计墙钟耗时 | 4554 ms | **1529 ms** |
| ES 分片累计 query 时间 | 946 ms | 939 ms |
| ES 分片累计 fetch 时间 | 3265 ms | **174 ms** |

实际 worker 端到端约 **2.76 倍**，耗时减少约 **63.7%**；主要收益来自避免读取和解析大 source。原始 IP 验证及字段恢复增加了少量应用 CPU/内存，ES CPU 明显减少。计时边界及本机后台活动限制与前一节相同，不能把分片累计时间直接当成 HTTP 墙钟时间。

其他场景为单轮观测：

| 场景 | 优化前 | 当前 |
|---|---:|---:|
| 三列，每批 10000，单任务完成 | 4.105 s | **1.102 s** |
| 三列，每批 100000，单任务完成 | 4.070 s | **1.090 s** |
| 三列，每批 2000，4 个任务全轮完成 | 5.652 s | **2.477 s** |
| 五列（含服务、标题），每批 2000，单任务 | 4.892 s | 4.838 s（原文路径） |
| 全部 39 列，每批 2000，单任务 | 5.981 s | 5.983 s（原文路径） |

每批 10000 的标量场景峰值 RSS 从约 80.4 增至 110.5 MiB，每批 100000 为约 111.1 MiB；内存仍按不超过 10000 行的物理页有界，不会缓冲整个逻辑批次。延迟优先可评估 10000，内存紧张可保留 2000。以上单轮结果不能证明 100000 比 10000 更好，也不是全字段加速或 64 路满载能力的保证。

### 验证与复现

新增专项测试覆盖原始 IPv6/映射 IPv6、时间毫秒等价、缺失/多值/旧键回退、元数据权限、索引重建、同游标及最新 PIT 重读、范围与排序保持、不完整响应拒绝。导出相关 Release 回归 39 项通过，4 项外部集成/显式基准默认忽略；本节 22 次本机完整导出另行显式执行。

`scripts/benchmark-data-export.py --scalar-compare` 会运行标量三轮对照、大逻辑批次、4 路并发和普通字段控制组。对比工作树使用相同的 `worker/benchmarks.rs`（支持 `NM_EXPORT_BENCH_FIELDS=scalar`），分别编译并保存两个测试可执行文件后运行：

```bash
python3 scripts/benchmark-data-export.py \
  --config test-resource/config.toml \
  --baseline /tmp/nm-export-bench/before-fastpath-test \
  --current /tmp/nm-export-bench/fastpath-final-test \
  --output docs/benchmarks/export-native-fastpath-2026-12-16 \
  --csv-directory target/export-benchmark \
  --es-pid 2635 --scalar-compare
```

原始结果位于本地忽略目录 `docs/benchmarks/export-native-fastpath-2026-12-16/`。基准只读原资产，任务、审计及进度写入独立 schema，文件校验后清理；本轮生成的 22 个任务 ID 在原业务任务表中回查为 0。schema、PIT、CSV 清理已核实。没有清空缓存、停止本机服务或测量 S3/实际鉴权/后台排队；原告警的具体 DSL 未知，本测试不是该 Trace 的严格复现。
