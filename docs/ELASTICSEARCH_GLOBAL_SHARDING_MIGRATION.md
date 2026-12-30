# Elasticsearch 全局资产统一与端点索引分片迁移

[文档中心](README.md) · [Elasticsearch 存储](ELASTICSEARCH.md) · [用户角色与权限管理](USER_ACCESS.md)

本指南适用于将既有部署从“多作用域（`global` / `user` / `api_client`）+ 单主分片”端点投影升级为“统一全局资产库 + 多主分片”布局，并完成存量索引瘦身与同名替换。

## 变更概览

1. **统一全局资产库**：
   - `network-mapping-endpoints-current-v3` 仅写入一份 `scope_type = "global"`、`scope_id = 0` 文档，不再为 `user` 或 `api_client` 写冗余副本。
   - 所有成功扫描统一并入全局测绘库，不再按 `publish_global = FALSE` 分流；原始扫描事实仍按月完整保留在 `network-mapping-scan-observations-v1-YYYY.MM`。
   - 具备 `read_results` 权限的普通用户、管理员和 Open API 统一读取全局资产与 IP 历史（Open API 原有的 IP/CIDR、时间范围、字段白名单与 OAuth scope 边界继续生效；扫描任务控制面仍保留 `user_id` 创建者审计）。
2. **清理过时权限**：
   - 移除 `search_all_data` 与 `read_all_assets` 权限；后端策略反序列化与 SCIM 同步会自动忽略老数据中残留的这两个字段，升级后不影响已有用户登录。
3. **端点索引分片配置化**：
   - `config.toml` 的 `[elasticsearch]` 新增 `execution_endpoint_shards`（默认 `2`）与 `current_endpoint_shards`（默认 `4`），对新建及重建的端点索引生效；压缩算法维持 ES 默认配置，如需调整由运维在 ES 侧自行配置。

## 前置条件与注意事项

- **磁盘空间**：`_reindex` 期间新旧索引并存，至少预留待迁移源索引 **1.2 ~ 1.5 倍**的可用磁盘空间；逐个索引执行可降低峰值占用。
- **备份**：操作前完成配对的 **PostgreSQL 备份**与 **Elasticsearch 快照**，确保可按回滚预案恢复。
- **为何使用 `_reindex` + `_clone` 同名替换**：
  - 既有 1 分片索引创建时未指定 `number_of_routing_shards`，无法直接执行 `_split`。
  - 服务端启动校验 `validate_scan_cutover` 与备份覆盖度统计依赖物理索引名，保持原索引名不变可实现零 PG 索引元信息改造且兼容备份模块。
- **依赖工具**：以下命令在可访问 Elasticsearch 的运维主机上执行，依赖 `curl` 与 `jq`。

检查当前索引状态与集群磁盘余量：

```sh
ES="https://127.0.0.1:9200"
AUTH="-u elastic"

curl -s $AUTH "$ES/_cat/indices/network-mapping-*?v&h=index,pri,rep,docs.count,docs.deleted,store.size"
curl -s $AUTH "$ES/_cat/allocation?v"
```

## 步骤 1：检查并补入历史 `publish_global = FALSE` 执行

在 PostgreSQL 中查询历史上未发布到全局的成功执行数量：

```sql
SELECT COUNT(*)
FROM scan_task_execution
WHERE execution_status = 'succeeded'
  AND publish_global = FALSE;
```

- 若结果为 **`0`**：无需补推，直接进入[步骤 2](#步骤-2停服并迁移-network-mapping-endpoints-current-v3)。
- 若结果 **大于 `0`**：先部署并启动新版服务端（仅执行补推，暂不删旧数据），运行以下 SQL 将历史私有执行补推到 `global` 作用域：

```sql
UPDATE scan_task_execution
SET publish_global = TRUE
WHERE execution_status = 'succeeded'
  AND publish_global = FALSE;

INSERT INTO scan_projection_outbox (execution_id, phase, cursor, processed_at, available_at)
SELECT id, 'promoting', NULL, NULL, NOW()
FROM scan_task_execution
WHERE execution_status = 'succeeded'
ON CONFLICT (execution_id) DO UPDATE
  SET phase = 'promoting',
      cursor = NULL,
      processed_at = NULL,
      claim_token = NULL,
      lease_expires_at = NULL,
      available_at = NOW();
```

等待后台投影队列全部处理完成（下方查询返回 `0`）后再进入停服迁移：

```sql
SELECT COUNT(*)
FROM scan_projection_outbox
WHERE processed_at IS NULL;
```

## 步骤 2：停服并迁移 `network-mapping-endpoints-current-v3`

停止所有 `network-mapping` 服务端实例（暂停扫描任务派发，确认无 ES 写入流量），然后逐条执行以下步骤。

> 若集群为多节点生产环境，请将下方临时索引配置中的 `number_of_replicas` 调整为与 `config.toml` 中 `scan_number_of_replicas` 一致（可在 `_reindex` 完成后再调回副本数以加快导入）。

### 2.1 记录原索引 `global` 文档数（用于对账）

```sh
ES="https://127.0.0.1:9200"
AUTH="-u elastic"

curl -s $AUTH "$ES/network-mapping-endpoints-current-v3/_count?pretty" \
  -H 'Content-Type: application/json' \
  -d '{"query":{"term":{"scope_type":"global"}}}'
```

记下返回的 `count` 值作为基准。

### 2.2 创建 4 分片临时索引

复制原索引的 `mappings` 与 `analysis` 设置，显式指定 `"number_of_shards": 4`，并临时将 `refresh_interval` 设为 `"-1"` 以加速导入：

```sh
curl -s $AUTH "$ES/network-mapping-endpoints-current-v3" | jq '{
  settings: {
    index: {
      number_of_shards: 4,
      number_of_replicas: 0,
      refresh_interval: "-1",
      translog: { durability: "request" },
      analysis: .["network-mapping-endpoints-current-v3"].settings.index.analysis
    }
  },
  mappings: .["network-mapping-endpoints-current-v3"].mappings
}' | curl -s $AUTH -X PUT "$ES/network-mapping-endpoints-current-v3-tmp?pretty" \
  -H 'Content-Type: application/json' --data-binary @-
```

### 2.3 异步 `_reindex`（仅迁移 `scope_type = global`）

```sh
curl -s $AUTH -X POST "$ES/_reindex?slices=auto&wait_for_completion=false&pretty" \
  -H 'Content-Type: application/json' \
  -d '{
    "source": {
      "index": "network-mapping-endpoints-current-v3",
      "query": { "term": { "scope_type": "global" } }
    },
    "dest": { "index": "network-mapping-endpoints-current-v3-tmp" }
  }'
```

使用返回的 `task` ID 轮询进度，直到 `"completed": true` 且 `response.failures` 为空数组：

```sh
curl -s $AUTH "$ES/_tasks/<TASK_ID>?pretty"
```

### 2.4 恢复刷新并核对文档数

```sh
curl -s $AUTH -X PUT "$ES/network-mapping-endpoints-current-v3-tmp/_settings?pretty" \
  -H 'Content-Type: application/json' \
  -d '{"index":{"refresh_interval":null}}'

curl -s $AUTH -X POST "$ES/network-mapping-endpoints-current-v3-tmp/_refresh?pretty"
curl -s $AUTH "$ES/network-mapping-endpoints-current-v3-tmp/_count?pretty"
```

确认返回的 `count` 与 2.1 记录的基准完全一致后再继续。

### 2.5 删除旧索引并 `_clone` 同名替换

```sh
# 1. 删除旧 1 分片索引
curl -s $AUTH -X DELETE "$ES/network-mapping-endpoints-current-v3?pretty"

# 2. 将临时索引设为只读并克隆回原名（硬链接段文件，保留 4 分片）
curl -s $AUTH -X PUT "$ES/network-mapping-endpoints-current-v3-tmp/_settings?pretty" \
  -H 'Content-Type: application/json' \
  -d '{"index.blocks.write":true}'

curl -s $AUTH -X POST "$ES/network-mapping-endpoints-current-v3-tmp/_clone/network-mapping-endpoints-current-v3?pretty"

# 3. 等待集群恢复 green/yellow 后解除只读锁，并删除临时索引
curl -s $AUTH "$ES/_cluster/health/network-mapping-endpoints-current-v3?wait_for_status=yellow&timeout=120s&pretty"

curl -s $AUTH -X PUT "$ES/network-mapping-endpoints-current-v3/_settings?pretty" \
  -H 'Content-Type: application/json' \
  -d '{"index.blocks.write":null}'

curl -s $AUTH -X DELETE "$ES/network-mapping-endpoints-current-v3-tmp?pretty"
```

如生产环境需要副本，在此时恢复目标副本数：

```sh
curl -s $AUTH -X PUT "$ES/network-mapping-endpoints-current-v3/_settings?pretty" \
  -H 'Content-Type: application/json' \
  -d '{"index":{"number_of_replicas":1}}'
```

## 步骤 3：迁移 `network-mapping-execution-endpoints-v2`（2 分片）

与步骤 2 相同流程，全量迁移至 2 主分片并回收 `docs.deleted` 碎片：

```sh
# 1. 记录原索引文档数
curl -s $AUTH "$ES/network-mapping-execution-endpoints-v2/_count?pretty"

# 2. 创建 2 分片临时索引
curl -s $AUTH "$ES/network-mapping-execution-endpoints-v2" | jq '{
  settings: {
    index: {
      number_of_shards: 2,
      number_of_replicas: 0,
      refresh_interval: "-1",
      translog: { durability: "request" },
      analysis: .["network-mapping-execution-endpoints-v2"].settings.index.analysis
    }
  },
  mappings: .["network-mapping-execution-endpoints-v2"].mappings
}' | curl -s $AUTH -X PUT "$ES/network-mapping-execution-endpoints-v2-tmp?pretty" \
  -H 'Content-Type: application/json' --data-binary @-

# 3. 异步全量 _reindex
curl -s $AUTH -X POST "$ES/_reindex?slices=auto&wait_for_completion=false&pretty" \
  -H 'Content-Type: application/json' \
  -d '{
    "source": { "index": "network-mapping-execution-endpoints-v2" },
    "dest": { "index": "network-mapping-execution-endpoints-v2-tmp" }
  }'

# 轮询 _tasks/<TASK_ID> 直至 completed=true 且无 failures

# 4. 恢复 refresh 并核对 _count 与第 1 步一致
curl -s $AUTH -X PUT "$ES/network-mapping-execution-endpoints-v2-tmp/_settings?pretty" \
  -H 'Content-Type: application/json' \
  -d '{"index":{"refresh_interval":null}}'
curl -s $AUTH -X POST "$ES/network-mapping-execution-endpoints-v2-tmp/_refresh?pretty"
curl -s $AUTH "$ES/network-mapping-execution-endpoints-v2-tmp/_count?pretty"

# 5. 删除旧索引并 _clone 回原名
curl -s $AUTH -X DELETE "$ES/network-mapping-execution-endpoints-v2?pretty"
curl -s $AUTH -X PUT "$ES/network-mapping-execution-endpoints-v2-tmp/_settings?pretty" \
  -H 'Content-Type: application/json' \
  -d '{"index.blocks.write":true}'
curl -s $AUTH -X POST "$ES/network-mapping-execution-endpoints-v2-tmp/_clone/network-mapping-execution-endpoints-v2?pretty"
curl -s $AUTH "$ES/_cluster/health/network-mapping-execution-endpoints-v2?wait_for_status=yellow&timeout=120s&pretty"
curl -s $AUTH -X PUT "$ES/network-mapping-execution-endpoints-v2/_settings?pretty" \
  -H 'Content-Type: application/json' \
  -d '{"index.blocks.write":null}'
curl -s $AUTH -X DELETE "$ES/network-mapping-execution-endpoints-v2-tmp?pretty"
```

## 步骤 4：（可选）清理已退役旧索引

如集群中仍残留早期版本遗留的 `network-mapping-assets-v1`，确认无外部依赖后可直接删除释放空间：

```sh
curl -s $AUTH -X DELETE "$ES/network-mapping-assets-v1?pretty"
```

## 步骤 5：配置更新、启动服务与验收

1. 在 `config.toml` 的 `[elasticsearch]` 中补充或确认与本次迁移一致的分片配置（供后续新建或重建索引沿用）：
   ```toml
   execution_endpoint_shards = 2
   current_endpoint_shards = 4
   ```
2. 部署新版服务端与前端，启动服务并确认启动日志通过 `validate_scan_cutover` 检查。
3. 核查索引分片数、文档数、已删文档碎片和磁盘占用：
   ```sh
   curl -s $AUTH "$ES/_cat/indices/network-mapping-*?v&h=index,pri,rep,docs.count,docs.deleted,store.size"
   ```
4. 功能验收：
   - 管理员、普通用户、只读用户分别验证搜索、资产详情、IP 端口历史、统计聚合与数据导出；
   - 验证 Open API 资产搜索仍正确执行 IP/CIDR、时间窗口与字段白名单限制；
   - 验证用户管理页中不再显示过时的全局搜索/资产详情勾选框，且已有用户可正常登录并编辑权限；
   - 验证 ES 备份管理页中受管索引覆盖状态均为已覆盖。

## 回滚预案

- **ES 索引回滚**：将服务端配置为 `restore_mode = true` 后重启（禁止业务写入），通过 ES Snapshot Restore 恢复迁移前备份的原始索引，再关闭 `restore_mode` 恢复服务。
- **应用回滚**：本次升级保留了 `scope_type = "global"` / `scope_id = 0` 字段及 PG 原有表结构。若仅回滚应用版本而不恢复 ES 快照，管理员视图可正常工作；如需恢复旧版普通用户独立视图，需同步从迁移前快照恢复原始 `network-mapping-endpoints-current-v3`。
