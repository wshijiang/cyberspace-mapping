# 服务端命令行使用

服务端可执行文件 `cyberspace-mapping-server` 同时提供服务启动和本地管理命令。管理命令执行完毕后退出；省略子命令时启动服务。扫描器有独立的命令行入口，参见[扫描器文档](https://docs.abdc.world/a/)。

## 查看帮助

在已安装可执行文件的机器上运行；若不在 `PATH` 中，请改用实际路径。`--help` 显示当前版本支持的参数，子命令可逐级查看帮助：

```sh
cyberspace-mapping-server --help
cyberspace-mapping-server --version
cyberspace-mapping-server user --help
cyberspace-mapping-server scanner-config set-jarm --help
```

## 配置与执行环境

原生部署默认从当前工作目录的 `config.toml` 读取配置，也可在子命令之前指定路径：

```sh
cyberspace-mapping-server --config /path/to/config.toml limits show
```

使用标准 Docker Compose 部署时，在 Compose 文件所在目录执行，例如：

```sh
docker compose exec server /opt/cyberspace-mapping/bin/cyberspace-mapping-server --config-source env limits show
```

若容器使用挂载的 TOML，可改用 `--config-source file --config /etc/cyberspace-mapping/config.toml`。配置路径和环境变量应与目标服务实例一致；多数管理命令需要有效的 PostgreSQL 配置和连接权限。具体依赖、文件权限及启动覆盖规则见[启动配置检查](CONFIG_CHECK.md)和 [Docker 配置参考](DOCKER_CONFIGURATION.md)。避免在命令行参数或终端历史中暴露密码和密钥。

## 命令索引

| 命令 | 用途与详细说明 |
| --- | --- |
| `user` | 管理用户、授权、凭据及会话；见[用户管理 CLI](USER_MANAGEMENT_CLI.md)。 |
| `frontend` | 查看、校验和发布前端部署配置；生效需要重启，见[前端部署](FRONTEND_DEPLOYMENT.md)。 |
| `limits`、`sse` | 管理发现与证据预算、SSE 连接限制；见[域名发现](DOMAIN_DISCOVERY.md)和[运行时配置](RUNTIME_CONFIGURATION.md)。 |
| `intel` | 列出情报来源、导入本地情报；见[威胁情报](THREAT_INTELLIGENCE.md)。 |
| `import`、`export` | 创建和管理资产导入、导出任务；见[数据导入](DATA_IMPORT.md)和[数据导出](DATA_EXPORT.md)。 |
| `federation` | 管理联测来源、策略和任务；见[联测](FEDERATION.md)。 |
| `domain-scope` | 管理域名发现范围和作业；见[域名发现](DOMAIN_DISCOVERY.md)。 |
| `scanner-config` | 查看和修改扫描器网页富化及 JARM 配置；见[服务协议识别](SERVICE_PROTOCOLS.md)。 |
| `product-rules` | 导出、校验或回放本地服务产品规则；见[服务产品规则包](SERVICE_PRODUCT_RULES.md)。 |
| `syslog` | 管理日志转发配置、状态、统计和回填；使用 `syslog --help` 查看子命令。 |

例如，以下只读命令查看预算和前端配置；成功时输出当前配置：

```sh
cyberspace-mapping-server --config /path/to/config.toml limits show
cyberspace-mapping-server --config /path/to/config.toml frontend show
```

导入、导出、联测和域名发现等命令可创建后台任务，实际执行需要运行中的服务端；具体行为和例外见对应专题。修改配置、取消任务或执行数据维护前，请先查看相应子命令的帮助及专题中的影响和前置条件。

## 维护选项

根命令还提供管理员密码重置、扫描数据迁移、分析快照重建和端点投影重建选项。运行 `cyberspace-mapping-server --help` 查看当前参数。端点投影重建要求停服并显式选择模式，执行前阅读[服务协议识别与部署](SERVICE_PROTOCOLS.md)；涉及迁移或重建时应先确认备份和恢复方案。
