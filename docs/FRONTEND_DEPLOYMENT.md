# 前端部署

[服务端部署](DEPLOYMENT.md) · [Docker 部署](DOCKER.md) · [控制台文档](https://docs.abdc.world/w/DOCKER/)

默认采用一体部署，由服务端提供页面、静态资源和 API。升级时保留现有访问入口和前端目录即可。分离部署使用配套控制台的同一份 Vite `dist/`，静态站点托管在站点根目录。

| 方式 | 服务端 `mode` | `api_origin` | 浏览器的 API 请求 |
| --- | --- | --- | --- |
| 一体部署 | `bundled`（默认） | 空 | 访问托管页面的服务端 |
| 前端服务器转发 | `external` | 空 | 请求前端站点，前端服务器转发给后端 |
| 浏览器直连 | `external` | 后端 HTTPS origin | 从前端站点请求后端域名 |

`external` 模式下，后端继续提供 API、健康探针和邮件图片，页面与静态资源由前端服务器提供。扫描器使用服务端入口注册、领取任务和上传结果。Docker 服务端的应用内备份限制继续适用。

## 前端服务器转发

1. 构建配套控制台并部署完整 `dist/`，包括 `index.html`、`login.html`、`search.html`、`asset.html`、`assets/`、`maps/` 和 `runtime-config.json`。文件中的 `api_origin` 留空。
2. 配置前端 HTTPS 服务器。可依次将[转发示例](../deploy/nginx/frontend-proxy.conf)和 [Nginx 静态路由示例](../deploy/nginx/frontend-static.conf)包含在 `server {}` 内，并将 `root` 指向前端站点目录。`/login` 和 `/asset` 分别映射到独立入口，其余 SPA 页面回退到 `index.html`。
3. 转发 `/api/`、`/logout`、`/mail/report-images/`。如需在该入口提供开放 API，同时转发 `/open-api/v1/`。保留浏览器的 Host、Cookie、Set-Cookie 及原始查询参数，透传 API 错误状态。代理需要支持流式响应及上传、下载的大小和时长，按服务端配置设置 `client_max_body_size`。
4. 服务端设置 `mode = "external"`，重启后访问前端域名登录。原生部署可使用本机回环 HTTP 上游。Docker 使用 HTTP 上游时配置 `docker_http = "reverse_proxy"` 和可信代理地址，公开入口由代理提供 HTTPS。[Docker 连接模式](DOCKER.md#docker-连接模式)
5. 代理模式下可将 `/runtime-config.json` 的静态 location 改为转发到后端 `/api/frontend-config`，沿用代理的 Host 和 HTTPS 转发头，禁用缓存。这样静态控制台可在刷新时读取服务端当前发布的启动文件。本地保留同路径静态文件用作恢复。

异机代理走 HTTPS 上游时，由代理校验后端证书和 SNI，客户端可继续使用同源入口。前端服务器无需修改认证 Cookie 的 Domain 或 SameSite 属性。

## 浏览器直连

示例前端站点为 `https://ui.example.com`，后端站点为 `https://api.example.com`。两者需要有效 HTTPS、属于同一站点，且是不同 origin。域名分属不同站点时使用前端服务器转发。后端代理应保留公开 API Host（包含非默认端口）并提供可信 HTTPS 信息。

1. 设置服务端 `mode = "external"`、`api_origin = "https://api.example.com"` 与 `web_origin = "https://ui.example.com"`。额外受信任的同站点前端可以添加到 `allowed_origins`，最多 16 个。
2. 在前端站点根目录提供下方 `runtime-config.json`，设置 `Cache-Control: no-store`。该文件只包含公开地址，可以由 Web 下载、CLI 的 `next_manifest` 生成或直接编辑。浏览器从自己的前端站点加载该文件，随后只向配置的 API 来源发送会话请求。
3. 前端托管仅包含静态路由。如有 CSP，`connect-src` 加入 API origin，邮件预览所用的 API origin 加入 `img-src`。使用 Turnstile 时允许相应脚本和 iframe，并按前端域名配置小组件允许列表。
4. 重启服务端，打开前端站点，验证登录、TOTP、刷新、导出和退出。后端只向精确匹配的来源返回浏览器 CORS 凭据许可，Session Cookie 由 API 域名设置，CSRF 凭据在浏览器内存中使用。

```json
{
  "api_origin": "https://api.example.com"
}
```

## 管理及恢复

管理员在「设置 → 前端部署」可以保存新修订，查看当前拓扑、下一次启动值及覆盖字段，并下载静态站点所需的启动配置。保存到数据库后，**重启服务端**应用改动。已经打开的控制台需刷新。Web 设置会保留修订历史，变更记入审计日志。

服务端 CLI 使用相同的修订。可以在服务端停止时操作，命令连接配置中的 PostgreSQL。环境变量部署时保留 `--config-source env`，也可以在容器内用 `docker compose exec server /opt/cyberspace-mapping/bin/cyberspace-mapping-server --config-source env frontend show`。

```sh
cyberspace-mapping-server --config /etc/network-mapping/config.toml frontend show
cyberspace-mapping-server --config /etc/network-mapping/config.toml frontend validate \
  --mode external --api-origin https://api.example.com --web-origin https://ui.example.com
cyberspace-mapping-server --config /etc/network-mapping/config.toml frontend set \
  --mode external --api-origin https://api.example.com --web-origin https://ui.example.com
cyberspace-mapping-server --config /etc/network-mapping/config.toml frontend rollback 1
```

CLI `show` 显示数据库修订与下一次启动解析结果。如需转发模式，执行 `frontend set --mode external --api-origin '' --allowed-origins '[]'`。回滚将旧值保存为新修订，修订 1 是初始设置。

在当前启动配置来源中明确填写的字段会覆盖数据库中同名值，省略时继承数据库修订。文件模式使用下方 TOML，env 模式使用表中的环境变量；服务端根据启动参数选择其中一种来源。

```toml
[frontend]
mode = "external"
api_origin = "https://api.example.com"
web_origin = "https://ui.example.com"
allowed_origins = []
```

| TOML 字段 | 环境变量 | 说明 |
| --- | --- | --- |
| `mode` | `NM__FRONTEND__MODE` | `bundled` 或 `external` |
| `api_origin` | `NM__FRONTEND__API_ORIGIN` | HTTPS origin，空值使用同源 |
| `web_origin` | `NM__FRONTEND__WEB_ORIGIN` | 前端对外 HTTPS origin，直连时必填 |
| `allowed_origins` | `NM__FRONTEND__ALLOWED_ORIGINS` | 额外前端 HTTPS origin 列表，环境变量使用 JSON 数组 |
| `directory` | `NM__FRONTEND__DIRECTORY` | 一体部署使用的本地前端目录 |

直连切换后无法登录时，可先恢复前端站点的 `runtime-config.json` 与代理规则，再用 `frontend rollback <revision>` 恢复服务端数据库值。若需由启动配置强制恢复一体部署，在所用配置来源明确写入 `mode = "bundled"` 或 `NM__FRONTEND__MODE=bundled`，准备配套构建产物后重启。恢复后移除临时覆盖，再交回 Web 和 CLI 管理。直接编辑静态启动文件即可修正前端连接，不需要重新构建。

报告邮件的图片仍使用报告邮件公共地址配置。对外分发报告时，将该地址指向转发了 `/mail/report-images/` 的入口或公开 HTTPS 后端，并在变更入口后验证邮件图片。[报告邮件配置](reports.md#完整邮件与远程趋势图片)

## Docker 镜像

默认构建目标保留内置前端，可按任意一种方式运行。仅构建后端可选 `server-only` 目标，无需前端构建上下文：

```sh
docker buildx build --target server-only --load --tag cyberspace-mapping-server:api-local .
```

将 Compose 的 `SERVER_IMAGE` 设为该镜像。在 `.env` 设置 `NM__FRONTEND__MODE=external`，或通过 CLI 保存外置模式再启动。用独立的静态服务器部署控制台的 `dist/`，可挂载到现有 Web 服务器容器。浏览器直连或转发由前端站点配置决定。切换环境变量后重新创建服务端容器，切换数据库修订后重启服务端即可。
