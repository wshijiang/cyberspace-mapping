# 技术栈目录与规则扩展

[识别使用说明](WEB_DETECTION.md) · [规则开发与维护](WEB_DETECTION_DEVELOPMENT.md)

## 当前支持目录

当前内置 **193 条规则、151 种技术**，规则版本 `2026-12-30.13`。以下目录由既有技术和本次新增技术组成，命中取决于保留的具体响应。

| 组件 ID | 技术 | 类别 | 证据类型 |
| --- | --- | --- | --- |
| `alpinejs` | Alpine.js | `javascript_library` | HTML 标记或资源路径 |
| `angular` | Angular | `frontend_framework` | HTML 标记或资源路径 |
| `antd` | Ant Design | `ui_library` | HTML 标记或资源路径 |
| `apache` | Apache | `web_server` | 指定响应头 |
| `apexcharts` | ApexCharts | `javascript_library` | HTML 标记或资源路径 |
| `apisix` | Apache APISIX | `web_server` | 指定响应头 |
| `arco-design` | Arco Design | `ui_library` | HTML class 标记 |
| `aspnet` | ASP.NET | `backend_framework` | 指定响应头 |
| `astro` | Astro | `frontend_framework` | HTML 标记或资源路径 |
| `bootstrap` | Bootstrap | `ui_library` | HTML 标记或资源路径 |
| `caddy` | Caddy | `web_server` | 指定响应头 |
| `chakra-ui` | Chakra UI | `ui_library` | HTML class 标记 |
| `chartjs` | Chart.js | `javascript_library` | HTML 标记或资源路径 |
| `cloudflare` | Cloudflare | `cdn` | 指定响应头、响应头名称 |
| `cloudfront` | Amazon CloudFront | `cdn` | 指定响应头、响应头名称 |
| `codeigniter` | CodeIgniter | `backend_framework` | 专用 Cookie 名称 |
| `couchdb` | Apache CouchDB | `database` | 指定响应头 |
| `dayjs` | Day.js | `javascript_library` | 资源路径 |
| `discuz` | Discuz! | `cms` | HTML 标记或资源路径 |
| `django` | Django | `backend_framework` | 专用 Cookie 名称 |
| `docusaurus` | Docusaurus | `site_generator` | HTML 标记或资源路径 |
| `drupal` | Drupal | `cms` | HTML 标记或资源路径 |
| `echarts` | ECharts | `javascript_library` | HTML 标记或资源路径 |
| `elasticsearch` | Elasticsearch | `database` | 产品响应头、结构化根 JSON |
| `opensearch` | OpenSearch | `database` | 完整 HTTP 200 结构化根 JSON |
| `element-plus` | Element Plus | `ui_library` | HTML 标记或资源路径 |
| `envoy` | Envoy | `web_server` | 指定响应头 |
| `express` | Express | `backend_framework` | 指定响应头 |
| `f5-bigip` | F5 BIG-IP | `web_server` | 指定响应头 |
| `gatsby` | Gatsby | `site_generator` | HTML 标记或资源路径 |
| `ghost` | Ghost | `cms` | HTML 标记或资源路径 |
| `git` | Git smart HTTP | `version_control` | Git smart HTTP 协议、指定响应头 |
| `gitea` | Gitea | `application` | 专用 Cookie 名称 |
| `gitlab` | GitLab | `application` | HTML 标记或资源路径 |
| `grafana` | Grafana | `application` | HTML 标记或资源路径 |
| `graphiql` | GraphiQL | `api_documentation` | 资源路径 |
| `gunicorn` | Gunicorn | `web_server` | 指定响应头 |
| `hexo` | Hexo | `site_generator` | HTML generator 标记 |
| `highcharts` | Highcharts | `javascript_library` | HTML 标记或资源路径 |
| `htmx` | htmx | `javascript_library` | HTML 标记或资源路径 |
| `hugo` | Hugo | `site_generator` | HTML generator 标记 |
| `influxdb` | InfluxDB | `database` | 指定响应头 |
| `jekyll` | Jekyll | `site_generator` | HTML generator 标记 |
| `jenkins` | Jenkins | `application` | 指定响应头 |
| `jetty` | Jetty | `web_server` | 指定响应头 |
| `joomla` | Joomla | `cms` | HTML 标记或资源路径 |
| `jquery` | jQuery | `javascript_library` | HTML 标记或资源路径 |
| `kibana` | Kibana | `application` | 指定响应头 |
| `kong` | Kong | `web_server` | 指定响应头 |
| `laravel` | Laravel | `backend_framework` | 专用 Cookie 名称 |
| `layui` | Layui | `ui_library` | HTML 标记或资源路径 |
| `lighttpd` | lighttpd | `web_server` | 指定响应头 |
| `litespeed` | LiteSpeed | `web_server` | 指定响应头 |
| `lodash` | Lodash | `javascript_library` | 资源路径 |
| `magento` | Magento | `cms` | 资源路径、响应头名称 |
| `matomo` | Matomo | `javascript_library` | 资源路径 |
| `microsoft-iis` | Microsoft IIS | `web_server` | 指定响应头 |
| `minio` | MinIO | `object_storage` | HTML 标记或资源路径、指定响应头、响应头名称、限定页面标题 |
| `mkdocs` | MkDocs | `site_generator` | HTML generator 标记 |
| `mui` | Material UI | `ui_library` | HTML class 标记 |
| `nacos` | Nacos | `application` | 限定页面标题 |
| `naive-ui` | Naive UI | `ui_library` | HTML class 标记 |
| `neo4j` | Neo4j | `database` | 限定页面标题 |
| `nextjs` | Next.js | `frontend_framework` | HTML 标记或资源路径 |
| `nginx` | Nginx | `web_server` | 指定响应头 |
| `nuxt` | Nuxt | `frontend_framework` | HTML 标记或资源路径 |
| `opencart` | OpenCart | `cms` | 专用 Cookie 名称 |
| `openresty` | OpenResty | `web_server` | 指定响应头 |
| `pgadmin` | pgAdmin | `database` | 限定页面标题 |
| `php` | PHP | `runtime` | 指定响应头 |
| `phpmyadmin` | phpMyAdmin | `application` | HTML 标记或资源路径 |
| `phusion-passenger` | Phusion Passenger | `runtime` | 指定响应头 |
| `portainer` | Portainer | `application` | 限定页面标题 |
| `preact` | Preact | `frontend_framework` | 资源路径 |
| `prestashop` | PrestaShop | `cms` | HTML generator 标记 |
| `prometheus` | Prometheus | `application` | 限定页面标题 |
| `rails` | Ruby on Rails | `backend_framework` | HTML 标记 |
| `react` | React | `frontend_framework` | HTML 标记或资源路径 |
| `redis-insight` | RedisInsight | `database` | 限定页面标题 |
| `redoc` | Redoc | `api_documentation` | 资源路径 |
| `roundcube` | Roundcube Webmail | `application` | 专用 Cookie 名称 |
| `s3` | S3-compatible storage | `object_storage` | S3 XML 结构、指定响应头、响应头名称 |
| `socket-io` | Socket.IO | `javascript_library` | 资源路径 |
| `sonarqube` | SonarQube | `application` | 限定页面标题 |
| `svelte` | Svelte | `frontend_framework` | HTML class 标记 |
| `sveltekit` | SvelteKit | `frontend_framework` | HTML 标记或资源路径 |
| `swagger-ui` | Swagger UI | `api_documentation` | HTML 标记或资源路径、资源路径 |
| `thinkphp` | ThinkPHP | `backend_framework` | 指定响应头 |
| `tomcat` | Apache Tomcat | `web_server` | 指定响应头 |
| `tornado` | Tornado | `web_server` | 指定响应头 |
| `typo3` | TYPO3 | `cms` | 资源路径 |
| `undertow` | Undertow | `web_server` | 指定响应头 |
| `uvicorn` | Uvicorn | `web_server` | 指定响应头 |
| `varnish` | Varnish | `web_server` | 指定响应头、响应头名称 |
| `vitepress` | VitePress | `site_generator` | HTML 标记或资源路径 |
| `vue` | Vue | `frontend_framework` | HTML 标记或资源路径 |
| `vuetify` | Vuetify | `ui_library` | HTML 标记或资源路径 |
| `werkzeug` | Werkzeug | `web_server` | 指定响应头 |
| `wordpress` | WordPress | `cms` | HTML 标记或资源路径、专用 Cookie 名称 |
| `zabbix` | Zabbix | `application` | 专用 Cookie 名称 |
| `zimbra` | Zimbra | `application` | 专用 Cookie 名称 |

## 本次新增技术

（规则版本 `2026-12-30.13`，修订 13，本批新增 **16 种技术 / 21 条规则**）

| 组件 ID | 技术 | 类别 | 证据 |
| --- | --- | --- | --- |
| `ollama` | Ollama | `application` | HTTP 200 `text/plain` 精确根响应 `Ollama is running` |
| `open-webui` | Open WebUI | `application` | `Open WebUI` 标题与 `#splash-screen`、`opensearch.xml` 或 `/static/splash.png` 组合标记 |
| `mlflow` | MLflow | `application` | `MLflow` 标题、`#root` 节点与 `static-files/` 静态资源路径组合 |
| `comfyui` | ComfyUI | `application` | `ComfyUI` 标题与 `user.css`、`scripts/app.js` 或 `#vue-app` 组合标记 |
| `argocd` | Argo CD | `application` | `Argo CD` 标题、`#app` 节点与 `assets/favicon/` 图标路径组合 |
| `harbor` | Harbor | `application` | `Harbor` 标题与 `<harbor-app>` 自定义元素组合 |
| `nexus` | Sonatype Nexus | `application` | `Server: Nexus/<版本>` 响应头或 `Nexus Repository Manager` 标题与 `nexus-rapture` 资源组合 |
| `rancher` | Rancher | `application` | `X-Api-Cattle-Auth` 专用响应头或 `Rancher` 标题、`#app` 与 `/dashboard/` 资源组合 |
| `proxmox-ve` | Proxmox VE | `application` | `Server: pve-api-daemon` 响应头或 `Proxmox Virtual Environment` 标题与 `/pve2/js/pvemanagerlib.js`（含版本提取） |
| `uptime-kuma` | Uptime Kuma | `application` | `Uptime Kuma` 标题、`#app` 节点与 `/icon.svg` 图标组合 |
| `nginx-proxy-manager` | Nginx Proxy Manager | `application` | `Nginx Proxy Manager` 标题、`#app` 与 `/js/main.bundle.js`（含版本提取） |
| `emqx` | EMQX Dashboard | `application` | `EMQX Dashboard` 标题、`#app` 节点与 `static/` 资源路径组合 |
| `tengine` | Tengine | `web_server` | `Server: Tengine[/版本]` 响应头 |
| `traffic-server` | Apache Traffic Server | `web_server` | `Server: ATS[/版本]` 或 `Via` 中的 `ApacheTrafficServer[/版本]` 响应头 |
| `authentik` | authentik | `application` | `<ak-flow-executor>` 自定义元素与 `/static/dist/` 静态资源路径组合 |
| `nextcloud` | Nextcloud | `application` | `oc_sessionPassphrase` + `nc_sameSiteCookie*` Cookie 组合或 `head[data-requesttoken]`、`Nextcloud` 标题与专用资源组合 |

### 历史批次（2026-12-25.12）

（规则版本 `2026-12-25.12`，修订 12，本批在实机容器 HTTP 响应验证下新增 **12 种技术 / 13 条规则**）

| 组件 ID | 技术 | 类别 | 证据 |
| --- | --- | --- | --- |
| `adminer` | Adminer | `database` | 专用 Cookie（`adminer_sid` + `adminer_key`）及登录页标题、`body.adminer` 与版本样式路径 |
| `alertmanager` | Prometheus Alertmanager | `application` | 管理页标题、`#root` 挂载节点与 `favicon.ico` 组合标记 |
| `clickhouse` | ClickHouse | `database` | 专用 HTTP 响应头（`X-ClickHouse-Summary` / `X-ClickHouse-Server-Display-Name` / `X-ClickHouse-Format`） |
| `consul` | HashiCorp Consul | `application` | `Consul by HashiCorp` 标题与 `consul-ui/config/environment` 元数据标签 |
| `cowboy` | Cowboy | `web_server` | `Server: Cowboy` 响应头（含可选版本） |
| `jaeger` | Jaeger UI | `application` | `Jaeger UI` 标题与 `base[data-inject-target="BASE_URL"]` 标记 |
| `meilisearch` | Meilisearch | `database` | `Mini-dashboard \| Meilisearch` 标题与官方描述元数据 |
| `nats` | NATS | `application` | 监控页版本链接（含显式版本）与 `./varz`、`./connz` 端点链接组合 |
| `qdrant` | Qdrant | `database` | HTTP 200 结构化 JSON 根响应（`title`、`version`、十六进制 `commit`） |
| `rabbitmq-management` | RabbitMQ Management | `application` | `RabbitMQ Management` 标题、`js/management-ejs.js` 脚本与 `#outer` 节点 |
| `vault` | HashiCorp Vault | `application` | `Vault` 标题与 `vault/config/environment`、`vault/config/asset-manifest` 元数据标签 |
| `victoriametrics` | VictoriaMetrics | `database` | 根页 `vmui`、`metric-relabel-debug` 与官方文档链接组合 |

### 上一批新增技术

| 组件 ID | 技术 | 类别 | 证据 |
| --- | --- | --- | --- |
| `spring-boot-actuator` | Spring Boot Actuator | `application` | 专用媒体类型与管理端点发现链接 |
| `mediawiki` | MediaWiki | `cms` | 产品 generator 声明 |
| `discourse` | Discourse | `application` | 产品 generator 声明 |
| `moodle` | Moodle | `application` | 登录表单标记与主题资源或专用 Cookie 名称 |
| `keycloak` | Keycloak | `application` | 登录表单标记与登录主题的专用脚本路径 |
| `phoenix-liveview` | Phoenix LiveView | `frontend_framework` | 同一个 DOM 元素的 LiveView 主视图、会话和静态标记 |
| `blazor` | Blazor | `frontend_framework` | 页面引用的 `_framework` 启动脚本路径 |
| `haproxy-stats` | HAProxy Stats | `web_server` | 专用统计页标题与状态表标记 |
| `traefik-dashboard` | Traefik Dashboard | `web_server` | 默认仪表板的标题、描述和主题色组合 |
| `shiny` | Shiny | `frontend_framework` | Shiny 脚本路径与页面绑定标记 |
| `jupyterhub` | JupyterHub | `application` | 默认页面描述与 JupyterHub 标志的 DOM 标记 |
| `fastapi` | FastAPI | `backend_framework` | 默认 Swagger 文档页的标题、容器和固定官方图标引用 |

自定义主题或文档配置可能省略默认标记。HAProxy 和 Traefik 的结果只覆盖各自的管理页面，Spring Boot Actuator 只覆盖已保存的发现响应，FastAPI 只覆盖满足上述条件的默认文档页。Web 技术栈继续复用已有服务观察。

新规则的回归样本根据公开实现构造。搜索服务和管理端点的响应结构来自 OpenSearch 和 Spring Boot。[OpenSearch 根响应](https://github.com/opensearch-project/OpenSearch/blob/main/server/src/main/java/org/opensearch/action/main/MainResponse.java) · [Actuator 发现链接](https://github.com/spring-projects/spring-boot/blob/v3.5.0/spring-boot-project/spring-boot-actuator/src/main/java/org/springframework/boot/actuate/endpoint/web/EndpointLinksResolver.java)

页面特征来自各产品的模板或生成器。[MediaWiki](https://github.com/wikimedia/mediawiki/blob/master/includes/Output/OutputPage.php) · [Discourse](https://github.com/discourse/discourse/blob/main/app/views/layouts/_head.html.erb) · [Moodle](https://github.com/moodle/moodle/blob/MOODLE_405_STABLE/lib/templates/loginform.mustache) · [Keycloak](https://github.com/keycloak/keycloak/blob/main/themes/src/main/resources/theme/base/login/template.ftl) · [Phoenix LiveView](https://github.com/phoenixframework/phoenix_live_view/blob/main/lib/phoenix_live_view/static.ex) · [Blazor](https://github.com/dotnet/AspNetCore.Docs/blob/main/aspnetcore/blazor/project-structure.md) · [HAProxy](https://github.com/haproxy/haproxy/blob/master/src/stats-html.c) · [Traefik](https://github.com/traefik/traefik/blob/master/webui/index.html) · [Shiny](https://github.com/rstudio/shiny/blob/main/R/shinyui.R) · [JupyterHub](https://github.com/jupyterhub/jupyterhub/blob/main/share/jupyterhub/templates/page.html) · [FastAPI](https://github.com/fastapi/fastapi/blob/master/fastapi/openapi/docs.py)

## 历史批次

| 批次 | 新增范围 | 累计技术数 |
| --- | --- | --- |
| 第一批（规则版本 2） | Jetty、lighttpd、Gunicorn、Uvicorn、Werkzeug、Tornado、ThinkPHP、Astro、SvelteKit、Gatsby、Docusaurus、VitePress、ECharts、Chart.js、ApexCharts、Highcharts、Vuetify、Layui、Ghost、Discuz!、MinIO、通用 S3、GitLab | 47 |
| 第二批（规则版本 3） | Alpine.js、htmx、phpMyAdmin、Swagger UI、Git 服务；增强 MinIO 控制台和 S3 结构识别，增加 all/any/not 组合条件 | 52 |
| 第三批（规则版本 7） | Apache APISIX、Arco Design、Chakra UI、Cloudflare、Amazon CloudFront、CodeIgniter、Apache CouchDB、Day.js、Django、Envoy、F5 BIG-IP、Gitea、GraphiQL、Hexo、Hugo、InfluxDB、Jekyll、Kibana、Kong、Lodash、Magento、Matomo、MkDocs、Material UI、Nacos、Naive UI、Neo4j、OpenCart、pgAdmin、Phusion Passenger、Portainer、Preact、PrestaShop、Prometheus、Ruby on Rails、RedisInsight、Redoc、Roundcube Webmail、Socket.IO、SonarQube、Svelte、Apache Tomcat、TYPO3、Undertow、Varnish、Zabbix、Zimbra；首次启用页面标题与 HTML class 证据，修正 Apache 对 Tomcat/Coyote 的误判 | 100 |

各批均继续在服务端处理已有证据，不增加目标探测请求，前端沿用既有技术栈组件。

## MinIO、S3、GitLab 与 Git 服务

- `minio` 识别 MinIO 产品：明确的 `Server: MinIO`；或同一响应同时有专用 deployment-id 和 S3 request-id 头；或标题及 description 同时明确为 MinIO Console。不会保存头内的 ID 值。
- `s3` 识别 S3 兼容接口：明确 `Server: AmazonS3`；或 XML 媒体类型、有效的 S3 XML 结构、request-id 和另一项 S3 响应头同时成立。不把所有 `x-amz-*` 响应归为 S3，也不据此推断 MinIO。
- MinIO 与通用 S3 可以同时命中，分别表示产品身份与接口证据。缺少协议证据时，仅识别 MinIO 不自动补出 S3。
- `gitlab` 识别 GitLab 产品元数据，不自动补出 Git 服务。
- `git` 识别 Git smart HTTP：广告响应媒体类型必须与合法 pkt-line 中的 upload-pack 或 receive-pack 操作一致，也支持有 ls-refs/fetch 能力的协议 v2 广告。Git 的协议版本不作为软件版本。
- Git 识别只使用已保留的实际协议响应；普通网站首页通常没有该响应。本版本不会主动请求 `info/refs`、遍历 `.git`，也不覆盖 `git://` 或 SSH Git。
- Gunicorn、Uvicorn、Werkzeug 不直接推断 Django、FastAPI 或 Flask；Swagger UI 不直接推断后端框架。

## 组合判定与不完整证据

组合规则的全部条件必须来自同一个 HTTP 响应，不能跨 HTTP/HTTPS evidence、观察记录或站点拼接。
phpMyAdmin 需要登录表单中的用户名和密码字段；Swagger UI 需要专用容器及其脚本/样式；
Alpine.js 和 htmx 的 DOM 方式需要多个相关属性，仍标为中置信度。明确包路径是独立资源引用证据。
单独产品文字、通用 DOM ID、单个交互属性、S3 错误文字或 Git 路径不会满足这些组合。

`not` 仅在完整、可检查的 HTTP 头和 HTML 范围中判断缺少特征，截断或缺失输入不会通过否定。
协议解析失败不能用于证明协议不存在，因此协议来源不允许用于 `not`。

## 样本与来源

`src/web_detection/fixtures.json` 是脱敏的合成回归样本，不是线上目标扫描记录。每个新增组件都有正例和明确版本预期，
另有缺少必要条件、跨响应拼接、伪造协议、错误命名空间、DTD、错误 pkt-line 长度和敏感值不泄漏的反例。

- MinIO：[官方响应头实现](https://github.com/minio/minio/blob/RELEASE.2025-04-22T22-12-26Z/cmd/api-headers.go)、[健康检查响应示例](https://github.com/minio/minio/blob/RELEASE.2025-04-22T22-12-26Z/docs/metrics/healthcheck/README.md)。
- S3：[公共响应头](https://docs.aws.amazon.com/AmazonS3/latest/API/RESTCommonResponseHeaders.html)、[ListObjectsV2](https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListObjectsV2.html)。
- Git：[smart HTTP 协议](https://git-scm.com/docs/http-protocol)、[协议 v2](https://git-scm.com/docs/protocol-v2)。

产品规则只识别明确声明的特征，不保证覆盖所有产品版本。资源路径仅证明页面引用该包；隐藏头、重命名资源或缺少协议响应可能无法命中。

## 查询示例

```text
tech = minio
tech = s3
tech = gitlab
tech = git
tech = "jetty@12.0.16"
tech IN (alpinejs, htmx, phpmyadmin, swagger-ui)
```

## Elasticsearch REST 数据库指纹

使用 `tech = elasticsearch` 或 `tech = "elasticsearch@8.19.0"` 查询。产品头可在 401/403 中命中，但不推断版本或认证是否可绕过。JSON 规则只处理完整的 application/json 或 application/vnd.elasticsearch+json 根响应，同时验证 tagline、版本、Lucene 版本和构建哈希；明确的 OpenSearch 特征会排除 ES。证据只输出固定标记及明确版本，不复制集群名称、UUID、节点名或错误正文。原生 Transport 和 UDP 交付状态见[分批计划](SERVICE_DETECTION_ROADMAP.md)。
