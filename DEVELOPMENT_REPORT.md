# 第一阶段开发报告

**项目**：LLM-Intelligent-Firewall
**阶段**：第一阶段 — 工程基础设施
**日期**：2026-11-15
**目标环境**：Windows 开发机 + Docker Desktop；后端镜像 Python 3.11，前端 Node 20 构建

> 本文件是第一阶段历史记录。第二阶段已新增 Suricata、Zeek、Coraza + CRS 检测、
> 检测任务/原始日志/结构化适配和前端页面，详见
> [docs/development/PHASE_02_DEVELOPMENT_REPORT.md](docs/development/PHASE_02_DEVELOPMENT_REPORT.md)。

---

## 1. 实际目录结构

```text
llm-powered-firewall/
├── backend/
│   ├── api/
│   │   ├── deps.py
│   │   └── v1/
│   │       ├── endpoints/{events,health,stats}.py
│   │       └── router.py
│   ├── core/{config,exceptions,logging,middleware}.py
│   ├── db/{base,session}.py
│   ├── models/security_event.py
│   ├── schemas/{common,event,health,stats}.py
│   ├── collectors/ detectors/ normalizers/ correlators/
│   │   analyzers/ llm/ verdict/ reports/    # 带说明的后续模块边界
│   ├── migrations/versions/0001_security_events.py
│   ├── tests/                              # PostgreSQL 测试库
│   ├── main.py
│   ├── alembic.ini
│   ├── requirements.txt / requirements-dev.txt
│   ├── entrypoint.sh
│   └── Dockerfile
├── frontend/
│   ├── src/api/{client,events,health,stats,types}.ts
│   ├── src/assets/logo.svg
│   ├── src/components/README.md
│   ├── src/layouts/AppLayout.vue
│   ├── src/router/index.ts
│   ├── src/styles/main.css
│   ├── src/views/{DashboardView,EventsView,NotFoundView}.vue
│   ├── index.html
│   ├── package.json / package-lock.json
│   ├── vite.config.ts / tsconfig*.json
│   ├── nginx.conf
│   └── Dockerfile
├── configs/{rules,thresholds,ioc,llm}/README.md
├── data/raw/.gitkeep, data/processed/.gitkeep
├── scripts/{README.md,verify.ps1}
├── docker-compose.yml
├── .env.example
├── .gitignore
├── README.md
└── DEVELOPMENT_REPORT.md
```

## 2. 后端完成情况

* FastAPI 应用入口 `backend/main.py`，lifespan 记录启动时间与日志。
* `pydantic-settings` 统一从 `.env`/环境变量读取配置；`DATABASE_URL` 为必填，无硬编码密码。
* SQLAlchemy 2.0 `create_engine` / `Session`，`pool_pre_ping`；数据库测试统一使用 PostgreSQL，
  不再使用 SQLite 替代。
* Pydantic v2 schema：`EventCreate/EventRead/EventListResponse`、`HealthResponse`、
  `ReadyResponse`、`OverviewStats`。
* 统一异常处理：`AppError`、HTTPException、RequestValidationError、SQLAlchemyError、兜底 500；
  统一 `{error:{code,message,details,request_id}}`。
* 日志：请求 ID ContextVar + 中间件访问日志 + 安全响应头；不记录数据库 URL。
* CORS 可配置；Swagger `/docs`、ReDoc `/redoc`、OpenAPI `/api/v1/openapi.json`。
* 路由按 `api/v1/endpoints` 模块化。

## 3. 前端完成情况

* Vue 3 + TypeScript + Vite + Element Plus，深色侧边栏 + 浅色内容区。
* 安全态势总览：
  * 后端 API 状态、数据库 readiness；
  * 事件总数、攻击事件数、normal/attack/unknown 环形构成；
  * 严重度 0–10 条形分布；
  * 最近 5 条事件；
  * loading / 部分失败 / 空库提示。
* 安全事件列表：
  * 分页、标签/类型/来源/源 IP 筛选；
  * 真实 API 数据、空状态、错误状态、加载状态；
  * 事件 ID、时间、来源、类型、协议、源/目的 IP、严重度、标签。
* 侧边栏为流量监控、攻击检测、事件关联、AI 研判、响应处置预留“规划中”导航。
* 无任何前端写死事件或统计数据。

## 4. 数据库模型与字段

表 `security_events`：

| 字段 | 类型 | 约束 |
|---|---|---|
| id | UUID | PK，应用侧 uuid4 |
| event_id | varchar(128) | NOT NULL, UNIQUE |
| event_time | timestamptz | NOT NULL, indexed |
| source | varchar(64) | NOT NULL, indexed |
| event_type | varchar(64) | NOT NULL, indexed |
| protocol | varchar(32) | NULL |
| src_ip | varchar(45) | NULL, indexed |
| src_port | integer | NULL |
| dst_ip | varchar(45) | NULL |
| dst_port | integer | NULL |
| direction | varchar(16) | NULL |
| severity | smallint | NOT NULL, CHECK 0–10 |
| label | varchar(16) | NOT NULL, CHECK normal/attack/unknown |
| attack_type | varchar(64) | NULL, indexed |
| raw_data | JSONB | NULL |
| normalized_data | JSONB | NULL |
| created_at | timestamptz | NOT NULL, CURRENT_TIMESTAMP |

组合索引：`(label,event_time)`、`(src_ip,event_time)`、`(source,event_time)`。

## 5. Alembic 迁移

* `backend/alembic.ini` + `backend/migrations/env.py`（从 Settings 读取 URL，支持 offline/online）。
* 初始迁移 `0001_security_events`：建表、CHECK、唯一/普通/组合索引。
* 本地 SQLite 迁移曾在开发阶段用于快速验证，但**不作为本次数据库验收依据**；
  本次已在 PostgreSQL 16 独立库 `llm_firewall_migration_test` 执行 `alembic upgrade head`，
  并检查列类型、CHECK 约束和索引。
* Docker 内开发库 `alembic_version = 0001_security_events`。
* 后端容器 entrypoint 在启动 Uvicorn 前执行 `alembic upgrade head`，失败重试上限 30 次。

## 6. Docker 部署

`docker-compose.yml` 三个服务：

| 服务 | 镜像/构建 | 端口（宿主） | 健康检查 |
|---|---|---|---|
| db | `postgres:16-alpine` | 5433→5432 | `pg_isready` |
| backend | `./backend`（python:3.11-slim） | 8000→8000 | `/api/v1/health` |
| frontend | `./frontend`（node:20 build + nginx） | 8080→80 | `/healthz` |

* 数据库持久化卷 `llm_firewall_postgres_data`。
* backend `depends_on: db: service_healthy`；frontend `depends_on: backend: service_healthy`。
* Nginx 将 `/api/` 反向代理到 `backend:8000`，SPA fallback 到 `index.html`。
* `.env.example` 提供配置模板；`.env` 被忽略，密码不写在代码中。
* 开发阶段曾执行 `docker compose down -v` 后重新 `up --build -d` 验证冷启动；本次差异化验收
  未执行任何 `down -v` 或数据卷删除，只对 db 容器执行了安全重启。
* 容器内实际版本：Python 3.11.18、FastAPI 0.115.6、SQLAlchemy 2.0.36、
  Alembic 1.14.0、Pydantic 2.10.4。

## 7. API 清单

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/v1/health` | 存活状态、版本、运行时长 |
| GET | `/api/v1/ready` | DB `SELECT 1`，失败 503 |
| GET | `/api/v1/stats/overview` | 真实计数、严重度/类型分布、最近 5 条 |
| GET | `/api/v1/events` | 分页 + 筛选 |
| GET | `/api/v1/events/{event_id}` | 单条查询，404 统一错误 |
| GET | `/docs` / `/redoc` | Swagger / ReDoc |
| GET | `/api/v1/openapi.json` | OpenAPI |

## 8. 自动化测试结果

测试数据库：PostgreSQL 16 独立库 `llm_firewall_test`（与开发库 `llm_firewall` 隔离）。
`conftest.py` 会拒绝 SQLite、非 `_test` 数据库以及开发库。

实际执行：

```powershell
$env:TEST_DATABASE_URL = "postgresql+psycopg://firewall:<password>@localhost:5433/llm_firewall_test"
.\.venv\Scripts\python.exe -m pytest backend\tests -q
.......................                                                  [100%]
23 passed
```

覆盖：

1. 应用启动 + OpenAPI 路径 + Swagger；
2. health 内容与 `X-Request-ID`；
3. ready 成功 + DB 故障 503；
4. 模型建表、增删查、UUID、created_at；
5. event_id 唯一约束；
6. JSONB 嵌套数据读写；
7. timestamptz 时区往返；
8. severity/label 数据库 CHECK 约束；
9. 实际索引存在性；
10. 可空字段；
11. 事务提交/回滚；
12. 8 线程并发写入；
13. 事件空列表；
14. 分页（25 条，第 2 页）；
15. 标签/严重度筛选与详情；
16. SQL 参数绑定；
17. 校验错误统一 envelope；
18. 空库统计全 0；
19. 非空统计与最近事件顺序。

测试使用 PostgreSQL 16；SQLite 不再作为数据库测试替代。

## 9. 前端构建结果

```powershell
cd frontend
npm install
npm run build
```

结果：成功（`vue-tsc --noEmit` 通过，Vite 生成 `dist/`）。
产物约 1.07 MB JS（gzip 355 KB）+ 373 KB CSS（gzip 51 KB），Vite 提示 vendor chunk 偏大，
属于 Element Plus 全量引入的后续优化项。

实际浏览器验证：

* 无头 Chrome 1440×1000：总览、事件页正常渲染，真实 API 返回 0 与空状态；
* CDP 设备模拟 390×844：页面 `scrollWidth == innerWidth == 390`，无横向溢出；
* Nginx `/api/v1/health` 与 `/api/v1/events` 代理返回 200。

## 10. 尚未解决的问题

1. 前端 vendor chunk 偏大，尚未按需引入 Element Plus / 拆包。
2. 本地开发机 Python 为 3.10.11，非目标 3.11；Docker 镜像已固定 3.11，代码保持 3.10/3.11 兼容。
3. 无认证、RBAC、审计、速率限制；当前仅适合本机/内网。
4. 无结构化日志/指标/追踪，仅基础文本日志。
5. 本机 PostgreSQL 已占用 5432，Compose 使用宿主 5433；生产可调整。
6. 前端未做浏览器兼容性矩阵测试，仅 Chromium 无头验证。
7. 未实现任何数据集/检测/LLM 功能，这是阶段边界而非缺陷。

## 11. 后续扩展建议

1. 统一采集层（collectors）与标准化层（normalizers），按 `SecurityEvent` 入库；
2. Suricata EVE / Zeek 日志解析与规则版本管理；
3. 事件详情、证据链、多事件关联视图；
4. LLM 研判候选筛选、提示词管理、结构化输出；
5. 认证/RBAC/审计/速率限制；
6. 结构化日志、Prometheus 指标、OpenTelemetry 追踪；
7. 前端按需引入 Element Plus、拆分 vendor chunk。
