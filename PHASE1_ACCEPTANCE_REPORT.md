# 第一阶段差异化验收报告

**项目**：LLM-Intelligent-Firewall
**验收类型**：第一阶段差异化验收（只复核证据不足、测试环境不合理、原报告未覆盖的内容）
**验收日期**：2026-11-15
**结论**：**PASS（带非阻断性改进项）**

---

## 1. 原有测试结果沿用情况

以下内容已有实际执行记录，本次不重复做无意义回归，直接沿用开发阶段证据：

| 内容 | 原有证据 | 本次处理 |
|---|---|---|
| FastAPI 应用启动 | 开发报告 §8、`backend/tests/test_app.py`；`docker compose ps` 后端 healthy | 因测试数据库改为 PostgreSQL，`test_app.py` 随完整测试集在新环境执行一次 |
| Swagger / ReDoc / OpenAPI | `GET /docs` 200；`/api/v1/openapi.json` 由 `test_app_startup_and_openapi` 校验 | 随完整测试集执行；未额外重复手工检查 |
| 基础 API 路由 | 开发报告 §7、原有 15 个测试 | 测试数据库切换后回归，见 §2 |
| 统一异常处理 / Request ID / 日志 | 原有测试与开发报告；`X-Request-ID` 实测 | 新增 DB 异常通用错误断言，见 §3 |
| 前端 `npm run build` | 开发报告 §9；Vite 构建成功 | 因测试代理配置微调，重新执行一次构建 |
| 总览页 / 事件列表基础展示 | 开发报告 §9 的 1440×1000、390×844 截图与真实 API 检查 | 本次补充非空数据与错误状态的数据链路验证 |
| 前端 API 请求封装 | `frontend/src/api/*`，开发阶段页面实测 | 本次用 Chrome Network 事件确认实际请求 |
| Docker 三服务启动 | 开发报告 §6，`docker compose ps` 三个 healthy | 不重新部署；只做持久化/重启复核 |
| Nginx API 代理 | 开发阶段 `/api/v1/health` 经 8080 返回 200 | 本次页面加载实际经过 8080 代理，见 §2 |
| PostgreSQL 容器启动 | 开发报告；`pg_isready` healthy | 本次验证卷、隔离和重启恢复 |
| 已有基础自动化测试 | 原 15 个测试（SQLite） | 测试环境修正后扩展为 23 个 PostgreSQL 测试 |

> 说明：原有 API/页面测试因“数据库测试环境从 SQLite 改为 PostgreSQL”属于受影响的回归范围，
> 因此随新测试环境执行了一次；这不是重复刷测试数量，而是验证同一批功能在真实数据库上的行为。

## 2. 本次复测内容

### 2.1 测试环境

| 项 | 值 |
|---|---|
| 主机 | Windows 11，PowerShell，Docker Desktop |
| PostgreSQL | 容器 `postgres:16-alpine`，宿主端口 5433 |
| 后端运行时 | 容器 Python 3.11.18；本机 pytest 使用 Python 3.10.11 |
| 测试数据库 | `llm_firewall_test`（与开发库 `llm_firewall` 分离） |
| 迁移测试数据库 | `llm_firewall_migration_test` |
| 前端构建 | Node 24 本机 / Node 20 Docker 构建 |

测试库创建命令（未触碰开发库）：

```bash
docker compose exec -T db psql -U firewall -d postgres \
  -c "CREATE DATABASE llm_firewall_test OWNER firewall;"
docker compose exec -T db psql -U firewall -d postgres \
  -c "CREATE DATABASE llm_firewall_migration_test OWNER firewall;"
```

### 2.2 PostgreSQL 自动化测试

实际执行：

```powershell
$env:TEST_DATABASE_URL = "postgresql+psycopg://firewall:<password>@localhost:5433/llm_firewall_test"
.\.venv\Scripts\python.exe -m pytest backend\tests -q -s
```

结果：

```text
[tests] PostgreSQL test database: llm_firewall_test
.......................                                                  [100%]
23 passed
```

覆盖的新增/强化项：

* `test_postgres_column_types_and_nullability`：实际列类型为 `uuid`、
  `timestamp with time zone`、`jsonb`；可空/非空与模型一致；
* `test_uuid_jsonb_and_timestamptz_roundtrip`：UUID、嵌套 JSONB、东八区时间往返；
* `test_severity_and_label_check_constraints`：数据库 CHECK 实际拒绝 severity=11 和非法 label；
* `test_expected_indexes_exist`：12 个实际索引（含唯一 event_id 索引）；
* `test_commit_and_rollback_are_real_transactions`：回滚后无记录，提交后可见；
* `test_concurrent_inserts`：8 线程并发写入 20 条，全部成功；
* `test_src_ip_filter_is_parameterized`：注入字符串 `' OR 1=1 --` 返回 0 条，未绕过过滤；
* API 测试全部改为 PostgreSQL：分页、筛选、详情、空库统计、非空统计、DB 损坏 503。

### 2.3 Alembic 在 PostgreSQL 16 上的迁移

在独立迁移库执行：

```powershell
$env:DATABASE_URL = "postgresql+psycopg://firewall:<password>@localhost:5433/llm_firewall_migration_test"
.\.venv\Scripts\alembic.exe -c backend\alembic.ini upgrade head
```

结果：

* `alembic_version = 0001_security_events`；
* `security_events` 的 17 个列类型与可空性正确；
* CHECK 约束：`ck_security_events_severity_range`、`ck_security_events_label`；
* 12 个索引存在，包括 `ix_security_events_event_id` 唯一索引与 3 个组合索引；
* 实际插入非法 severity / label 均被数据库拒绝；
* 实际插入含嵌套 JSONB 与 timestamptz 的合法记录成功，并已删除该验证记录。

### 2.4 API 与 PostgreSQL 集成

通过 PostgreSQL 测试库和 TestClient 执行：

* 25 条事件插入后，`GET /api/v1/events?page=2&page_size=10` 返回 total=25、pages=3、10 条；
* label / severity 筛选返回与数据库记录一致；
* `GET /api/v1/events/{event_id}` 返回详情，且 `raw_data` 的 JSONB 内容正确；
* `GET /api/v1/stats/overview` 的 total/normal/attack/unknown 与逐条插入一致；
* 空库统计全 0、`recent_events=[]`；
* 注入 `src_ip="' OR 1=1 --"` 返回 0 条，SQLAlchemy 参数绑定生效；
* DB 故障时 `/ready` 与 `/events` 返回 503，响应只含通用错误，不含密码、DSN、traceback。

此外实际停止 db 容器做真实故障测试：

```text
GET /api/v1/ready → 503
{"status":"not_ready","database":"disconnected","detail":"Database connection failed"}
```

恢复 db 后 `/ready` 回到 200，开发库记录数仍为 0。

### 2.5 前端数据真实性

使用 Chrome CDP 捕获页面实际请求：

**空库（开发库）总览：**

```text
/api/v1/health         200
/api/v1/ready          200
/api/v1/stats/overview 200
页面文本：运行中、已连接、当前数据库为空
```

**空库事件页：**

```text
/api/v1/events?page=1&page_size=20 200
页面文本：共 0 条、暂无安全事件
```

**非空数据链路（独立测试后端 + 测试库，未写开发库）：**

* 临时后端连接 `llm_firewall_test`（6 条测试记录），端口 8001；
* Vite 开发服务器通过 `VITE_PROXY_TARGET` 指向 8001，端口 5174；
* 总览显示总数 6、正常 3、攻击 2、未知 1、严重度分布与最近事件；
* 事件页显示共 6 条、6 行记录、分页器；
* 截图验证完成后已停止临时进程，测试记录仅存在于测试库。

**错误状态：**

* 通过 CDP 阻断 `*api/v1/*` 后刷新页面；
* 页面显示“不可用”和连接错误提示，不再显示“运行中/已连接”；
* 没有伪造的成功统计或攻击数据。

**硬编码检查：**

* `frontend/src` 中未发现 `mock` / `dummy` / `fake` / `Math.random` 等假数据标记；
* 页面字段全部绑定 `OverviewStats` / `SecurityEvent` 类型，数据来自 API Client。

### 2.6 Docker 持久化与连接恢复

* `docker inspect llm-firewall-db`：`/var/lib/postgresql/data` 挂载到
  `llm_firewall_postgres_data`，类型 volume，读写；
* 在测试库写入 `persistence-marker-20261115`，重启 db 容器后标记仍为 1 条；
* 开发库 `llm_firewall.security_events` 始终为 0 条；
* db 重启后 backend `/ready` 返回 ready，`pool_pre_ping` 恢复连接；
* 测试标记随后从测试库删除；
* **本次未执行 `docker compose down -v`，未删除任何数据卷。**

### 2.7 基础安全配置复核

| 检查项 | 结果 |
|---|---|
| `.env` Git 忽略 | `.gitignore` 含 `.env` / `.env.*` / `!.env.example`；当前目录不是 git 仓库，无法执行 `git check-ignore`，需在初始化 git 后复核 |
| 硬编码数据库密码 | 源码扫描无 `change-me-in-production` / 带密码 DSN；`DATABASE_URL` 由环境提供；`.env` 不在镜像内（backend/frontend 均确认 absent） |
| CORS | 仅允许 `http://localhost:8080,http://localhost:5173`；允许源返回 `Access-Control-Allow-Origin`，`https://evil.example` 预检 400 且无 allow-origin |
| 数据库错误泄露 | `/ready` 真实故障与测试 503 响应均无密码、PostgreSQL DSN、traceback |
| SQL 注入 | 业务查询使用 SQLAlchemy ORM 表达式；生产代码原生 SQL 仅 `SELECT 1`；注入字符串测试返回 0 条 |
| Docker 权限 | 三个容器均 `Privileged=false`、默认 bridge 网络、无 `docker.sock` 挂载、无额外 capabilities |
| 容器用户 | backend/frontend 仍以默认 root 运行（非特权容器）；列为后续加固项 |

## 3. 问题与修复

| # | 问题 | 根因 | 修复 | 复测 |
|---|---|---|---|---|
| 1 | 数据库测试使用 SQLite in-memory，无法覆盖 PG 类型/约束/索引 | 开发阶段为快速测试选择 SQLite；测试环境与实际部署不一致 | `conftest.py` 改为必须使用 `TEST_DATABASE_URL` 的 PostgreSQL；`db/session.py` 删除 SQLite StaticPool 特例；新增 `test_postgres_specific.py` | 23 passed（PG） |
| 2 | 测试可能误连开发库 | 仅设置 `DATABASE_URL`，没有数据库名安全检查 | `conftest.py` 校验驱动为 PostgreSQL、库名以 `_test` 结尾、拒绝 `llm_firewall`/`postgres`；session 级再次校验 `current_database()` | 指向 `llm_firewall` 时测试被拒绝（exit 4） |
| 3 | 测试文档/verify 脚本仍按 SQLite 方式运行 | 文档与测试环境变更不同步 | 更新 `README.md`、`DEVELOPMENT_REPORT.md`、新增 `backend/tests/README.md`、`backend/tests/env.example`；`scripts/verify.ps1` 从 `.env` 推导测试库 URL | `verify.ps1` 通过，23 tests + build |
| 4 | 原有测试只覆盖 ready 的 503，未覆盖事件接口 DB 异常 | 测试覆盖不足 | 新增事件接口 DB 故障测试，断言通用错误且不泄露内部信息 | 通过 |
| 5 | 未验证 JSONB 经 API 返回、未验证 SQL 参数绑定 | 原有测试只验证 JSONB 可空 | 详情接口断言 `raw_data`；新增注入字符串过滤测试 | 通过 |
| 6 | 前端错误状态与非空数据链路缺少实际证据 | 原验收只覆盖空库成功态 | 通过 CDP 阻断 API、临时测试后端+Vite 非空数据验证；`vite.config.ts` 支持 `VITE_PROXY_TARGET`（默认仍 8000） | 通过 |

**未新增数据库迁移**：Alembic 迁移已在 PG 16 上验证，约束和索引均实际存在，无需为数据库约束补迁移。

## 4. 遗留问题

### 阻断问题

无。

### 一般问题

1. **容器用户**：backend/frontend 以默认 root 运行。容器未启用 privileged、host network 或 docker.sock，风险可控，但生产前建议非 root 用户运行。
2. **无认证/RBAC**：当前 API 和 Swagger 无鉴权，仅适合本机/内网；公网部署前必须补齐。
3. **测试库与开发库同实例**：数据库名隔离，但共享同一个 PostgreSQL 实例和凭据；如需更强隔离，可给测试库独立实例/角色。
4. **项目不是 git 仓库**：无法用 `git check-ignore` 实测 `.env` 跟踪状态；`.gitignore` 规则已存在，建议初始化 git 后复核。
5. **非空 UI 使用测试库临时后端验证**：未向开发库写入样本，符合数据保护要求；正式数据集接入后需再做端到端回归。

### 后续优化项

1. Element Plus 全量引入导致 vendor chunk 约 1.07 MB，后续按需引入/拆包。
2. 增加认证、RBAC、审计和速率限制。
3. 增加结构化日志、Prometheus 指标和 OpenTelemetry 追踪。
4. 将测试库创建/清理纳入 CI 脚本，避免手工建库。
5. 增加浏览器兼容性矩阵测试。

## 5. 最终结论

第一阶段基础设施达到后续功能开发的基础要求，差异验收 **PASS**：

* 数据库测试已从 SQLite 切换到独立 PostgreSQL 16 测试库，23 个测试全部通过；
* UUID、JSONB、timestamptz、唯一约束、severity/label CHECK、索引、可空字段、
  事务、并发写入均在 PostgreSQL 上实际验证；
* Alembic 迁移在独立 PG 数据库上实际执行并检查约束/索引；
* API 分页、筛选、详情、统计在 PostgreSQL 数据上正确，空库返回 0，DB 故障返回 503；
* 前端真实调用 API，空库、非空测试库、API 错误三种状态均验证，无硬编码假数据；
* Docker 卷持久化、容器重启后的数据保留、后端连接恢复已验证，且未删除开发库或数据卷；
* 未发现阻断性问题。上述遗留项均为非阻断加固/优化项。

**后续开发前置条件**：在接入真实数据集和公网部署前，补齐认证/RBAC、非 root 容器、
独立测试库生命周期管理和正式数据集接入后的端到端回归。
