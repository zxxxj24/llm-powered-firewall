# 后端测试说明

## 前提

数据库测试只能在 **PostgreSQL 16** 上运行，且只能连接名称以 `_test` 结尾的独立测试库。
`conftest.py` 会拒绝以下情况：

* 未设置 `TEST_DATABASE_URL`；
* 驱动不是 PostgreSQL；
* 数据库名不以 `_test` 结尾；
* 连接到 `llm_firewall` / `postgres`。

它不会读取或修改开发库 `llm_firewall`。

## 创建测试库

在仓库根目录执行（不会删除或清空开发库）：

```bash
docker compose exec -T db psql -U firewall -d postgres \
  -c "CREATE DATABASE llm_firewall_test OWNER firewall;"
```

如果已存在会报 `already exists`，可以忽略。

## 设置连接串

PowerShell：

```powershell
$env:TEST_DATABASE_URL = "postgresql+psycopg://firewall:<password>@localhost:5433/llm_firewall_test"
```

密码应与 `.env` 中的 `POSTGRES_PASSWORD` 一致。测试库与开发库在同一 PostgreSQL 实例中，
但数据库名不同，数据完全隔离。

## 执行

```powershell
.\.venv\Scripts\python.exe -m pytest backend\tests -v
```

每个测试开始前会重建测试库中的 `security_events` / `detection_tasks` /
`policies` / `policy_enforcements` 表（`drop_all` + `create_all`）；这是测试库上的
故意行为，不会影响开发库。当前共 **64** 个测试。

第一阶段覆盖（`test_postgres_specific.py`）：

* UUID / JSONB / timestamptz 实际类型；
* CHECK 约束（severity、label）；
* 唯一索引与全部索引；
* 可空字段；
* 事务提交/回滚；
* 8 线程并发写入。

第二阶段覆盖（`test_detection.py`）：

* 真实 Suricata EVE / Zeek conn+dns+ssl+http / Coraza audit 日志夹具解析；
* 任务创建、列表、详情、原始日志分页和路径穿越拒绝；
* 引擎执行失败写入 failed/error_message；
* 解析失败记录 parse_errors；
* 任务 ID 隔离，事件 ID 不冲突。

第三阶段覆盖：

* `test_realtime.py`：实时事件 ID 幂等、Suricata action/verdict、Zeek 方向、
  Coraza 实时记录、spool 序列化/恢复；
* `test_policy.py`：策略创建/列表/撤销、白名单拒绝、未实现的端口范围拒绝、
  TTL 边界；
* 新 `collector/ingest_time/ingress_interface/traffic_direction/action/verdict/
  flow_id/raw_ref/policy_id` 字段的模型与 API。

真实引擎执行验收（Suricata/Zeek/Coraza 容器 + PCAP/HTTP）通过 Compose 和
`docs/development/PHASE_02_DEVELOPMENT_REPORT.md` 中的命令完成；pytest 不替代真实引擎
验收。第三步的在线数据面验收见 `docs/development/PHASE_03_DEVELOPMENT_REPORT.md`
和 `docs/evidence/phase3/`。

## 迁移验证（单独隔离库）

```powershell
docker compose exec -T db psql -U firewall -d postgres \
  -c "CREATE DATABASE llm_firewall_migration_test OWNER firewall;"

$env:DATABASE_URL = "postgresql+psycopg://firewall:<password>@localhost:5433/llm_firewall_migration_test"
.\.venv\Scripts\alembic.exe -c backend\alembic.ini upgrade head
```

迁移验证不要指向 `llm_firewall`，也不要在开发库执行 `downgrade`。

## 辅助脚本

`scripts/verify.ps1` 会从 `.env` 推导 `TEST_DATABASE_URL`（若未设置），运行上述测试，
再执行前端构建。它不会执行 `docker compose down -v`，也不会删除数据卷。
