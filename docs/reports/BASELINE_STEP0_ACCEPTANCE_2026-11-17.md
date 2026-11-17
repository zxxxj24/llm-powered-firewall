# Step 0 基线验收报告

**日期**：2026-11-17 18:44–18:56（Asia/Shanghai）
**范围**：只读基线收口，不修改代码、不开发新功能
**执行环境**：Windows 宿主 + WSL2 Ubuntu（root）+ Docker Desktop
**结论**：**7 项中 4 项完全一致（#2/#3/#4/#7），2 项有条件一致（#5/#6），1 项不成立（#1 Git）。**

---

## 1. 结论总览

| # | 检查项 | 声明值 | 实测值 | 结论 |
|---|---|---|---|---|
| 1 | Git 工作区 / commit | 存在仓库与基线 commit | **不存在 Git 仓库** | ❌ 不成立 |
| 2 | Docker Compose / 容器 | 运行中 | 7 容器全部 Up，5 healthy | ✅ 一致 |
| 3 | 数据库迁移版本 | 0005 | `0005_native_identifiers` | ✅ 一致 |
| 4 | 后端测试 | 64 passed | **64 passed**（6.95s） | ✅ 一致 |
| 5 | Lab 验收 | 16 PASS + 1 NOTE, 0 FAIL | **16 PASS + 1 NOTE, 0 FAIL**（条件性复现） | ⚠️ 有前提 |
| 6 | SRS / AGENTS / PLAN 与代码 | 一致 | 主体一致，5 处文档偏差 | ⚠️ 局部偏差 |
| 7 | 基线报告 | — | 本文件 | ✅ |

**一句话状态**：功能层面的基线是真实可信的（迁移、测试、Lab 全部实测通过）；**工程层面的基线是缺失的**——没有 Git，且 Lab 与 Compose 存在端口争用，导致"16 PASS"不是无条件成立的。

---

## 2. 逐项核查详情

### 2.1 Git 工作区与当前 commit —— ❌ 不成立

实测：

```
Test-Path .git            → False
git rev-parse --short HEAD → fatal: not a git repository
git status --porcelain     → fatal: not a git repository
```

- 工作目录 `D:\Code_WorkSpace\llm-powered-firewall` 中**没有 `.git` 目录**，向上级目录也没有。
- 仅存在 `.gitignore`（431 B），说明项目**曾计划纳入 Git，但从未初始化或 `.git` 已被删除**。
- 全盘查找无 `.bundle` / `.zip` / `.tar` 备份，无可恢复的提交历史。

**影响（这是本步最重要的发现）**：

1. 无法给出当前 commit、分支、工作区脏/净状态；
2. 后续 Step 1 的任何改动**无法用 `git diff` 证明"只改了这些"**，"code/tests win" 的可追溯前提不成立；
3. 一旦出现回归，无法回滚到基线。

### 2.2 Docker Compose、容器与 Lab 运行状态 —— ✅ 一致

| 项目 | 实测 |
|---|---|
| Docker Engine | 29.4.3 |
| Docker Compose | v5.1.3 |
| Compose 文件校验 | `docker compose config --quiet` → exit 0 |
| 项目名 | `llm-intelligent-firewall` |

容器状态（全部 `Up`）：

```
llm-firewall-backend    Up (healthy)
llm-firewall-db         Up (healthy)
llm-firewall-suricata   Up (healthy)
llm-firewall-zeek       Up (healthy)
llm-firewall-frontend   Up (healthy)
llm-firewall-coraza     Up            (无 healthcheck)
llm-firewall-echo       Up            (无 healthcheck)
```

健康端点：

```
GET http://127.0.0.1:8000/api/v1/health → 200
{"status":"ok","version":"0.3.0","environment":"production"}
GET http://127.0.0.1:8080/                → 200
```

Lab 前置条件（WSL2）：

| 项目 | 实测 |
|---|---|
| Suricata | 7.0.17 RELEASE（AF_PACKET / NFQ / PCRE_JIT 等特性齐全） |
| Zeek | `/opt/zeek/bin/zeek`（不在 PATH，脚本用绝对路径，无影响） |
| PostgreSQL | 16.15，`/var/run/postgresql:5432` 可连接 |
| Lab venv | `/opt/phase3-venv`，Python 3.12.3 / pytest 8.3.4 / alembic 1.14.0 |
| 工具链 | ip / tc / suricatasc / psql / curl / tcpdump / openssl 齐全 |
| Lab netns | 检查前为空（lab 未启动） |

> 说明：初始会话的沙箱模式下 WSL 返回 `Wsl/E_ACCESS_DENIED`、Docker named pipe 返回 permission denied；放开访问后二者均正常。这是**宿主沙箱限制，不是项目缺陷**，但会影响到"照着 AGENTS.md 命令直接跑"的可复现性。

### 2.3 数据库迁移版本 —— ✅ 0005

两条独立路径交叉验证：

**A. Compose 真实库**（`localhost:5433/llm_firewall`，PostgreSQL 16.16）：

```
alembic_version = [('0005_native_identifiers',)]
表：alembic_version, analysis_requests, detection_tasks,
    policies, policy_enforcements, security_events
```

**B. 独立 scratch 库**（本地 PG 18.6，从零 `alembic upgrade head`）：5 个 revision 全部顺序应用成功，无报错：

```
0001_security_events → 0002_detection_tasks → 0003_realtime_gateway
→ 0004_confidence_routing → 0005_native_identifiers
alembic_version = 0005_native_identifiers
alembic heads   = 0005_native_identifiers (head)   # 单头，无分叉
```

`security_events` 已含 `suricata_flow_id` / `zeek_uid` / `coraza_transaction_id` 与对应索引，`flow_id` 保留为 legacy 列——与迁移注释和 SRS FR-005 一致。

**真实库数据快照**（只读）：

| 表 | 行数 |
|---|---|
| security_events | 2841（suricata 772 / zeek 2014 / coraza 55） |
| policies | 0 |
| policy_enforcements | 0 |
| analysis_requests | 15（**全部 queued**） |

### 2.4 后端测试 —— ✅ 64 passed

```
$env:TEST_DATABASE_URL="postgresql+psycopg://firewall:***@localhost:5432/llm_firewall_test"
python -m pytest backend/tests
→ 64 passed, 1 warning in 6.95s
```

- 使用**隔离测试库** `llm_firewall_test`，满足 `conftest.py` 的 `_test` 后缀与库名白名单校验；
- 测试对 PG 执行 `drop_all/create_all`，未触碰 Compose 的 `llm_firewall` 库；
- 环境差异：本次用 `.venv` 的 Python 3.10.11 + pytest 8.3.4 + PostgreSQL 18.6；项目历史证据用的是 Python 3.12 + PG 16。**版本不完全一致，但 64 个用例全绿**。

**一个容易误判的坑**：`backend/pytest.ini` 里 `addopts = -q`，若命令行再加 `-q` 会变成 `-qq`，**pytest 会抑制 "64 passed" 总结行**。历史证据文件里只有一行点号、没有计数，正是这个原因——不是测试没跑完。

### 2.5 Lab 验收 —— ⚠️ 16 PASS + 1 NOTE 可复现，但有前提

**第一次运行（Compose 全栈在线）：15 PASS + 1 FAIL + 1 NOTE**

```
FAIL | 策略 API / 白名单 / 撤销 | 见 11-api-policy.txt
11-api-policy.txt → {"result": "FAIL", "whitelist_http": 201}
```

根因定位（不是策略中心逻辑错）：

```
/var/log/phase3-lab/api.log:
  ERROR: [Errno 98] error while attempting to bind on address ('127.0.0.1', 8000):
         address already in use
```

Windows 上 Compose 的 `llm-firewall-backend` 发布了 `8000:8000`，该端口被转发进 WSL；Lab 的 `start-control.sh` 也要绑 `127.0.0.1:8000`，于是 **Lab 后端根本没起来**，`127.0.0.1:8000` 上应答的是 Compose 后端（`environment=production`、无 `POLICY_WHITELIST`），所以封禁 `10.10.1.1` 没有被拒 → 201。

**第二次运行（临时停掉 Compose backend，使其让出 8000）：16 PASS + 1 NOTE, 0 FAIL**

```
PASS | 数据库迁移到 0005
PASS | Suricata AF_PACKET IPS 双接口配对
PASS | 双向流量经过网关               LAN->WAN=200, WAN->LAN=200
PASS | Suricata PASS 正常转发         normal=200, pass_rule=200
PASS | Suricata DROP 真实丢弃         client fail, target log hits=0
PASS | Suricata 双向检测事件          双向均有 SQLi 告警
PASS | Zeek 实时 conn/dns/ssl/http    四个日志均有内容
PASS | 实时事件进入 PostgreSQL
PASS | Zeek 异常事件触发动态阻断      dataset 命中，阻断后 curl 失败
PASS | 策略 TTL 自动过期              dataset 移除，流量恢复
PASS | 策略 API / 白名单 / 撤销       whitelist_http=409
PASS | 数据库故障不影响转发并补写
PASS | Zeek 退出不影响 Suricata 转发
PASS | Suricata 退出为 fail-closed
PASS | 原有离线 PCAP 检测
PASS | Coraza 适配器回归              pytest 1 passed
NOTE | 证据目录
```

**关键运行证据（`11-api-policy.txt`）**：

```json
{"created_state": "pending", "active_state": "active",
 "blocked_curl": "FAIL", "final_state": "revoked", "restored_curl": "200"}
```

策略创建后状态是 `pending`，却直接变成了 `active`——这是"**执行器消费 pending**"缺陷的**运行时实证**，不只是代码阅读结论。

其余动态阻断证据（`09-dynamic-block.txt`）完整：dataset lookup 命中 + `policy_enforcements` 为 `applied`/`verified: true` + 目标端日志无攻击记录 + TTL/撤销后恢复。

### 2.6 文档与实际代码一致性 —— ⚠️ 主体一致，5 处偏差

**核对为真的声明**：

| 声明 | 代码/实测证据 |
|---|---|
| 置信度阈值 0.90 / 0.50 | `backend/policy/confidence.py:17-18` |
| 10 条规则，5 drop / 5 alert，SID 9000101–9000110 | `configs/suricata/local.rules`（实测计数） |
| Suricata 7.0.11 Compose / 7.0.17 lab | `engines/suricata/Dockerfile` + WSL `suricata -V` |
| Zeek 6.0.4，未启用 Notice Framework | `engines/zeek/Dockerfile`；`realtime.zeek` 无 `Notice` 引用 |
| Coraza 4.25.2 CRS | `docker-compose.yml:132` |
| 执行器直接消费 `pending` | `service.py:321-330` + `executor.py:259-261` |
| 策略状态 CHECK 不含 proposed/validated/approved | `models/policy.py:66-70`（Step 1 需迁移 0006） |
| 无 `event_confidence` / `llm_confidence` | 代码 0 处引用；两库表结构均无此列 |
| LLM 默认关闭、无模型调用 | `config.py:65 llm_enabled=False`；worker 直接返回 `disabled` |
| 前端无 LLM 研判页 | `frontend/src/views/` 仅 Dashboard/Engines/Events/Policies/Tasks/404 |
| 未知查询参数严格拒绝 | `events.py:79-83` → `unsupported_query_parameter` |
| 原生 ID 可查询 | `events.py:41-43` |

**偏差清单**：

| # | 偏差 | 严重度 | 证据 |
|---|---|---|---|
| a | `docs/evidence/phase4/acceptance-summary.txt` 首行写"迁移到 **0004**"，与 phase3/datafix（0005）矛盾；时间戳更旧（19:22 vs 21:50），属**过期副本** | 低 | 文件首行 |
| b | 三份 summary 的 NOTE 行都指向 `/mnt/d/.../phase3`，datafix 副本未改路径 | 低 | 三文件第 17 行 |
| c | `docs/evidence/phase4/backend-tests.txt` 只有 **58 个点**（≠64），无计数说明，易被误读为当前结果 | 中 | 点数统计 |
| d | SRS 第 438 行写 "lab 16 PASS"，漏了 "+ 1 NOTE" | 低 | `SRS-LLMFW-001.md:438` |
| e | AGENTS.md / SRS 均未记录"Lab 与 Compose 争用 8000 端口"这一前置条件 | 中 | §2.5 |

**另发现一个验收脚本自身的弱点**：`run-acceptance.sh:212` 对 Zeek 检查使用 `record PARTIAL`，而 `PARTIAL` 不在 `PASS/FAIL/NOTE` 词表内。若该项退化，汇总会变成 "15 PASS + 1 PARTIAL + 1 NOTE"，**仍然 0 FAIL**，存在"静默降级"空间。

---

## 3. 缺陷与偏差清单（按严重度）

| ID | 缺陷 | 级别 | 证据 | 建议归属 |
|---|---|---|---|---|
| D1 | **无 Git 仓库**，无基线 commit，不可回滚/不可审计 | **阻断** | `git status` fatal | Step 0 收口 |
| D2 | Lab 与 Compose 争用 8000，导致 Lab 验收假失败 | 高 | `api.log` Errno 98 | Step 0/1 |
| D3 | 执行器消费 `pending` 策略，违反状态机 | 高 | 代码 + `created_state:"pending"→active` | Step 1 |
| D4 | `event_confidence` / `llm_confidence` 未拆分落库 | 中 | 表结构 + 0 处代码引用 | Step 1 |
| D5 | Compose `.env` 未设 `POLICY_WHITELIST`，空白名单 = 不保护任何地址 | 中 | `service.py:29-53`；`.env` 无该项 | Step 1 |
| D6 | `record PARTIAL` 逃逸 PASS/FAIL 统计 | 中 | `run-acceptance.sh:212` | Step 1 |
| D7 | `analysis_requests` 15 条长期 queued，无消费者（LLM 关闭） | 中 | 真实库 15/15 queued | Step 1 |
| D8 | 文档/证据过期或漏写（§2.6 a–e） | 低 | 同上 | Step 1 |
| D9 | 仓库根目录残留垃圾文件 `signature'`、`signature_id'`（内容为 `-- / (1 row)`，psql 命令引号错误产物） | 低 | 文件存在，2026-11-16 19:15 | Step 0 收口 |

---

## 4. Step 1 的明确输入

1. **先建 Git 基线**：`git init` + 首次提交 + 打 tag（如 `baseline-0005`），否则 Step 1 的改动无法证明边界。**这是 D1，应最先处理。**
2. **迁移 0006**：`policies.state` 增加 `proposed/validated/approved`；`pending_policies()` → `approved_policies()`；`mark_applied` 走 `approved → active`。
3. **置信度拆分**：新增 `security_events.event_confidence`（保留 `confidence` 作 legacy）、`analysis_requests.llm_confidence`。
4. **LLM verdict 入口**：`POST /internal/llm/verdicts`，只接受 `source=llm`，不信任 `recommended_action`，不直接调 executor。
5. **修 Lab 端口冲突**：Lab 改用 8001，或在验收前停 Compose backend，并在 AGENTS.md 写明前置条件。
6. **清理**：删除 `signature'` / `signature_id'`；`.env` 补 `POLICY_WHITELIST`；`record PARTIAL` 改为 `FAIL` 或纳入词表。

---

## 5. 本次核查对环境做的操作（如实记录）

本步以只读为原则，但"验证"本身需要少量环境操作，均已恢复：

| 操作 | 目的 | 现状 |
|---|---|---|
| 在本地 PostgreSQL 18.6 创建角色 `firewall` 与库 `llm_firewall_test` | 跑 64 个测试 | **保留**（仓库测试流程需要；Compose 库未受影响） |
| 创建临时库 `llm_firewall_migcheck` 并 `alembic upgrade head` | 验证迁移链 | **已删除** |
| 临时 `docker compose stop backend`（约 8 分钟） | 复跑 Lab 验收，排除端口冲突 | **已恢复，healthy** |
| 运行 `run-acceptance.sh` 两次 | 核实 16 PASS + 1 NOTE | **已 `lab.sh down`**，netns 归零 |
| 重写 `docs/evidence/phase3/*` | 验收自然产物 | 已更新为本次真实结果；旧证据备份在 `.tmp/evidence_phase3_backup_20261117/`，冲突现场备份在 `.tmp/lab-run-with-compose-conflict/` |

**未修改**：任何 `backend/`、`gateway/`、`frontend/`、`configs/`、`docker-compose.yml`、`migrations/` 源文件。

---

## 6. 附录：关键命令

```powershell
# Git
git status; git rev-parse HEAD

# Docker
docker compose config --quiet
docker compose ps
Invoke-WebRequest http://127.0.0.1:8000/api/v1/health

# 迁移（真实库，只读）
#   select version_num from alembic_version  → 0005_native_identifiers

# 测试
$env:TEST_DATABASE_URL="postgresql+psycopg://firewall:***@localhost:5432/llm_firewall_test"
python -m pytest backend/tests

# Lab
wsl -u root -- bash gateway/lab/run-acceptance.sh
wsl -u root -- bash gateway/lab/lab.sh down
```

**证据文件**：`docs/evidence/phase3/summary.txt`（17 行，16 PASS + 1 NOTE）

---

## 7. 后续收口（本报告之后的处理）

本报告记录的是 2026-11-17 18:44–18:56 检查时的状态。随后的收口提交：

| 缺陷 | 处理 | 提交 |
|---|---|---|
| D1 无 Git 仓库 | 初始化仓库；基线提交 + tag `baseline-0005` | `d6d54af` |
| D2 8000 端口争用 | Lab 控制面改用 `LAB_API_PORT`（默认 8100）；端口被占时 `start-control.sh` 以 exit 3 拒绝启动；在 **Compose 全栈在线** 条件下复跑，16 PASS + 1 NOTE、0 FAIL | `e5b698c` |
| D9 垃圾文件 | 删除 `signature'` 与 ` signature_id'`（后者文件名带前导空格） | `e5b698c` |
| D8 文档偏差 | `docs/evidence/README.md` 索引；phase4/datafix README 标注为历史快照；SRS 补 "+ 1 NOTE"；AGENTS 记录端口与 pytest 陷阱 | 见 `git log` |

**仍未处理，留给 Step 1**：

- D3 执行器消费 `pending`（状态机与迁移 0006）
- D4 `event_confidence` / `llm_confidence` 拆分落库
- D5 Compose `.env` 的 `POLICY_WHITELIST` 为空（空白名单 = 不保护任何地址）
- D6 `record PARTIAL` 逃逸 PASS/FAIL 统计
- D7 `analysis_requests` 队列无消费者
