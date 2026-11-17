# DSH 数据基础修复验收报告

**日期**：2026-11-16
**范围**：原生标识符、Suricata 网络行为持久化、统一事件查询、Coraza 字段映射、原始数据追溯
**边界**：未开发 LLM/Agent、未做实时 PCAP 捕获、未设计 Packet ID、未改三引擎检测规则。

---

## 1. 实施前检查结果

逐项复核《DSH 智能研判前数据基础审计报告》后，确认四类问题仍然存在：

| 问题 | 实际检查结果 |
|---|---|
| 标识符混用 | `security_events.flow_id` 同时存 Suricata Flow ID、Zeek UID、Coraza transaction ID；`models/security_event.py:67`、`adapters.py` |
| Suricata 行为未入库 | 生产 `gateway/event_collector/config.json:13` `ingest_flow=false`；离线 `parse_suricata` 只处理 alert |
| 查询不完整 | `backend/api/v1/endpoints/events.py` 仅有 label/event_type/source/src_ip/time/severity；dst/protocol/native IDs 无参数；未知参数会被 FastAPI 忽略 |
| Coraza 映射 | `build_coraza_event` 不映射 `host_ip/host_port`；`dst_ip/dst_port` 为 None；实时路径用 audit `response.status`（阻断时为 0） |
| 追溯 | 离线事件 `raw_ref` 为空；没有证据可用性查询接口 |

已有且复用：事件模型、适配器、实时 builder、collector、事件 API、Alembic、PostgreSQL、现有索引/分页。

---

## 2. 任务一：原生标识符拆分

### 修改

新增迁移 `0005_native_identifiers`：

- `security_events.suricata_flow_id`
- `security_events.zeek_uid`
- `security_events.coraza_transaction_id`
- 三个字段各自索引。

历史兼容：

- `flow_id` 保留，供旧客户端/历史行使用；
- 迁移按 `source` 回填：
  - `source='suricata'` → `suricata_flow_id=flow_id`；
  - `source='zeek'` → `zeek_uid=flow_id`；
  - `source='coraza'` → `coraza_transaction_id=flow_id`；
- 历史行原来 `flow_id` 为空时无法回填，保持为空，不猜测。

新事件：

- Suricata：`flow_id` 与 `suricata_flow_id` 同时写；
- Zeek：只写 `zeek_uid`，`flow_id=None`；
- Coraza：只写 `coraza_transaction_id`，`flow_id=None`；
- 不建立跨引擎映射。

### 验证

实验库 `llm_firewall_phase3`：

```text
source     total  suricata_flow  zeek_uid  coraza_tx  legacy_flow
suricata      79             79         0          0           79
zeek          65              0        64          0            0
```

- Suricata 79 条全部有 `suricata_flow_id`；
- Zeek 64 条 telemetry 全部有 `zeek_uid`，`flow_id` 0 条；1 条 behavior_anomaly 没有单个 UID（由窗口聚合产生，UID 保留在证据 details 中）；
- 新 Coraza 任务实际事件：`flow_id=null`、`coraza_transaction_id=HramiyJTlgkveSyd`；
- `GET /events?zeek_uid=CiFtHM1rinnxamIerb` 返回 2 条；
- `GET /events?suricata_flow_id=71302486110467` 返回 2 条；
- `GET /events?coraza_transaction_id=...` 返回 1 条。

证据：
[native-ids-phase3.txt](../evidence/datafix/native-ids-phase3.txt)。

---

## 3. 任务二：Suricata 网络行为持久化

### 修改

- 新增 `build_suricata_telemetry_event`（`backend/detection/adapters.py`），只处理
  `flow/dns/http/tls`；`fileinfo/stats` 仍只保留原始 EVE。
- 离线 `parse_suricata` 现在也产出这四类事件；alert 仍单独处理，`alert_count` 不变。
- 实时 `backend/realtime/records.py:suricata_event` 复用同一 builder。
- 生产采集配置 `gateway/event_collector/config.json` 改为 `ingest_flow: true`；
  实验配置原本已是 true。
- 结构化字段：
  - Flow：`flow_state/reason/start/end/age/alerted`、包/字节统计、TCP 状态/标志；
  - DNS：`dns_type/id/query/qtype/rcode/answers/tx_id`；
  - HTTP：`method/host/uri/status/user_agent/content_type/protocol/length/tx_id`；
  - TLS：`sni/version/subject/issuer/fingerprint/serial/notbefore/notafter/ja3/ja3s`；
  - 完整原生记录仍在 `raw_data.record`。
- 这些事件 `label=unknown`、`severity=0`、`action=observe`、`confidence=0.05`、
  `decision_route=record`，不会被当作告警。

### 验证

离线 `phase2_mixed` 的 EVE：

```text
total events=744, alerts=14
network_flow=410, http_request=200, dns_query=120, ids_alert=14
fileinfo/stats 未入库
parse_errors=0
```

Compose 任务 `555c8811-6d7d-4e90-88a2-ec22141cc68c`：

```text
status=succeeded, parsed_event_count=744, alert_count=14
sample flow: suricata_flow_id=562953252175748, flow_state=established
sample DNS: query=cdn-sync.example.net, qtype=A, answers present
sample alert: raw_ref=raw/suricata/.../eve.json#L657, pcap_cnt=1998
```

实时 lab 验收后：

```text
suricata network_flow=49, http_request=12, dns_query=1, tls_session=1, ids_alert=16
```

证据：[suricata-behavior.txt](../evidence/datafix/suricata-behavior.txt)。

---

## 4. 任务三：统一事件查询

### 修改

`GET /api/v1/events` 增加：

- `src_port`、`dst_ip`、`dst_port`、`protocol`；
- `suricata_flow_id`、`zeek_uid`、`coraza_transaction_id`；
- `flow_id`（legacy）、`collector`、`decision_route`、`analysis_status`、`attack_type`；
- 原有时间/source/event_type/src_ip/severity/label/task 分页保留。

严格参数校验：

- 未声明参数不再静默忽略；
- 返回 422 `unsupported_query_parameter`。

索引（迁移 0005）：

- `src_port`、`dst_ip`、`dst_ip+event_time`、`dst_port`、`protocol`；
- 三个原生 ID 字段各自索引；`flow_id` 原索引保留。

### 验证

Compose API 实际：

```text
dst_ip=198.51.100.66 -> 200
src_port=51960 -> 8
dst_port=8080 -> 351
protocol=tcp -> 2300
zeek_uid=CiFtHM1rinnxamIerb -> 2
suricata_flow_id=71302486110467 -> 2
unknown parameter -> HTTP 422, code=unsupported_query_parameter
```

单元测试覆盖 dst/src port、protocol、三个原生 ID、组合条件、未知参数。

证据：[query-api.json](../evidence/datafix/query-api.json)。

---

## 5. 任务四：Coraza 字段映射

### 修改

`build_coraza_event`：

- `transaction.host_ip` → `dst_ip`；`host_port` → `dst_port`（0 视为未知，写 NULL）；
- `client_ip` 默认仍是直接 peer；
- 新增 `resolve_coraza_client_ip`：
  - 只有 peer 命中 `CORAZA_TRUSTED_PROXIES` 才读取 `X-Forwarded-For`；
  - 未配置可信代理时保留直接 peer，不信任转发头；
  - 记录 `client_ip_source`、`forwarded_for`。
- HTTP 状态：
  - 优先 `transaction.response.status`；
  - 仅当它为 0 时，离线任务才用请求级 HTTP 状态兜底；
  - 实时路径无状态则 `http_status=null`、`http_status_known=false`，不伪造 403。
- 新增结构化字段：`request_headers`、`request_args`、`request_body_length`、
  `response_headers`、`response_body_length`、`response_status`、`host`；
  完整 body/headers 仍在 `raw_data.record`。
- `coraza_transaction_id` 独立；`flow_id` 新事件为 null。
- 未修改 Coraza/CRS 规则和拦截机制。

### 验证

新 Compose SQLi 任务 `81f1f64a-...`：

```text
flow_id=null
coraza_transaction_id=HramiyJTlgkveSyd
http_status=403, http_status_known=true
host=coraza:8080
client_ip_source=direct_peer
dst_ip=null, dst_port=null  (审计 host_ip/host_port 在该环境为空)
```

- 当前 Docker 测试拓扑的 `client_ip=172.22.0.7` 是直接 peer；未配置可信代理，所以没有伪造成终端 IP。
- `host_ip/host_port` 非空的映射由单元测试覆盖（`203.0.113.10:8080`）；
- 可信代理 `172.22.0.0/16` + `X-Forwarded-For` 的单元测试解析为 `198.51.100.9`；
- audit status=0 且无外部状态时，事件为 `http_status=null`，不伪造；
- Coraza 原有 403 拦截能力未改动（phase1 17/17、phase4 证据仍有效）。

证据：[coraza-fields.txt](../evidence/datafix/coraza-fields.txt)。

---

## 6. 数据追溯修复

- 离线事件写入时设置 `raw_ref = raw_output_path/raw_file#L(index+1)`；
  例如 `raw/suricata/.../eve.json#L657`。
- 新增 `GET /api/v1/events/{event_id}/evidence`：
  - 有 `raw_ref` 时读取对应文件行；
  - 无 `raw_ref` 时用 `detection_task_id → raw_output_path → raw_file`；
  - 路径必须位于 `DATA_ROOT` 或 `/var/log`；
  - 文件不存在/行不存在/路径不允许时返回 `available=false` 和明确 reason；
  - 不返回虚假内容。
- 未新增证据存储系统，未把 PCAP 包写入数据库。

验证：

- 实际 Suricata 事件 evidence 返回 `available=true`，内容为 EVE 原始行
  （[evidence.json](../evidence/datafix/evidence.json)）；
- 删除 raw 文件后，单元测试返回 `available=false`、`raw file not found`；
- 历史事件无 `raw_ref` 且无 task 时返回不可用。

---

## 7. 数据库迁移与兼容

- 迁移：`0005_native_identifiers`，当前 Compose/lab 均为 head。
- 历史行只按 source 回填对应原生 ID，`flow_id` 保留；
- 原 `flow_id` 为空的历史行，原生 ID 仍为空，不猜测；
- 旧 API 返回 `flow_id` 字段仍存在；新查询用原生字段；
- 旧事件没有置信度/分流字段的保持原值，不伪造。

---

## 8. 测试与回归

### 后端测试

```bash
TEST_DATABASE_URL=.../llm_firewall_test pytest backend/tests -q
```

结果：**64 passed**（证据 [backend-tests.txt](../evidence/datafix/backend-tests.txt)）。

新增覆盖：

- Suricata telemetry 结构字段；
- `suricata_flow_id/zeek_uid/coraza_transaction_id`；
- Coraza host 映射、可信代理、状态 unknown、transaction ID；
- 查询参数（dst/src port、protocol、原生 ID、未知参数 422）；
- evidence 可用/文件缺失。

### 完整 lab 回归

```text
16 PASS + 1 NOTE, 0 FAIL
数据库迁移到 0005
AF_PACKET IPS / 双向转发 / PASS / DROP
Zeek 实时日志 / 动态阻断 / TTL
DB 故障 spool / Zeek 故障 / Suricata fail-closed
离线 PCAP / Coraza 适配器回归
```

证据：[acceptance-summary.txt](../evidence/datafix/acceptance-summary.txt)。

### 前端

`vue-tsc --noEmit && vite build` 成功（`frontend-build.txt`）。

### 未受影响

- Suricata alert/原生 DROP 与置信度分流未改；
- Zeek 行为检测/策略执行未改；
- Coraza CRS 检测/拦截未改；
- 低置信度 `analysis_requests` 链路未改；
- 原有离线 PCAP 处理和事件 API 兼容。

---

## 9. 未解决问题/边界

1. **Packet ID/PCAP 捕获**：按要求未实现；仍无包级索引，不能从事件定位单包。
2. **Coraza 实际目标地址**：当前 Docker/Caddy 审计的 `host_ip/host_port` 为空，
   实际数据中 `dst_ip/dst_port` 仍为 null；代码已支持非空映射，但本环境没有
   可验证的真实目标 IP。未把 Host header 当 IP。
3. **实时 Coraza 状态**：审计 response.status=0 时记录 unknown；没有伪造 403。
4. **历史数据**：原 `flow_id` 为空的行无法回填原生 ID；旧事件可能缺
   raw_ref/action/verdict，迁移不猜测。
5. **生产 Suricata 行为量**：`ingest_flow=true` 已启用；未做长期容量/轮转测试。
6. **跨引擎关联**：未实现；三个原生 ID 不互相映射。
7. **原始文件保留策略**：未开发；evidence 只在文件存在时可用。
8. **Zeek Notice**：仍未启用；行为事件不是 Notice。
9. **证据接口安全**：限制在 DATA_ROOT 与 /var/log；未提供完整包内容。

---

## 10. 修改文件清单

**数据库/模型/Schema**

- `backend/migrations/versions/0005_native_identifiers.py`
- `backend/models/security_event.py`
- `backend/schemas/event.py`
- `backend/schemas/__init__.py`

**适配器/实时/检测**

- `backend/detection/adapters.py`
- `backend/detection/service.py`
- `backend/realtime/records.py`
- `backend/api/v1/endpoints/events.py`
- `backend/core/config.py`

**配置**

- `gateway/event_collector/config.json`
- `.env.example`
- `docker-compose.yml`

**测试**

- `backend/tests/test_detection.py`
- `backend/tests/test_realtime.py`
- `backend/tests/test_events.py`

**文档/实验**

- `gateway/lab/run-acceptance.sh`（迁移版本 0005）
- `README.md`、`backend/tests/README.md`、`gateway/README.md`
- 本报告与 `docs/evidence/datafix/`

---

## 11. 最终判定

| 验收项 | 结果 |
|---|---|
| 原生标识符独立、历史兼容 | **PASS** |
| Suricata Alert/Flow/DNS/HTTP/TLS 入库、可查询 | **PASS** |
| 查询维度/严格参数校验/索引 | **PASS** |
| Coraza 地址/状态/事务 ID/请求响应字段 | **PASS（目标 IP 受当前环境数据限制）** |
| 数据追溯/证据不可用反馈 | **PASS** |
| 后端 64 测试 | **PASS** |
| 完整 lab 回归 16 项 | **PASS** |
| 前端构建 | **PASS** |
| 未影响检测/阻断/分流 | **PASS** |
