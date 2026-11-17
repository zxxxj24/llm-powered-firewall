# DSH 智能研判前数据基础审计报告

**审计日期**：2026-11-16
**审计对象**：当前仓库实际代码、配置、PostgreSQL 表结构、实际运行数据、现有离线 PCAP
**审计方式**：只读检查；本报告不开发 LLM/Agent，不修改任何现有代码或配置。
**结论先行**：三个引擎的原生数据都能进入统一事件表，`raw_data` 能保留大部分原生记录，事件 ID 唯一且幂等；但**Packet ID 不存在、跨引擎标识被塞进同一个 `flow_id`、生产配置不落 Suricata 网络行为日志、Coraza 缺少目的地址/端口、API 查询能力不足、原始文件没有保留策略**。这些是进入 LLM 研判前必须先补齐的数据基础。

> **修复后记（2026-11-16）**：上述问题中的原生标识符、Suricata
> flow/dns/http/tls 入库、查询参数/索引、Coraza 字段映射和离线 raw_ref
> 已在 [DATA_FOUNDATION_FIX_REPORT.md](DATA_FOUNDATION_FIX_REPORT.md) 中处理；
> 本报告保留修复前审计结论，未修复项以修复报告为准。

---

## 1. 当前数据架构

```text
Suricata EVE JSON ─┐
Zeek JSON 日志    ─┼─> collector/离线任务 ─> 适配器/标准化 ─> SecurityEvent ─> PostgreSQL
Coraza audit JSON ─┘                                      └─> raw_data / normalized_data

同时：
- 原始引擎输出保存在 data/raw/<engine>/<task_id>/ 或 /var/log/...；
- 离线检测由 DetectionTask 关联原始输出目录；
- 低置信度事件进入 analysis_requests（本阶段已有队列，但不是 LLM 实现）；
- 行为检测器额外生成 behavior_anomaly 事件并创建策略。
```

关键代码：

- 适配器：`backend/detection/adapters.py`
- 实时构建：`backend/realtime/records.py`
- 采集器：`backend/realtime/collector.py`
- 事件模型：`backend/models/security_event.py`
- 事件 API：`backend/api/v1/endpoints/events.py`
- 生产采集配置：`gateway/event_collector/config.json`
- 实验采集配置：`gateway/lab/config/collector.json`
- 迁移：`backend/migrations/versions/0001_security_events.py` 到
  `0004_confidence_routing.py`

### 1.1 实际落库情况

| 数据 | 存在哪里 | 是否进入数据库 |
|---|---|---|
| Suricata alert | 原始 EVE + `security_events` | 是 |
| Suricata flow/dns/http/tls | 原始 EVE；生产配置 `ingest_flow=false` | **生产默认不进入**；实验配置 `true` 时进入 |
| Suricata fileinfo/stats | 原始 EVE | 否；只保留文件 |
| Zeek conn/dns/http/ssl | 原始 JSON 日志 + `security_events` | 是（采集器配置了四个日志） |
| Zeek notice.log | **不存在**（未启用 Notice） | 否 |
| Coraza audit | 原始 audit JSON + `security_events`（HTTP 事务） | 是（每条审计事务一条事件） |
| PCAP 数据包本身 | 仅 `data/test_samples` / `.staging_dataset` 样本 | 否 |
| PCAP 数据包级索引 | 无 | 否 |

实际库表规模（审计时）：

- Compose 库 `llm_firewall`：**1,425** 条事件；
- 实验库 `llm_firewall_phase3`：**148** 条事件；
- 离线实验库 `llm_firewall_phase1`：**689** 条事件；
- 三个库的 `event_id` 重复组均为 **0**。

---

## 2. 各引擎数据格式审计

## 2.1 Suricata

### 2.1.1 原生格式

实际 EVE 是 **JSON Lines**，每行一个事件。样本
`data/raw/suricata/c02d15a5-214b-4201-809d-3cf0ed8ce0e0/eve.json` 共 1,007 行：

| event_type | 数量 |
|---|---:|
| flow | 410 |
| fileinfo | 262 |
| http | 200 |
| dns | 120 |
| alert | 14 |
| stats | 1 |

alert 原生样本包含：

```json
{"timestamp":"2026-11-15T01:10:01.520000+0000",
 "flow_id":544537231563183,
 "pcap_cnt":251,
 "event_type":"alert",
 "src_ip":"198.51.100.23","src_port":40019,
 "dest_ip":"203.0.113.80","dest_port":3389,
 "proto":"TCP","direction":"to_server",
 "alert":{"action":"allowed","signature_id":9000101,
          "signature":"PHASE2 TCP SYN scan",
          "category":"Attempted Information Leak","severity":2}}
```

flow/dns/http/tls 字段也完整存在于 EVE 中，例如 TLS 样本：

```json
{"timestamp":"2026-11-15T09:52:04.878526+0000",
 "flow_id":1218494580421860,"pcap_cnt":6,
 "event_type":"tls","src_ip":"10.20.30.40","src_port":40123,
 "dest_ip":"203.0.113.50","dest_port":443,"proto":"TCP",
 "tls":{"sni":"phase2.example","version":"TLS 1.3"}}
```

### 2.1.2 解析代码实际保留了什么

`backend/detection/adapters.py:133` `build_suricata_alert_event`：

- `timestamp` → `event_time`；
- `src_ip/src_port/dest_ip/dest_port/proto` → 统一字段；
- `flow_id` → 统一 `flow_id`；
- `alert.signature/signature_id/category/priority` → `normalized_data`；
- 完整原生记录 → `raw_data.record`；
- `pcap_cnt` **只存在于 `raw_data.record`**，没有统一字段；
- `action/verdict` 根据 `alert.action` 映射。

`backend/realtime/records.py:65` `suricata_event` 对 alert 调用同一适配器；
对 flow/dns/http/tls 只有 `ingest_flow=true` 才转成事件。

### 2.1.3 问题

1. **生产默认不落网络行为日志**：`gateway/event_collector/config.json:13`
   `"ingest_flow": false`，所以生产只入库 alert；flow/dns/http/tls 只在
   原始 EVE 文件中，LLM 无法通过事件表查询完整网络上下文。
2. **没有 Packet ID**：`pcap_cnt` 只是原始 EVE 字段；数据库没有
   `packet_id/pcap_cnt` 字段或索引。已知 PCAP + `pcap_cnt` 才能人工定位，
   这不是可靠映射。
3. **`stats`/`fileinfo` 未标准化**：原始文件保留，但数据库无对应事件。
4. **`direction` 语义有限**：`adapters.py:152` 仅判断
   `direction == to_client`，否则写 `outbound`。实际入库样本中出现
   `direction=outbound` 而 `traffic_direction=wan_to_lan`，两者不是同一个概念。
5. **`raw_data.raw_file` 在实时路径是 source 名（如 `suricata`），不是
   `eve.json`**；真正文件路径在 `raw_ref`（`records.py:167`）。离线路径则使用
   `eve.json`，两路径不一致。
6. **历史行缺字段**：Compose 库中 28 条早期 Suricata 事件
   `action/verdict/flow_id/raw_ref` 均为空；当前代码会填，但迁移没有回填历史行。
   这是历史数据质量问题，不是当前解析器必然失败。

---

## 2.2 Zeek

### 2.2.1 原生格式

实际日志是 **JSON Lines**，不是 TSV；`gateway/zeek/realtime.zeek:12`
设置 `LogAscii::use_json = T`。`conn.log` 样本：

```json
{"ts":1794704402.245694,"uid":"CAF3nH33nKoblFZDta",
 "id.orig_h":"10.20.30.10","id.orig_p":51369,
 "id.resp_h":"203.0.113.80","id.resp_p":80,
 "proto":"tcp","service":"http","duration":0.0367,
 "orig_bytes":374,"resp_bytes":282,"conn_state":"SF",
 "local_orig":true,"local_resp":true,"history":"ShADadFf"}
```

`dns.log` 包含 `uid/query/qtype/rcode/answers`；`http.log` 包含
`uid/method/host/uri/status_code`；`ssl.log` 包含
`uid/server_name/version/cipher/established`。

### 2.2.2 Notice Framework

**当前未启用 Notice Framework**：

- `gateway/zeek/realtime.zeek:7-10` 只加载 conn/dns/http/ssl 协议脚本；
- 原始目录中没有 `notice.log`；
- 行为检测由 `gateway/policy_detector/detector.py` 的滑动窗口完成，不是
  Zeek Notice。

不能把“Zeek 行为检测器”写成“Zeek Notice Framework 已启用”。

### 2.2.3 解析代码实际保留了什么

`build_zeek_event`（`adapters.py:218`）：

- `ts` → `event_time`；
- `id.orig_h/id.orig_p/id.resp_h/id.resp_p` → 统一字段；
- `proto` → `protocol`；
- `uid` → `flow_id`；
- `conn/dns/http/ssl` 的常用字段 → `normalized_data`；
- 完整原生记录 → `raw_data.record`。

`collector.py` 对 conn/dns/http/ssl 四条日志分别 tail；`raw_ref` 记录
`文件#行号`（`collector.py:167`）。

### 2.2.4 问题

1. **UID 被塞进统一 `flow_id`**：Zeek 原生字段叫 `uid`，数据库没有
   `zeek_uid`；虽然可以通过 `flow_id` 关联 conn/http/dns/ssl，但字段语义被混用。
2. **http/ssl 的 `direction` 为空**：`build_zeek_event` 依据
   `local_orig/local_resp`，但 http/ssl 日志没有这两个字段；实际入库样本中
   `direction` 为空，只有采集器的 `traffic_direction` 有值。
3. **`notice.log` 缺失**：没有 Notice 记录可入库。
4. **行为事件时间不是原始记录时间**：`detector.py:_anomaly_event` 用
   `_now()` 作为 `event_time`；`window_start` 只在 normalized/details。
   LLM 若要按原始时间排序，需要额外从 record 推断。
5. **行为事件 `raw_data` 只有 sampled_record**，完整证据在
   `normalized_data.details`，结构与普通日志事件不同。

---

## 2.3 Coraza

### 2.3.1 原生格式

实际审计是 **JSON Lines**，顶层为 `transaction` + `messages`。样本：

```json
{"transaction":{
  "timestamp":"...","unix_timestamp":...,
  "id":"BMFxhXDFfwbTRvAs",
  "client_ip":"172.22.0.7","client_port":...,
  "host_ip":"...","host_port":...,
  "request":{"method":"GET","uri":"/..%5c..%5cetc%5cpasswd",
             "headers":{},"body":"","args":{},"length":...},
  "response":{"status":0,"headers":{},"body":""},
  "is_interrupted":true},
 "messages":[{"error_message":"... [id \"930100\"] ... [severity \"critical\"] ..."}]}
```

### 2.3.2 解析代码保留了什么

`build_coraza_event`（`adapters.py:370`）：

- `client_ip` → `src_ip`；
- `method/uri` → `normalized_data`；
- `messages` → `rule_ids`、`message`、`severity`、`raw`；
- `is_interrupted` → `action/verdict/outcome/blocked`；
- 完整审计记录 → `raw_data.record`；
- `transaction.id` → `flow_id`。

### 2.3.3 问题

1. **目的地址/端口为空**：`adapters.py:450-453` 只填 `src_ip/client_port`；
   `dst_ip/dst_port` 始终 `None`。原始审计里有 `host_ip/host_port`，但没有映射。
2. **测试拓扑中的 `client_ip` 是 Docker 代理地址**：实际样本
   `src_ip=172.22.0.7`，不是终端客户端；生产若 Caddy 代理也应使用
   `X-Forwarded-For`/受信代理配置，目前没有。
3. **`response.status` 在阻断审计中为 0**：原始审计样本
   `transaction.response.status=0`。离线解析使用调用方传入的 HTTP 状态
   （403）是对的；但实时 `records.py:232` 使用审计响应码，可能写入
   `http_status=0`，与实际 403 不一致。这是代码路径缺陷，需实际验证。
4. **规则阶段没有独立字段**：`rule_ids` 从 `error_message` 正则提取；
   `file/line/id/msg/severity` 保留在 messages/raw，但没有明确的 `phase` 字段。
5. **请求头/请求体/args 只在 `raw_data`**；`normalized_data` 没有结构化字段，
   API 不能按 header/body 查询。
6. **`flow_id` 是 Coraza transaction ID**，与 Suricata Flow ID、Zeek UID 语义不同。
7. **离线 `raw_ref` 为空**：Coraza 离线事件有 `detection_task_id`，但
   `raw_ref` 是 NULL；实时采集器才有 `文件#行号`。

---

## 3. 统一事件结构审计

### 3.1 表结构

`security_events`（`backend/models/security_event.py`）关键字段：

| 字段 | 类型 | 用途 |
|---|---|---|
| `id` | UUID | 数据库主键 |
| `event_id` | varchar(128) unique | 幂等事件标识 |
| `event_time` | timestamptz | 事件时间 |
| `source` | varchar(64) | suricata/zeek/coraza/policy |
| `event_type` | varchar(64) | ids_alert/network_connection/http_request/... |
| `protocol` | varchar(32) | TCP/UDP/... |
| `src_ip/src_port` | varchar/int | 源 |
| `dst_ip/dst_port` | varchar/int | 目的 |
| `direction` | varchar(16) | 引擎视角方向 |
| `traffic_direction` | varchar(32) | 桥接/采集方向 |
| `severity` | smallint | 0–10 |
| `label` | varchar(16) | normal/attack/unknown |
| `attack_type` | varchar(64) | 分类 |
| `action/verdict` | varchar | 引擎/策略动作 |
| `flow_id` | varchar(64) | **混合标识符** |
| `raw_ref` | varchar(512) | 文件#行号（实时） |
| `raw_data` | JSONB | 完整原生记录 |
| `normalized_data` | JSONB | 标准化字段 |
| `detection_task_id` | UUID FK | 离线任务 |
| `confidence/decision_route/analysis_status` | — | 第四阶段分流 |
| `collector/ingest_time/ingress_interface` | — | 来源元数据 |

索引包括 `event_id` unique、`event_time`、`source`、`event_type`、`label`、
`src_ip`、`severity`、`flow_id`、`collector`、`traffic_direction`、
`decision_route`、`analysis_status` 等；**没有 `dst_ip`、`dst_port`、`protocol`
索引**。

### 3.2 标识符混淆（重点）

| 标识 | 真实含义 | 当前存放 |
|---|---|---|
| Packet ID | 具体数据包 | **不存在** |
| Suricata `flow_id` | Suricata 流标识 | `security_events.flow_id` |
| Zeek `uid` | Zeek 连接 UID | 同一个 `flow_id` |
| Coraza transaction `id` | HTTP 事务 | 同一个 `flow_id` |
| Event ID | 平台事件 | `event_id` |
| Suricata `pcap_cnt` | PCAP 内包序号 | 只在 `raw_data.record`，无列/索引 |

因此：
- `flow_id` 无法跨引擎直接比较；
- 不能把 `flow_id` 当 Packet ID；
- 不能在没有 PCAP 时伪造 Packet ID；
- 跨引擎关联目前没有统一键。

### 3.3 实际数据与字段质量

实验库 `llm_firewall_phase3`：

```text
suricata: ids_alert 16, network_flow 49, http_request 12, dns_query 1, tls_session 1
zeek: network_connection 51, http_request 12, dns_query 1, tls_session 1, behavior_anomaly 1
policy: policy_action 3
total=148, unique event_id=148, duplicate groups=0
```

实际样本：

```text
suricata network_flow flow_id=884283183395206
zeek    http_request  flow_id=CnjRBk43C0zZMh0lr4
coraza  http_request  flow_id=bZuWbsirOKPdZuJq   (Compose 库)
```

同名列、不同类型标识，已经实际发生。

### 3.4 时间戳

- Suricata `+0000` → UTC（`_parse_time`）；Zeek epoch → UTC；
  Coraza 纳秒/秒 → UTC；数据库 `timestamptz`。
- API 返回 UTC（`Z`），实际样本正确。
- `ingest_time` 仅实时采集器填写；离线事件通常为空。
- 行为事件 `event_time` 是检测时间，不是原始 Zeek 记录时间。
- 精度：数据库微秒，原始 Suricata 毫秒/Zeek 浮点/Coraza 纳秒会被截断到微秒；
  对排序/关联一般够用，但不是原始精度。

### 3.5 原始数据保留

- `raw_data.record` 实际保存完整原生记录（Suricata alert/flow/dns/http/tls；
  Zeek conn/dns/http/ssl；Coraza `transaction+messages`）。
- 原始文件另存于 `data/raw/...`；实时为 `/var/log/...`。
- **`raw_data` 不是原始字节流**：没有 PCAP 包字节，也没有 payload 文件的哈希。
- `raw_ref` 只在实时路径填写；离线事件依赖 `detection_task_id` → task 的
  `raw_output_path`。
- Compose 历史 Suricata 28 条事件 `action/verdict/flow_id/raw_ref` 全空，
  说明历史行不会自动补齐；当前新代码才会写全。

### 3.6 查询能力

`GET /api/v1/events`（`backend/api/v1/endpoints/events.py:18`）支持：

- `label`、`event_type`、`source`、`src_ip`；
- `detection_task_id`、`severity_min/max`、`start_time/end_time`；
- 分页。

**不支持**：

- `dst_ip`、`dst_port`、`protocol`、`flow_id`、`collector`、
  `decision_route`、`analysis_status` 过滤；
- 按包头/包序号（`pcap_cnt`）查询；
- 按 Zeek UID / Coraza transaction ID 显式查询（只能借 `flow_id`，且语义混合）。

FastAPI 对未声明的查询参数不会自动报错，调用方若传 `dst_ip` 可能被静默忽略，
返回未过滤结果；这是实际查询风险。

---

## 4. 离线 PCAP 审计

- 仓库只有 2 个唯一 PCAP：
  `data/test_samples/phase2_mixed.pcap`（2,798 包）和
  `data/test_samples/phase2_tls.pcap`（6 包）；`.staging_dataset` 是同一
  `phase2_mixed` 的副本。
- `scripts/phase1_pcap_inventory.py:67` 使用 scapy `PcapReader` 只读解析，
  能统计 Ethernet/IP/TCP/UDP/DNS、时间范围、包数、重复包、SHA256。
- scapy **不在** `backend/requirements.txt` 中；这是审计脚本依赖，不是产品
  运行时依赖。
- 当前产品没有 PCAP 捕获/解析入库；没有 Packet ID、包字节、包级索引。
- Suricata EVE 的 `pcap_cnt` 可以在**已知 PCAP 文件和任务**内人工定位包序号；
  但数据库没有该字段，无法通过 API 或事件表直接查到包。
- 没有可靠的 packet → event 映射；没有 PCAP 文件哈希/包索引写入事件。
- 不能把 `flow_id` 当作包 ID，也不能在没有 PCAP 时声称可定位到单包。

---

## 5. 数据完整性与可追溯性

### 5.1 已入库/未入库

| 数据 | 原始文件 | 数据库 | 可追溯性 |
|---|---|---|---|
| Suricata alert | EVE | 是 | `raw_data.record` + `detection_task_id`/`raw_ref` |
| Suricata flow/dns/http/tls | EVE | 生产默认否；lab 是 | 仅原始文件；lab 有 DB |
| Suricata fileinfo/stats | EVE | 否 | 仅原始文件 |
| Zeek conn/dns/http/ssl | JSON 日志 | 是 | `raw_data.record` + `raw_ref`/task |
| Zeek notice | **无** | 否 | 未启用 |
| Coraza audit | audit.log | 是（每条事务一条事件） | `raw_data.record` + task/`raw_ref` |
| PCAP 包 | 样本文件 | 否 | 无包级索引 |
| 低置信度队列 | — | `analysis_requests` | `event_id` 字符串关联，无 FK |

### 5.2 实际可追溯链路

- 实时：`event_id` → `raw_ref` 文件#行号 → 原始日志行；日志轮转/删除后失效。
- 离线：`event_id` → `detection_task_id` → `detection_tasks.raw_output_path`
  → `data/raw/...`；没有 `raw_ref`。
- 原始记录：`raw_data.record` 可直接读；API 事件详情返回。
- 到网络流：`flow_id` 只能在同一引擎内解释；跨引擎无可靠关联。
- 到数据包：**无**；只有 Suricata `pcap_cnt` 在 raw_data 中。

### 5.3 供未来 LLM 查询的数据

可用：

- `security_events` 的统一字段、`raw_data`、`normalized_data`；
- `analysis_requests.request_payload`（低置信度事件证据）；
- 原始日志文件（需自行解析）；
- 按 source/time/event_type/src_ip 查询 API。

不可用/不足：

- 生产 Suricata 网络行为日志（flow/dns/http/tls）不在 DB；
- 目的地址/端口、协议过滤（API 不支持；Coraza 目的字段为空）；
- Packet ID / 包字节；
- 跨引擎关联键；
- 原始文件完整性保证/保留策略；
- 稳定、统一的事件时间（行为事件是检测时间）。

---

## 6. 问题清单

### 6.1 已实现且验证通过

| 项 | 证据 |
|---|---|
| Suricata alert 原生字段解析、flow_id/raw_data | 14 条告警样本；`raw_data.record` 含 signature/pcap_cnt/flow_id |
| Zeek JSON conn/dns/http/ssl 解析 | 670 条事件；UID/五元组/时间/字节数 |
| Coraza audit JSON 解析 | 53 个审计文件；transaction/messages/rule_ids |
| 统一事件入库与唯一 ID | 三个库重复 `event_id` 组均为 0 |
| UTC 时间 | DB/API 样本 `+00/ Z`，与原始时间一致 |
| 原始记录保留 | `raw_data.record` 为完整对象；离线任务有 `detection_task_id` |
| API 基础查询 | source/event_type/label/src_ip/time/severity 可用 |

### 6.2 已实现但存在缺陷

| 问题 | 位置/证据 |
|---|---|
| `flow_id` 混合 Suricata Flow / Zeek UID / Coraza transaction | `models/security_event.py`、`adapters.py`；实际样本三种值 |
| Coraza `dst_ip/dst_port` 始终空 | `adapters.py:450-453`；Compose 事件 `dst=null` |
| Coraza 实时 `http_status` 可能为 0 | `records.py:232` 使用 `response.status`；审计样本 status=0 |
| Coraza client_ip 是代理地址 | 实际 `172.22.0.7`，不是终端客户端 |
| Suricata 生产不落 flow/dns/http/tls | `gateway/event_collector/config.json:13` |
| Suricata `direction` 粗糙，和 `traffic_direction` 不一致 | 实际入库样本 `direction=outbound, traffic_direction=wan_to_lan` |
| Zeek http/ssl `direction` 空 | `build_zeek_event` 依赖 local_orig/local_resp |
| 行为事件 `event_time` 是检测时间 | `detector.py:_anomaly_event` 用 `_now()` |
| 离线 `raw_ref` 为空 | 离线任务写入路径未设置；只有 task 链接 |
| Suricata 实时 `raw_data.raw_file` 是 source 名 | `records.py`/collector source name |
| 历史行字段空 | Compose 28 条 Suricata 事件 action/flow_id/raw_ref 空 |
| API 不支持 dst/protocol/flow/route 过滤 | `events.py` 参数列表 |
| 缺少 dst_ip/dst_port/protocol 索引 | `\d security_events` |

### 6.3 已有代码但未经实际验证

| 项 | 说明 |
|---|---|
| Coraza 实时采集路径的 `http_status=403` | 代码用 audit `response.status`，未在实验室产生实时 Coraza 事件验证；离线路径已验证 403 |
| Zeek Notice 能力 | 代码未启用，不能验证；原始目录无 notice.log |
| 原始文件轮转后 `raw_ref` 稳定性 | 实时采集器使用 inode/offset；日志轮转后旧行可能不可达，未做回归 |
| `ingest_flow=true` 的生产式负载 | 只在 lab 开启；生产配置 false |
| LLM 队列的完整证据链 | 队列已入队，但没有实际 LLM 调用；不是本审计范围 |
| 跨引擎关联 | 无代码/无字段，不能验证 |

### 6.4 当前完全缺失

| 缺失 | 影响 |
|---|---|
| Packet ID / 包级索引 | 不能从事件定位到具体数据包 |
| PCAP 捕获/滚动存储 | 只有样本 PCAP；没有实时包留存 |
| 包字节/payload 哈希 | 不能复现 payload/文件 |
| 跨引擎统一关联键 | Suricata/ZeeK/Coraza 事件无法可靠合并 |
| 原始文件保留/清理策略 | 日志/任务输出可能被删除；无保留期 |
| 独立不可变原始证据存储 | DB/文件均可被覆盖 |
| 目的 IP/端口查询与索引 | 只能源 IP/时间/类型查询 |
| Notice 日志 | 未启用，无数据 |
| 生产 Suricata 全量行为入库 | 只有 alert，缺 flow/dns/http/tls |
| PCAP 与事件的可验证映射 | 只有 `pcap_cnt` 原始字段，无 DB 关联 |

---

## 7. 下一阶段准备建议（仅数据基础）

1. **先定义标识符契约**：`event_id`、`packet_id`、`flow_id`、`zeek_uid`、
   `coraza_transaction_id` 分列或放入有明确 schema 的 `native_ids`；不要把
   三者继续塞进同一个 `flow_id`。
2. **决定 Suricata 生产入库范围**：至少把 flow/dns/http/tls 的“事件摘要”入库，
   或明确 LLM 只能查 alert；当前 `ingest_flow=false` 是数据缺口。
3. **Coraza 字段补齐**：映射 `host_ip/host_port` 到目的字段，明确
   `client_ip`/`X-Forwarded-For` 的受信代理语义，统一离线/实时 HTTP 状态。
4. **保留原始证据**：为 `raw_data` 增加来源文件哈希/大小、保留期和
   raw object 引用；离线事件补 `raw_ref` 或明确 task 路径。
5. **补查询能力**：API 增加 dst_ip、dst_port、protocol、flow_id、
   collector、route 过滤；数据库增加对应索引。
6. **Packet ID**：若后续要包级 LLM 证据，需要 PCAP 文件哈希 + `pcap_cnt`
   + 包偏移的可验证映射；当前没有，不能假定。
7. **历史数据治理**：明确旧行空字段的版本/回填策略，不要让 LLM 把空字段当
   “无数据”。
8. **数据质量校验**：入库前校验必需字段、时间、IP/端口、原始记录可解析；
   失败进入隔离队列，而不是静默填空。
9. **保留期**：日志/任务输出/DB 原始记录需要一致的保留和清理策略；当前没有。
10. **Notice 决策**：要么启用并持久化 notice.log，要么明确 LLM 不使用 Notice；
    不能把行为检测器称为 Notice。

---

## 8. 审计结论

- **可以进入 LLM 研判的数据**：统一事件表、`raw_data`、`normalized_data`、
  低置信度 `analysis_requests`、原始日志文件（需解析）。
- **不能直接依赖的数据**：Packet ID、包字节、生产 Suricata 全量网络行为、
  Coraza 目的地址/端口、跨引擎关联键、稳定的原始文件引用。
- **当前系统已经做到**：三引擎原生日志可解析、事件可入库、ID 唯一、时间统一、
  原始记录大部分保留。
- **当前系统还没有做到**：包级可追溯、跨引擎统一关联、生产全量网络行为入库、
  完整 Coraza 请求上下文、原始证据保留治理。

本报告只记录现状与数据基础缺口；未修改任何代码/配置，未设计 Agent。
