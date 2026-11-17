# 第二阶段开发报告：多源数据接入与传统检测

**项目**：LLM-Intelligent-Firewall
**阶段**：第二阶段 — 多源数据接入与传统检测
**日期**：2026-11-15
**结论**：**已完成并实际运行验收**。三个引擎均产生真实原始日志，结构化事件已进入 PostgreSQL，
并可在现有 API/前端查询。

> **样本来源声明（重要）**：本报告中的 `phase2_mixed.pcap` 是项目内**合成流量数据集**
> 的副本；`phase2_tls.pcap` 是人工构造的 TLS 测试夹具且无落盘生成脚本，按严格口径属于
> “来源未知的测试夹具”。两者都**不是真实采集流量，也不是公开数据集样本**。
> 因此本报告的告警/事件数字只能理解为“合成/夹具上的引擎运行结果”，不能表述为
> 真实网络流量的检测结果。完整核查见
> [PHASE_02_SAMPLE_PROVENANCE.md](PHASE_02_SAMPLE_PROVENANCE.md)。

> **部署边界（重要）**：本阶段交付的是离线检测/管理平面，不是串联网关。
> Suricata/Zeek 仅通过 `-r` 读取 PCAP；Coraza 是 `Caddy → echo` 的测试反代，
> 不是生产 Nginx/TLS/真实上游链路；没有在线转发、NFQUEUE/AF_PACKET IPS、
> nftables 动态策略、自动阻断或 LLM 研判。详见
> [GATEWAY_ARCHITECTURE_AUDIT.md](../architecture/GATEWAY_ARCHITECTURE_AUDIT.md)。
>
> **第三步历史说明（2026-11-16）**：本报告是第二阶段历史记录，离线能力仍然保留。
> 第三步已新增 L2 透明桥接、Suricata AF_PACKET IPS、Zeek 实时分析和策略联动动态
> 阻断；本报告中“Zeek 仅旁路、不阻断”应理解为“Zeek 不返回数据包 verdict”，
> 第三步的封禁由策略中心/执行器完成。当前状态见
> [PHASE_03_DEVELOPMENT_REPORT.md](PHASE_03_DEVELOPMENT_REPORT.md)。

---

## 1. 本阶段实现目标

在保留第一阶段 FastAPI、PostgreSQL、SQLAlchemy、Alembic、Vue3、Docker Compose 工程结构的前提下，
实现三个独立的传统检测引擎：

| 引擎 | 职责 | 输入 | 本阶段输出 |
|---|---|---|---|
| Suricata 7.0.11 | 网络签名/规则检测 | 离线 PCAP | EVE JSON、fast.log、stats.log |
| Zeek 6.0.4 | 连接与协议行为上下文 | 离线 PCAP | conn/dns/ssl/http JSON 日志 |
| Coraza 4.25.2 + OWASP CRS 4.25.2 | HTTP 请求检测 | 明文 HTTP 请求 | 403/200 响应、JSON 审计日志 |

实现内容：

* 三个引擎独立容器、独立配置、独立原始输出目录；
* 统一 `DetectionTask` 任务管理、状态、错误、统计；
* 三个 Adapter 将不同原始格式转换为统一 `SecurityEvent`；
* 原始日志文件化保存，数据库保存任务元数据、解析事件与文件引用；
* 新增检测任务/引擎/日志 API 与前端页面；
* 真实 PCAP/HTTP 请求验收，不使用模拟日志冒充检测结果。

## 2. 整体架构变化

```text
Vue3 前端
  ├── /engines  引擎状态、版本、最近任务
  ├── /tasks    创建 PCAP/HTTP 任务、任务详情、原始日志
  └── /events   统一事件（source/task 筛选）
        │
        ▼
FastAPI backend
  ├── /api/v1/detection/*   任务编排、引擎状态、原始日志读取
  ├── /api/v1/events        统一事件查询（扩展 detection_task_id）
  ├── DetectionTaskService  状态机、原始路径、错误记录
  └── Adapters              SuricataAdapter / ZeekAdapter / CorazaAdapter
        │ HTTP（无 Docker socket、无 shell 拼接）
        ├── suricata 容器（Python runner + Suricata 7.0.11）
        ├── zeek 容器（Python runner + Zeek 6.0.4）
        └── coraza 容器（Coraza CRS Caddy）+ echo 容器
        │
        ▼
PostgreSQL 16
  ├── detection_tasks
  └── security_events（新增 detection_task_id）
        │
        ▼
data/raw/<engine>/<task_id>/  ← 原始日志，与数据库记录互相追溯
```

关键设计：

* 后端不挂载 Docker socket；任务通过固定 HTTP runner 调用引擎。
* runner 只接受 UUID task_id + 受控样本文件名；命令为固定参数数组，无 shell 字符串。
* Coraza 不读取 PCAP；只接受独立明文 HTTP 请求。HTTPS 密文不会被伪装成 HTTP 检测。

## 3. Suricata 实现方案

* 镜像：`jasonish/suricata:7.0.11`（固定 tag）。
* 容器内 Python runner 监听 8090，接收 `{task_id, input_file}`。
* 规则：`configs/suricata/local.rules`，挂载到 `/opt/engine/rules/local.rules`。
* 命令固定为：

```text
suricata -r /data/test_samples/<file> -c /etc/suricata/suricata.yaml
         -S /opt/engine/rules/local.rules -l /data/raw/suricata/<task_id>
         --runmode single -k none
```

* 输出：`eve.json`、`fast.log`、`stats.log`、`suricata.log`、`runner.*`。
* Adapter 只将 `event_type=alert` 转为攻击事件；flow/dns/http/tls 等保留在原始 EVE 和任务
  metadata 中，不当作攻击。
* 严重度使用 Suricata priority 映射到 0–10；`attack_type` 根据签名映射为
  port_scan / sql_injection / xss / path_traversal / command_injection / network_signature。
* `raw_data` 保存 `{engine, raw_file, raw_record_index, record}`，完整保留原 EVE 记录。

## 4. Zeek 实现方案

* 镜像：`zeek/zeek:6.0.4`（固定 tag）。
* 容器内 Python runner 监听 8090，运行：

```text
zeek -r /data/test_samples/<file> /opt/engine/zeek/json.zeek
```

* `configs/zeek/json.zeek` 设置 `LogAscii::use_json = T`。
* 原始日志：`conn.log`、`dns.log`、`ssl.log`、`http.log`、`files.log`、`packet_filter.log`。
* Adapter 将四类日志转换为：
  * `network_connection`（conn）
  * `dns_query`（dns）
  * `tls_session`（ssl）
  * `http_request`（http）
* **语义明确**：Zeek 是行为上下文，不是攻击判决；所有 Zeek 事件 `label=unknown`、
  `severity=0`、`attack_type=null`。普通连接不会被错误标记为 attack。
* TLS 日志保留 `server_name`、`version`、`cipher`、`subject`、`issuer`、`validation_status`
  等可见字段；不完整握手时证书字段可以为空。

## 5. Coraza + OWASP CRS 实现方案

* 部署方式：官方 CRS Docker 镜像 `ghcr.io/coreruleset/coraza-crs:4.25.2-caddy-alpine-lts`
  （固定版本）；Caddy + Coraza 模块作为反向代理，后端为 `echo` 容器。
* 真实 CRS：镜像内置 OWASP CRS 4.25.2，规则目录 `/opt/coraza/owasp-crs/rules`。
* 自定义告警-only 规则：`engines/coraza/rules/900-phase2.conf`，挂载到
  `/opt/coraza/rules.d`：

```text
SecRule REQUEST_URI "@contains /phase2-alert"
  "id:900001,phase:1,pass,log,msg:'PHASE2 alert-only marker',tag:'phase2-alert'"
```

* 审计：`CORAZA_AUDIT_ENGINE=On`、`CORAZA_AUDIT_LOG_FORMAT=JSON`、
  `CORAZA_AUDIT_LOG=/var/log/coraza/audit.log`，host 目录挂载 `data/raw/coraza`。
* 后端在请求前记录 audit 文件偏移，请求后截取本次追加内容并写入
  `data/raw/coraza/<task_id>/audit.log`，避免把历史事务混入当前任务。
* Adapter 解析审计 JSON 中的 `transaction` 和 `messages`：
  * `is_interrupted=true` → `blocked`；
  * 有规则命中但未阻断 → `alert`；
  * 无规则命中且 2xx → `allowed`；
  * 无规则命中但 5xx → `unknown`。
* 规则 ID/消息/严重度从 `[id "..."] [msg "..."] [severity "..."]` 提取并保留在
  `normalized_data.rule_ids/messages`。

## 6. 三个引擎版本和部署方式

| 引擎 | 版本 | 镜像 | 运行方式 |
|---|---|---|---|
| Suricata | 7.0.11 | `jasonish/suricata:7.0.11` | 独立容器 + Python runner |
| Zeek | 6.0.4 | `zeek/zeek:6.0.4` | 独立容器 + Python runner |
| Coraza | 4.25.2 + CRS 4.25.2 | `ghcr.io/coreruleset/coraza-crs:4.25.2-caddy-alpine-lts` | 独立 Caddy 容器 |
| Coraza 上游 | nginx 1.27 | `nginx:1.27-alpine` + custom config | 独立 echo 容器 |
| PostgreSQL | 16 | `postgres:16-alpine` | 既有 db 服务 |
| 后端 | Python 3.11.18 | 本地构建 | 既有 backend 服务 |
| 前端 | Vue3/Vite | 本地构建 | 既有 frontend 服务 |

固定版本，不使用 `latest`。资源限制：suricata/zeek 各 768 MB / 1 CPU，coraza 512 MB / 1 CPU，
echo 64 MB。

## 7. 输入与输出格式

### Suricata

输入：`data/test_samples/*.pcap`。
输出：EVE JSON 行；结构化事件为 `ids_alert`，包含时间、源/目的 IP/端口、协议、签名、
分类、优先级、严重度、原始记录。

### Zeek

输入：`data/test_samples/*.pcap`。
输出：JSON 行日志；结构化事件为 network_connection/dns_query/tls_session/http_request，
保留 uid、duration、bytes、service、conn_state、DNS query/qtype/rcode、TLS SNI/version/cipher、
HTTP method/uri/status 等。

### Coraza

输入：明文 HTTP 请求（方法、路径、query、headers、cookies、JSON/form/raw body）。
输出：实际 HTTP 响应（正常 200，CRS 拦截 403，告警-only 200）和 JSON 审计日志。
结构化事件为 `http_request`，包含规则 ID、消息、severity、outcome、HTTP 状态。

## 8. 原始日志保存机制

```text
data/raw/
├── suricata/<task_id>/eve.json, fast.log, stats.log, suricata.log, runner.*
├── zeek/<task_id>/conn.log, dns.log, ssl.log, http.log, files.log, runner.*
└── coraza/<task_id>/audit.log
```

* 每个任务一个独立目录，目录名即 `task_id`。
* 原始日志不覆盖、不重写；结构化结果存入 PostgreSQL。
* 任务表 `raw_output_path` 保存相对路径；API 只返回受控路径。
* `runner.command.json` 记录固定命令、输入文件、returncode、耗时、版本。
* 失败任务保留 runner stdout/stderr 和引擎错误日志。

## 9. 结构化事件设计

复用 `security_events`，仅新增 `detection_task_id`：

* `source`：suricata / zeek / coraza；
* `event_type`：ids_alert / network_connection / dns_query / tls_session / http_request；
* `label`：Suricata alert=attack；Coraza 规则命中=attack、正常=normal；
  Zeek 全部=unknown（行为上下文，不是攻击判决）；
* `severity`：Suricata priority→0–10；Coraza CRS severity→0–10；Zeek=0；
* `raw_data`：完整原始记录 + `raw_file` + `raw_record_index`；
* `normalized_data`：引擎、评估语义、协议字段、规则 ID 等；
* `detection_task_id`：外键关联任务。

## 10. 数据库变更与迁移

新增迁移：

* `backend/migrations/versions/0002_detection_tasks.py`：
  * 创建 `detection_tasks`；
  * 给 `security_events` 增加 `detection_task_id` UUID；
  * 外键 `ON DELETE SET NULL`；
  * 索引 `ix_security_events_detection_task_id`；
  * 任务表 engine/input_type/status CHECK 与索引。

已在开发库执行到 `0002_detection_tasks`，并在独立迁移测试库验证。

## 11. API 变更

新增：

* `POST /api/v1/detection/tasks`
* `GET /api/v1/detection/tasks`
* `GET /api/v1/detection/tasks/{task_id}`
* `GET /api/v1/detection/tasks/{task_id}/logs`
* `GET /api/v1/detection/engines`
* `GET /api/v1/detection/engines/{engine}`
* `GET /api/v1/detection/samples`

扩展现有：

* `GET /api/v1/events` 新增 `detection_task_id` 筛选；
* `EventRead` 新增 `detection_task_id`；
* `GET /api/v1/stats/overview` 新增 `by_source`；
* 原事件/统计/健康接口保持兼容。

安全：

* PCAP 输入只接受配置样本目录内的纯文件名，并检查文件大小与 PCAP/PCAPNG magic；
* 原始日志读取只接受白名单文件名，offset/limit 分页，最大 256 KB；
* 不接受任意主机路径/URL 作为文件输入。
* 引擎 runner 再次校验 task_id 和文件名，禁止路径穿越。

## 12. 前端变更

新增：

* `/engines`：三个引擎状态、版本、规则加载、事件数、最近任务。
* `/tasks`：创建 PCAP/HTTP 任务、任务筛选、状态、统计、详情、原始日志分页。
* `/events`：来源下拉筛选、检测任务 UUID 精确筛选。

导航增加“检测引擎”“检测任务”，保留原有总览/事件页面。
所有数据来自真实 API，无 mock；任务详情原始日志按 32 KB 分页读取，支持加载更多。

## 13. Docker 配置变更

`docker-compose.yml` 新增：

* `suricata`（构建 `engines/suricata/Dockerfile`）；
* `zeek`（构建 `engines/zeek/Dockerfile`）；
* `coraza`（固定 CRS 镜像）；
* `echo`（Coraza 上游良性响应）。

backend 新增 `/data` 挂载和 `SURICATA_URL`/`ZEEK_URL`/`CORAZA_URL`/`CORAZA_AUDIT_LOG`。
所有引擎使用内部端口，不暴露到宿主机；无 Docker socket、无 privileged、无 host network。
原始日志通过 `./data:/data` 持久化；Coraza 审计目录单独挂载。

## 14. 实际执行的测试命令

```powershell
# 构建并启动
docker compose up --build -d
docker compose ps

# 后端 35 个测试
$env:TEST_DATABASE_URL = "postgresql+psycopg://firewall:<password>@localhost:5433/llm_firewall_test"
.\.venv\Scripts\python.exe -m pytest backend\tests -q

# 迁移
$env:DATABASE_URL = "postgresql+psycopg://firewall:<password>@localhost:5433/llm_firewall_migration_test"
.\.venv\Scripts\alembic.exe -c backend\alembic.ini upgrade head

# 前端
cd frontend
npm run build
```

## 15. 测试结果和证据

> 本节所有 PCAP 结果来自合成/人工测试夹具，不是真实网络采集流量；详见
> [PHASE_02_SAMPLE_PROVENANCE.md](PHASE_02_SAMPLE_PROVENANCE.md)。
> Coraza 使用本地真实 HTTP 请求，但不是抓包流量。

### 15.1 自动化测试

```text
.................................                                        [100%]
35 passed
```

新增覆盖：任务创建/查询/日志、样本路径穿越、真实引擎日志夹具解析、
Zeek 普通连接不标记 attack、TLS 日志字段、Coraza 规则/结果、解析失败记录、
引擎执行失败状态。实际 API 还验证了无效 PCAP magic、PCAP 路径穿越和原始日志路径穿越
均返回 400，且不会创建任务。

### 15.2 Suricata 实际结果

测试样本 `phase2_mixed.pcap`（项目内合成流量，616,694 bytes；Suricata 读取 2,798 包）：

* 任务成功，engine_version 7.0.11；
* EVE 原始类型：flow 410、fileinfo 262、http 200、dns 120、alert 14、stats 1；
* 结构化事件 14 条，全部 `source=suricata`、`event_type=ids_alert`、`label=attack`；
* 实际告警包括：
  * `PHASE2 TCP SYN scan` 2 条；
  * `PHASE2 SQLi UNION SELECT` 5 条；
  * `PHASE2 SQLi DROP TABLE` 1 条；
  * `PHASE2 sensitive /etc/passwd` 1 条；
  * `PHASE2 XSS script tag` 2 条；
  * `PHASE2 XSS event handler` 3 条。
* 结构化事件的 dst_ip/dst_port 来自 EVE `dest_ip/dest_port`，非空。

### 15.3 Zeek 实际结果

`phase2_mixed.pcap`（项目内合成流量）：

* 任务成功，engine_version 6.0.4；
* 原始日志：conn.log 410 行、dns.log 60 行、http.log 200 行；
* 结构化事件 670 条，全部 `source=zeek`、`label=unknown`、`severity=0`、`alert_count=0`；
* 未把普通连接标记为攻击。

TLS 夹具 `phase2_tls.pcap`（人工构造，生成记录未落盘，按严格口径标记为来源未知的测试夹具）：

* 成功生成 `ssl.log`，SNI=`phase2.example`，version=`TLSv13`，
  cipher=`TLS_AES_256_GCM_SHA384`；
* 结构化 `tls_session` 1 条，`label=unknown`；证书字段在不完整握手时为 null。

### 15.4 Coraza + CRS 实际结果

通过真实 HTTP 请求经 Caddy/Coraza 入口发送：

| 用例 | HTTP | 结构化结果 | 规则 ID |
|---|---|---|---|
| 正常 GET `/` | 200 | normal | 无 |
| SQLi `id=1 AND 1=1` | 403 | attack/sql_injection | 942100, 949110 |
| XSS `<script>...` | 403 | attack/xss | 941100, 941110, 941160, 941390, 949110 |
| 命令注入 `;cat /etc/passwd` | 403 | attack/command_injection | 930120, 932160, 949110 |
| 路径遍历 `/%2e%2e/%2e%2e/...` | 403 | attack/path_traversal | 930100, 930110, 949110 |
| 告警-only `/phase2-alert` | 200 | attack/waf_rule_match | 900001 |
| POST JSON 正常 | 200 | normal | 无 |
| POST 表单 SQLi | 403 | attack/sql_injection | 942100, 949110 |

`normalized_data.outcome` 区分 blocked/alert/allowed；`rule_ids` 和 messages 保留。

### 15.5 数据保存和重启

* 三个引擎原始目录分别存在，任务表 `raw_output_path` 可追溯；
* PostgreSQL `detection_tasks` / `security_events` 均有实际记录；
* 重启 db 时：任务 11→11、事件 694→694；随后新增一条 Coraza 请求体审计任务，
  当前为 12 个任务、695 个事件；
* 重启后 `/api/v1/ready` 恢复 200，原始文件仍存在。

### 15.6 前端

* 无头 Chrome 1440×1000 验证 `/engines`、`/tasks`、`/events` 与任务详情日志；
* CDP 设备模拟 390×844：三个页面均 `scrollWidth == innerWidth == 390`，无横向溢出；
* 引擎页显示 Suricata 7.0.11 / Zeek 6.0.4 / Coraza 4.25.2，均“运行中”；
* 任务页显示真实任务、状态、事件/告警计数和原始日志；
* 事件页显示 source=zeek/coraza/suricata 的真实事件，并可按 task UUID 筛选；
* `npm run build` 成功（vue-tsc + Vite）。

## 16. 已知问题和遗留事项

1. **Coraza 审计日志共享文件**：后端使用文件偏移 + 进程内锁截取本次事务；当前单 uvicorn
   worker 下可用，多 worker/多实例并发需要改为独立审计存储或逐事务文件。
2. **任务执行是后台线程，不是消息队列**：服务重启时 `running` 任务可能停留在运行中，需要
   后续加恢复/超时清扫。
3. **Coraza 健康检查仅 TCP 端口**，不校验每次 CRS 规则加载；规则版本由固定镜像保证。
4. **Suricata flow/dns/http 事件未全部结构化**：当前只把 alert 入统一事件；其余保留原始
   EVE 和任务 metadata，满足“无告警保留任务/运行信息”，但不是完整流量事件库。
5. **Zeek 全部为 unknown**：这是有意的保守语义；后续可用规则/情报提升，但本阶段不把
   行为上下文当攻击。
6. **TLS 为不完整握手夹具**：ssl.log 已实际生成 SNI/version/cipher；证书字段不总是可见。
7. **无认证/RBAC**：API、Swagger 和任务入口当前无鉴权，不能直接暴露公网。
8. **容器用户**：backend、frontend、Suricata、Zeek 容器默认 root；PostgreSQL 以 postgres、
   Coraza 以 caddy 用户运行。未启用 privileged，但生产前建议可写服务的运行用户进一步收紧。
9. **测试样本**：`data/test_samples` 是最小验收夹具，不是数据集；不实现数据集管理。
10. **前端 vendor chunk** 约 1.08 MB，未做按需拆包。
11. **无 HTTPS 解密**：Coraza 只接收独立明文 HTTP；PCAP 中 TLS 只做元数据上下文。

## 17. 第三阶段可直接复用的能力

* `DetectionTask` 任务模型/状态机/API；
* `SuricataAdapter` / `ZeekAdapter` / `CorazaAdapter` 与原始记录追溯格式；
* `engines/common/runner.py` 的固定参数、路径校验、HTTP 隔离模式；
* 三个引擎容器、固定版本、资源限制、原始日志目录规范；
* 原始日志分页读取 API；
* `/engines`、`/tasks`、`/events` 前端页面与 API Client；
* PostgreSQL 迁移/测试库/真实引擎日志夹具；
* 后续 LLM 研判可直接消费 `security_events`，关联层可直接复用 `detection_task_id` 和
  `raw_data.raw_file/raw_record_index`。
