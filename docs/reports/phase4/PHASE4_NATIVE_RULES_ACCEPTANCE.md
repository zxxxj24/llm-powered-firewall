# 阶段验收报告：原生检测规则复用与高置信度直接阻断

**日期**：2026-11-16
**范围**：Suricata / Zeek / Coraza 原生检测结果接入、置信度分流、高置信度直接阻断、低置信度 LLM 队列。
**边界**：实验在 WSL2/Linux netns + 现有 Compose Coraza 上完成；未接入真实生产流量，未修改宿主机物理网卡。**项目为纯软件交付，物理网卡/硬件 bypass/HA 不在项目范围。**

---

## 1. 修改前盘点

| 项目 | 修改前状态 |
|---|---|
| Suricata 规则 | `configs/suricata/local.rules` 共 10 条，全部 `alert`；无 IPS `drop` |
| Suricata 运行 | 7.0.11 Compose 离线；7.0.17 WSL lab AF_PACKET IPS |
| Zeek 规则 | 未启用 Notice Framework；只有 `realtime.zeek` 协议日志 + 自定义行为检测器 |
| Zeek 阻断 | 检测器生成 `source=zeek` 策略；执行器写 Suricata dataset |
| Coraza | CRS 4.25.2，拦截已生效；事件与会话可用 |
| 统一事件 | 已有 `collector/ingress_interface/traffic_direction/action/verdict` 等字段 |
| 置信度 | **不存在**统一置信度字段或分流逻辑 |
| LLM | `backend/llm/` 只有占位；无队列、无 client、无 worker |
| 阻断链 | Suricata 测试规则/动态 dataset 可用；但原生规则未做高置信度 IPS drop |
| 事件去重 | `event_id` 唯一，已有幂等写入 |

**结论**：规则、事件适配器、执行器都可以复用；真正缺失的是**平台置信度、事件分流、低置信度队列和原生规则的高置信度动作**。

---

## 2. 复用了什么

1. **Suricata 现有 10 条检测规则**：没有新增规则、没有重写签名；只把 5 条已验证的高置信度规则的 action 从 `alert` 改为 `drop`，`rev` 从 1 提升到 2。
2. **Zeek 现有 `realtime.zeek` 和 `policy_detector`**：没有新增 Notice 脚本，没有重复 Suricata 的签名检测。
3. **Coraza 现有 CRS 4.25.2**：没有改规则、没有重建测试链路；复用现有 `Caddy → echo` 和 CRS。
4. **统一事件适配器**：`parse_suricata/parse_zeek/parse_coraza` 和 realtime builders 继续使用。
5. **现有策略中心/执行器**：`Policy`、`PolicyEnforcement`、`SuricataDatasetExecutor` 继续使用；没有新建第二套阻断执行器。
6. **现有 event_id 幂等/去重**：没有更换事件 ID 方案。

---

## 3. 新增的最小实现

### 3.1 置信度分类器

新增 `backend/policy/confidence.py`，只做**平台置信度/分流**，不做检测：

| 引擎 | 原生命中 | 平台置信度 | 分流 |
|---|---|---:|---|
| Suricata | 5 条已验证规则且原生 `blocked/drop` | 0.95 | `auto_block` |
| Suricata | 高置信度规则但仍是 alert-only | 0.85 | `llm_review` |
| Suricata | SYN 扫描 9000101 | 0.60 | `llm_review` |
| Suricata | 其他未验证规则 | 0.55–0.80 | `llm_review` |
| Suricata | 动态执行原语 9000301/9000302 | 1.00 | `record`（避免策略→drop→告警→策略循环） |
| Coraza | 命中具体 CRS 规则且 `interrupted` | 0.95 | `auto_block` |
| Coraza | 只有 949110 聚合规则 | 0.80 | `llm_review` |
| Coraza | 命中但未拦截 | 0.70 | `llm_review` |
| Coraza | 无规则命中 | 0.05 | `record` |
| Zeek | 端口扫描 ≥20 个唯一端口 | 0.90 | `auto_block` |
| Zeek | DNS 异常 | 0.70 | `llm_review` |
| Zeek | 协议 telemetry | 0.05 | `record` |

阈值：`>=0.90 auto_block`，`0.50–0.90 llm_review`，`<0.50 record`。

**没有**直接使用 Suricata priority、Zeek Notice 类型或 Coraza anomaly score 作为统一置信度；这些原生字段仍保留在各引擎证据中。

### 3.2 事件字段与迁移

迁移 `0004_confidence_routing`：

- `security_events.confidence`
- `security_events.decision_route`（`auto_block/llm_review/record`）
- `security_events.analysis_status`（`not_required/queued/processing/completed/failed/skipped`）
- `analysis_requests` 表（事件 ID 唯一，状态、请求、响应、模型、prompt 版本）

### 3.3 低置信度 LLM 路径

- 新增 `/api/v1/analysis/requests`、`/api/v1/analysis/requests/{id}`；
- collector 和离线检测任务写事件后自动把 `llm_review` 事件入队；
- `backend/llm/client.py`：OpenAI-compatible 客户端，密钥只从环境变量读取；
- `backend/llm/worker.py`：可选 worker，只把 verdict 写入 `analysis_requests.response`，**不创建/执行策略**；
- 默认 `LLM_ENABLED=false`，未配置模型时不发起网络调用，队列保持 `queued`。

### 3.4 高置信度动作

- Suricata：5 条规则改为 `drop`（SID 9000102/9000104/9000105/9000106/9000108）；
- Coraza：继续使用 CRS 原生拦截，没有新增规则；
- Zeek：高置信度扫描生成 `source=zeek` 策略，走现有 executor → Suricata dataset；
- Suricata/Coraza 的高置信度事件不重复创建策略，避免同一攻击双重阻断。

### 3.5 检测器分流

`gateway/policy_detector/detector.py`：

- `port_scan` 达到阈值 → 0.90 `auto_block` → 创建策略；
- `dns_anomaly` → 0.70 `llm_review` → 只入队，不创建策略；
- 低置信度数据库失败时**不再 fallback 封禁**，只记录错误；只有高置信度才允许 fallback dataset。

---

## 4. 实际测试结果

### 4.1 Suricata 原生 DROP（实际阻断）

证据：[high-confidence-suricata.txt](../../evidence/phase4/high-confidence-suricata.txt)

```text
normal_http=200
sqli_http=FAIL
target_log_lines_before=0
target_log_lines_after=1
target_sqli_hits=0
EVE: SID 9000102 action=blocked
ips.blocked=1
```

- 正常请求 200；
- SQLi 请求失败；
- 目标端没有 SQLi 请求记录（只有正常请求 1 行）；
- EVE 记录 `action=blocked`；
- `ips.blocked=1`。

这是**实际阻断**，不是只看告警。

### 4.2 Zeek 高置信度行为阻断（实际阻断）

证据：[zeek-high-block.txt](../../evidence/phase4/zeek-high-block.txt)

```text
active_policy_id=3eeed759-a68a-40b6-a82b-c239e37129ff
post_policy_curl=FAIL
policy state=active, confidence=0.9, ttl=30
event confidence=0.9 route=auto_block
dataset lookup phase3_blocked ip 10.10.1.2 -> item found
```

- 25 端口 SYN 探测触发 Zeek 行为检测；
- 生成 0.90 置信度 `auto_block` 事件；
- 策略 active；
- dataset 命中；
- 客户端 curl 失败。

### 4.3 低置信度入 LLM 队列

证据：[final-routing.txt](../../evidence/phase4/final-routing.txt)、
[llm-worker-disabled.txt](../../evidence/phase4/llm-worker-disabled.txt)

```text
suricata llm_review queued = 1 (confidence 0.6, port_scan)
suricata auto_block = 1 (0.95, sql_injection)
zeek auto_block = 1 (0.9, port_scan)
suricata record = 6
zeek record = 31
duplicate_event_ids = 0
worker: {"status":"disabled","queued":1,"processed":0}
```

- 低置信度 Suricata SYN 扫描进入 `analysis_requests`；
- 没有为它创建策略；
- 普通 telemetry 为 `record`，不入队；
- LLM worker 未配置，队列保留，未伪造 verdict；
- 0 个重复 event_id。

### 4.4 Coraza 原生拦截与分流

证据：[coraza-status.json](../../evidence/phase4/coraza-status.json)、
[coraza-routing.json](../../evidence/phase4/coraza-routing.json)

当前 3 个实时请求：

| 用例 | HTTP | 结果 |
|---|---:|---|
| 正常 | 200 | 放行 |
| SQLi | 403 | 拦截 |
| XSS | 403 | 拦截 |

对现有真实 Coraza audit 记录分类：

```text
clean_normal_count=15 -> record
alert_only_count=1 -> llm_review
attack_count=28 -> auto_block（audit is_interrupted=true）
```

> 这 28 条来自历史真实 audit 记录；`http_status=403` 由 audit 的
> `is_interrupted` 推断，不是重新发了 28 个请求。当前 3 个实时请求
> 已单独验证 200/403/403；第一阶段 17 个请求也有实际 403 和目标端证据。

Coraza 规则/链路未修改。

### 4.5 Compose 实际部署

已重建 Compose backend 镜像并重启；entrypoint 自动执行：
`0002_detection_tasks -> 0003_realtime_gateway -> 0004_confidence_routing`。

真实 Coraza 请求经新 backend 处理：

| 用例 | HTTP | 路由 | 队列 |
|---|---:|---|---|
| 正常 | 200 | `record`，confidence 0.05 | 无 |
| `/phase2-alert`（pass/log） | 200 | `llm_review`，confidence 0.70 | 1 条 `queued` |
| SQLi | 403 | `auto_block`，confidence 0.95 | 无 |

证据：[compose-analysis-queue.json](../../evidence/phase4/compose-analysis-queue.json)、
[compose-event-routes.json](../../evidence/phase4/compose-event-routes.json)、
[compose-backend-build.txt](../../evidence/phase4/compose-backend-build.txt)。

> 重建前已存在的旧事件不会被回填 `confidence/route`；只有新事件带分流字段。
> 这是迁移兼容行为，不是分类失败。

### 4.6 回归

完整 lab 验收：

[acceptance-summary.txt](../../evidence/phase4/acceptance-summary.txt)

```text
16 PASS + 1 NOTE, 0 FAIL
数据库迁移到 0004
Suricata AF_PACKET IPS / 双向转发 / PASS / DROP
Zeek 实时日志 / 动态阻断 / TTL
DB 故障 spool / Zeek 故障 / Suricata fail-closed
离线 PCAP / Coraza 适配器回归
```

后端测试：58 passed（证据 `backend-tests.txt`）；前端 `vue-tsc + vite build` 通过（`frontend-build.txt`）。

---

## 5. 发现并修复的问题

1. **策略检测器对所有行为异常都建策略**：原 `confidence=0.7` 且 DNS 也封禁；现按 kind 分流，DNS 只入 LLM 队列。
2. **低置信度数据库失败时原逻辑会 fallback 封禁**：现在只有高置信度才 fallback，低置信度失败只记录，不误封。
3. **动态执行原语回灌造成循环**：9000301/9000302 是“已阻断”执行事件，不再进入 `llm_review`，改为 `record`。
4. **高置信度 Suricata 规则此前全是 alert**：只提升 5 条已验证规则为 drop，其他仍保持 alert。
5. **事件没有平台置信度**：新增字段和迁移，原生 severity/priority 保留不变。

---

## 6. 未实现/不能宣称

- **LLM 实际调用未发生**：`LLM_ENABLED=false`，没有 API key；只验证了入队和 disabled worker。不能宣称“LLM 已经研判”。
- **LLM verdict 未自动生成策略**：worker 只存响应，策略决策仍需后续实现；这是有意避免 LLM 直接执行。
- **Zeek Notice Framework 未启用**：现有项目没有 Notice 脚本，本阶段复用现有 behavior detector；不能宣称已使用 Notice。
- **物理双网卡/真实流量不在项目范围**：实验为 netns/veth；物理接入由部署方负责。
- **Coraza 生产 Web/HTTPS 未实现**：仍是 `Caddy → echo` 明文测试链路，不能宣称生产 Web 或 HTTPS 内容检测。
- **路径穿越/命令注入独立数据不足**：仍只有少量/无独立场景；相关 Suricata 规则保持 alert，未提升为 drop。
- **高置信度规则仅 5 条**：不是所有高危规则都阻断；其余走 alert/LLM。
- **多引擎同一攻击的语义去重**：只保证 event_id 唯一和“原生阻断不重复建策略”，没有跨引擎统一事件合并。
- **前端未增加分析队列页面**：API 已提供，页面未开发。

---

## 7. 最终判定

| 能力 | 状态 |
|---|---|
| 复用 Suricata/Zeek/Coraza 原生检测 | **已完成** |
| 平台置信度判断 | **已完成** |
| 高置信度 Suricata 实际 DROP | **已完成（实验）** |
| 高置信度 Zeek 行为联动阻断 | **已完成（实验）** |
| 高置信度 Coraza HTTP 拦截 | **已完成（独立测试链路）** |
| 低置信度进入 LLM 队列 | **已完成入队；实际 LLM 调用未配置** |
| 普通事件记录、不入 LLM | **已完成** |
| 重复事件/重复阻断 | **0 重复 event_id；未重复建策略** |
| 现有实时链路回归 | **16 PASS，0 FAIL** |
| 生产真实流量 | **未验收** |

**本阶段完成的是“原生规则复用 + 置信度分流 + 高置信度实际阻断 + 低置信度入队”的实验闭环，不是生产实时防御验收，也不是 LLM 已经完成研判。**
