# 策略中心与 LLM 输入契约

**日期**：2026-11-16
**目的**：明确当前策略中心实际接受什么，以及为“规则处理明显攻击、LLM 处理不明显攻击”需要补齐的契约。
**结论先行**：策略 API 仍只接受**已经成形的策略命令**，不接受裸事件；本阶段已补上“事件置信度分流 + `analysis_requests` 低置信度队列 + 可选 LLM worker”，但默认未配置模型，实际 LLM 调用尚未发生。

> **2026-11-16 实施更新**：已实现 `backend/policy/confidence.py`、事件
> `confidence/decision_route/analysis_status` 字段、`analysis_requests` 表、
> `/api/v1/analysis/requests`、`backend/llm/client.py` 和 `worker.py`。
> `LLM_ENABLED` 默认 false；低置信度事件会入队，但不会伪造 LLM 结果。

---

## 1. 当前策略中心实际接受什么

### 1.1 HTTP API

唯一创建入口：

`POST /api/v1/policies`

请求体是 `PolicyCreate`（[backend/schemas/policy.py](../../backend/schemas/policy.py)）：

| 字段 | 类型 | 说明 |
|---|---|---|
| `name` | string | 策略名 |
| `action` | `block` / `alert` | 只有两种动作，没有 `review` |
| `ttl_seconds` | int | 30–86400 |
| `priority` | int | 1–1000 |
| `reason` | string | 自由文本 |
| `selector` | object | 源 IP 必填；目的 IP/端口/协议/方向字段存在 |
| `confidence` | float? | 只是元数据，**不参与自动分流/阈值判断** |

API 处理器（[backend/api/v1/endpoints/policies.py](../../backend/api/v1/endpoints/policies.py)）固定：

```python
create_policy_record(db, payload, source="api", created_by="api")
```

因此通过 HTTP API 创建的策略：

- `source` 永远是 `api`；
- 不能携带 `evidence_event_id`；
- 不能携带 `dedupe_key`；
- 不能声明“这是 Suricata/Coraza/LLM 的判断”；
- 不能提交 LLM 的结构化 verdict。

### 1.2 内部服务

`backend/policy/service.py::create_policy` 比 HTTP API 多接受：

- `source`；
- `created_by`；
- `evidence_event_id`；
- `dedupe_key`；
- `extra_whitelist`。

但 `source` 有白名单：

```python
POLICY_SOURCES = {"api", "zeek", "manual", "system"}
```

**没有 `suricata`，没有 `coraza`，也没有 `llm`。** 这意味着即使 LLM 组件现在想提交策略，也会被 `invalid_policy_source` 拒绝。

### 1.3 当前 v1 策略范围

`block` 动作必须满足（[backend/policy/service.py](../../backend/policy/service.py)）：

- 不允许 `dst_ip`；
- 不允许 `dst_port`；
- `protocol` 必须是 `any`；
- `direction` 必须是 `both`。

也就是说，当前真正可执行的封禁是：

```text
封禁某个源 IP 的全部流量，TTL 30–86400 秒
```

这对“明显扫描/暴力破解/SQLi 源”够用，但对 LLM 识别出的**单次 HTTP 请求、会话级、URL 级可疑行为**过粗：LLM 说“这个请求可疑”，当前策略中心只能封整个源 IP。

### 1.4 当前链路

```text
Suricata / Zeek / Coraza
        │
        ├── 事件 → 统一事件表（只记录）
        │
        └── Zeek policy_detector
                └── create_policy(source="zeek")
                        └── pending
                                └── executor → Suricata dataset
```

- Suricata 只产生告警事件，不直接创建策略；
- Coraza 只在测试链路中产生事件，不进入策略中心；
- LLM 没有调用点；
- 策略中心是“记录 + 授权 + 执行审计”层，不是检测/研判层。

### 1.5 LLM 现状

`backend/llm/__init__.py` 只有：

```python
"""Phase-4+ LLM client and prompt orchestration.

Reserved module boundary.  No LLM API is called in phase 1.
"""
```

没有：

- LLM provider/client；
- prompt 模板；
- 结构化 verdict schema；
- 超时/重试/降级；
- 模型/版本/prompt 版本审计；
- token/成本/限流；
- 人工复核队列。

---

## 2. 与项目定位的差距

项目定位：

> 规则匹配明显的攻击，直接由 Suricata/Coraza/Zeek 处理；  
> 不明显的攻击交给 LLM；  
> 策略中心统一做决策、授权、下发、审计。

当前差距：

| 定位要求 | 当前状态 |
|---|---|
| 明显攻击快速阻断 | 规则引擎可产生告警；Zeek 检测器可生成策略；但 Suricata/Coraza 没有策略入口 |
| 不明显攻击交给 LLM | **未实现**；没有分析请求/LLM verdict/调用链 |
| 策略中心统一决策 | 当前只是“接收已决策策略”；没有决策分流 |
| 规则与 LLM 协同 | 没有 confidence/tier 分流；`confidence` 仅存储 |
| LLM 结果可审计 | 无模型、prompt、输入哈希、输出 rationale |
| LLM 不直接执行 | 当前没有 LLM；未来也不应让 LLM 直接写 dataset |
| 细粒度处置 | 当前只能按源 IP 全域封禁，不能按请求/会话 |

---

## 3. 建议的目标输入契约

策略中心应接受三类**结构化输入**，而不是一段自然语言或一个裸策略。

### 3.1 输入 A：确定性规则判定

来源：Suricata、Coraza、确定性 Zeek 脚本、人工。

```json
{
  "kind": "deterministic_verdict",
  "source": "suricata",
  "event_ids": ["suricata:..."],
  "rule_hits": [
    {"sid": 9000102, "name": "SQLi UNION SELECT", "severity": 8}
  ],
  "verdict": "malicious",
  "confidence": 0.95,
  "attack_type": "sql_injection",
  "recommended_action": "block",
  "selector": {"src_ip": "198.51.100.77", "direction": "both"},
  "ttl_seconds": 300,
  "reason": "high-confidence existing rule"
}
```

策略中心可以直接按规则/阈值执行，不必等 LLM。

### 3.2 输入 B：待研判事件（交给 LLM）

来源：低置信度规则、异常行为、规则未命中但风险分高、上下文冲突。

```json
{
  "kind": "analysis_request",
  "event_ids": ["zeek:...", "suricata:..."],
  "features": {
    "rule_hits": [],
    "anomaly_score": 0.62,
    "http": {"method": "POST", "path": "/api/order", "status": 200},
    "behavior": {"unique_dst_ports": 7, "failed_logins": 3}
  },
  "question": "classify_attack",
  "allowed_verdicts": ["benign", "suspicious", "malicious", "unknown"]
}
```

这是**分析请求**，不是策略；不能直接下发封禁。

### 3.3 输入 C：LLM 研判结果

LLM 必须返回 JSON schema 校验后的对象：

```json
{
  "kind": "llm_verdict",
  "analysis_id": "...",
  "event_ids": ["..."],
  "verdict": "malicious",
  "confidence": 0.78,
  "attack_type": "business_logic_abuse",
  "severity": 7,
  "rationale": "短理由，引用事件字段，不包含未经验证的假设",
  "evidence_refs": ["event_id:..."],
  "recommended_action": "alert",
  "model": {"provider": "deepseek", "name": "...", "version": "..."},
  "prompt_version": "policy-v1",
  "input_hash": "sha256:...",
  "latency_ms": 1200
}
```

策略中心接收后做**二次决策**，不是无条件执行：

| 条件 | 策略中心动作 |
|---|---|
| 确定性高置信度规则 | 直接 `block` 或 `alert` |
| LLM `malicious` 且 confidence ≥ 阈值、severity ≥ 阈值 | `block`（仍需白名单/TTL/范围校验） |
| LLM `suspicious` 或 confidence 不足 | `alert` / `review`，不自动封禁 |
| LLM `benign` 但规则高置信度 | 以规则为准，记录冲突，人工复核 |
| LLM 超时/不可用/输出不合法 | 降级为规则判定或 `alert`，不能静默放行 |
| 源 IP 在白名单 | 拒绝 block |

---

## 4. 需要补的策略中心模型

当前 `Policy` 只有：

- `source`、`action`、`state`、`selector`、`ttl_seconds`、`priority`、`reason`、`confidence`、`evidence_event_id`、`dedupe_key`。

建议增加（迁移 `0004`）：

| 字段 | 用途 |
|---|---|
| `decision_tier` | `deterministic` / `llm` / `human` |
| `analysis_id` | 关联一次 LLM 研判 |
| `evidence_event_ids` | 多事件证据，而不是单个字符串 |
| `rule_hits` | 命中的 SID/规则名/severity |
| `model_provider` / `model_name` / `model_version` | 模型审计 |
| `prompt_version` | prompt 审计 |
| `input_hash` | 防止抵赖/复现 |
| `review_state` | `not_required` / `pending` / `approved` / `rejected` |
| `decision_reason_code` | 结构化原因，而不是自由文本 |
| `scope` | `source_ip` / `session` / `http_request` |

同时：

- `source` 增加 `suricata`、`coraza`、`llm`；
- `action` 增加 `review`（或单独 `review_state`）；
- `PolicyCreate` 增加 `evidence_event_id`/`dedupe_key`/`analysis_id`；
- 细粒度 selector 需要执行器支持，否则不要假装支持。

---

## 5. 建议的 API 分层

```text
POST /api/v1/analysis/requests       # 创建待研判事件，异步
GET  /api/v1/analysis/{analysis_id}  # 查询 LLM 状态/结果
POST /internal/llm/verdicts          # LLM 结果回写（schema 校验）
POST /api/v1/policies                 # 人工/确定性策略（现有）
POST /api/v1/policies/from-verdict    # 可选：把结构化 verdict 转策略
```

当前 `api_router` 只有 health/events/stats/detection/policies；
没有 analysis/llm 路由（[backend/api/v1/router.py](../../backend/api/v1/router.py)）。

---

## 6. LLM 安全与工程约束

1. **LLM 不直接执行**：只产出 verdict；策略中心/执行器是唯一写入点。
2. **异步**：LLM 延迟高于 inline；不能让数据包等待 LLM。
3. **不可信输入**：HTTP 载荷可能包含 prompt injection；事件字段作为数据，不作为指令。
4. **结构化输出**：JSON schema 校验；不合法就重试/降级。
5. **超时/限流/成本**：单事件 token 上限、并发上限、缓存相同 input_hash。
6. **审计**：模型、prompt 版本、输入哈希、输出、latency、人工复核。
7. **阈值校准**：LLM confidence 不能直接等同概率；需要标注集校准。
8. **白名单/范围/TTL**：LLM 不能绕过。
9. **冲突处理**：规则高置信度优先；LLM 与规则冲突要记录。
10. **降级**：LLM 不可用时回到规则/告警，不静默放行。

---

## 7. 建议的实施顺序

### 第一步：只改契约，不接真实模型

- 迁移 0004：增加 `decision_tier`、`analysis_id`、`rule_hits`、`evidence_event_ids`、`review_state` 等；
- `source` 增加 `suricata`、`coraza`、`llm`；
- 增加 `AnalysisRequest`/`LLMVerdict` schema；
- 增加一个 **NoopLLMClient**（返回 `unknown`/`suspicious`）用于测试；
- 规则高置信度 → 直接策略；低置信度 → analysis request（不执行）。

### 第二步：接真实 LLM

- provider/config（API key 只从环境变量读取）；
- prompt 模板 + JSON schema；
- 超时/重试/降级；
- 审计字段；
- 评测集（现有 PCAP 事件 + 人工标签）。

### 第三步：处置粒度

- 先做 `alert`/`review`（不自动封）；
- 再评估 `session`/`http_request` 处置；
- 最后才考虑自动 `block`。

---

## 8. 结论

当前策略中心接受的是：

> **一个已经决定好的策略命令**（名称、动作、源 IP、TTL、原因、可选 confidence），  
> 不是事件、不是规则上下文、不是 LLM 研判结果。

因此：

- 规则明显攻击 → 当前可以产生告警/Zeek 策略，但 Suricata/Coraza 还没有策略入口；
- LLM 处理不明显攻击 → **尚未实现**；
- 策略中心还不是“规则 + LLM”的仲裁层，只是策略记录/执行审计层。

要匹配项目定位，下一步应先补 **AnalysisRequest / LLMVerdict / 决策分流**，而不是直接让 LLM 调用执行器。

> 本阶段已实现第一半：`confidence/decision_route`、`analysis_requests` 队列、
> LLM client/worker 骨架；`PolicyCreate` API 仍未改变，LLM verdict 也还没有
> 自动转换成策略。下一阶段是把 verdict 审核与策略决策接上。
