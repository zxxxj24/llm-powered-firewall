# LLM 软件实施路线（V1.1 修订）

**日期**：2026-11-17
**范围**：纯软件；不包含物理网卡、硬件 bypass/HA、PCAP 捕获。
**状态**：计划；Step 0–2 尚未完成代码，Step 3 是核心里程碑。

---

## 0. 三条必须先固定的语义

### 0.1 `event_confidence` 与 `llm_confidence` 分开

| 名称 | 含义 | 产生者 | 用途 |
|---|---|---|---|
| `event_confidence` | 原始检测/行为事件置信度 | Suricata/Coraza/Zeek 行为检测器 + 平台分类器 | 决定 `auto_block` / `llm_review` / `record` |
| `llm_confidence` | LLM 基于上下文和证据作出的研判置信度 | LLM verdict | 决定策略中心是否接受 LLM 建议、是否需要人工复核 |

禁止：

- 把 LLM 的 0.95 写进 `event_confidence`；
- 用事件 0.65 冒充 LLM 置信度；
- 用 LLM 置信度重新驱动“事件分流”；
- 在报告里把两者混写成一个 `confidence`。

目标字段：

```text
security_events.event_confidence          # 原 confidence 的明确命名
analysis_requests.event_confidence        # 入队时冻结的事件置信度
analysis_requests.llm_confidence          # LLM 返回的置信度
analysis_requests.llm_verdict             # benign/suspicious/malicious/unknown
analysis_requests.verdict_reason / evidence_refs
```

兼容策略：

- 现有 `security_events.confidence` 先保留为 legacy 兼容列；
- 新代码/新 API 增加明确的 `event_confidence`；
- 迁移完成后再决定是否废弃 `confidence`，不在 Step 1 直接破坏旧客户端。

### 0.2 `pending` 不能直接执行

目标动态策略状态机：

```text
proposed
  ↓
pending
  ↓
validated
  ↓
approved
  ↓
active
  ↓
expired / revoked
```

含义：

| 状态 | 含义 | 执行器是否可见 |
|---|---|---|
| `proposed` | 引擎/LLM/人工提出建议 | 否 |
| `pending` | 策略中心已接收，等待校验 | **否** |
| `validated` | schema/白名单/范围/TTL/冲突校验通过 | 否 |
| `approved` | 获得自动授权或人工审批 | **是，只有 approved 可被领取** |
| `active` | 执行器成功下发并生效 | 是（用于 reconcile） |
| `expired/revoked` | 到期/撤销 | 否 |

**只有 `approved` 可以进入执行器；`pending` 绝不能被 `pending_policies()` 直接消费。**

当前代码实际情况：

- `gateway/policy_executor/executor.py:apply_pending()` 直接消费 `pending_policies()`；
- `backend/policy/service.py:pending_policies()` 查询 `state == "pending"`；
- 因此当前实现与上述目标状态机**不一致**，这是 Step 1 必须修复的代码缺陷，不只是文档措辞。

### 0.3 自动批准可以是策略中心的一部分

不要求每次人工审批：

- 满足自动授权条件（来源可信、置信度达标、范围仅源 IP、白名单通过、TTL 合法）时，策略中心可自动从 `validated` 转 `approved`；
- 不满足时保持 `pending`/`validated` 等待人工；
- 无论自动还是人工，**执行器只领取 `approved`**。

---

## 1. Step 0：基线收口

**目标**：确认当前代码/文档/迁移/测试一致，作为修改起点。

做：

- 启动 Docker Compose 和/或 lab；
- 验证迁移 head（当前 0005）；
- 跑 64 个后端测试；
- 跑 lab 16 项验收；
- 记录当前 `pending` 执行缺陷作为 Step 1 输入。

验收：

```text
64 tests passed
16 PASS + 1 NOTE
migration 0005
```

不写新功能。

---

## 2. Step 1：LLM 决策契约与状态机

### 2.1 LLM verdict schema

```json
{
  "analysis_id": "uuid",
  "event_ids": ["..."],
  "llm_verdict": "benign|suspicious|malicious|unknown",
  "llm_confidence": 0.0,
  "attack_type": "...",
  "severity": 0,
  "rationale": "...",
  "evidence_refs": ["event_id..."],
  "recommended_action": "allow|alert|block|review",
  "model": {"provider": "...", "name": "...", "version": "..."},
  "prompt_version": "...",
  "input_hash": "..."
}
```

校验：

- `llm_confidence` 0–1；
- `evidence_refs` 必须能在事件库找到；
- verdict 和 recommended_action 必须在允许枚举；
- 无证据/非法 JSON/超时 → 不生成策略。

### 2.2 事件置信度写入

- 事件入库时写 `event_confidence`；
- 入队时 `analysis_requests.event_confidence = event_confidence`（冻结）；
- LLM 返回后写 `analysis_requests.llm_confidence`；
- 两者在 API 响应和报告中分别命名。

### 2.3 策略状态机

迁移/代码：

- `policies.state` 增加 `proposed`、`validated`、`approved`；
- `pending_policies()` 改为 `approved_policies()`；
- executor 只消费 `approved`；
- `mark_applied` 从 `approved` → `active`；
- 校验函数完成 `pending → validated`；
- 授权函数完成 `validated → approved`（自动或人工）；
- `pending`/`validated` 对执行器不可见；
- 迁移历史数据：现有 `pending` 策略不能直接变成 `approved`；需要重新校验，或保持 `pending` 等待处理。

### 2.4 策略中心 LLM 入口

- 内部接口 `POST /internal/llm/verdicts` 或 service；
- 只接受 `source=llm`；
- `event_confidence` 与 `llm_confidence` 都记录；
- 不信任 LLM 的 `recommended_action`，由策略中心决定；
- 校验白名单/范围/TTL/冲突/去重；
- 生成 `pending`，校验后 `validated`，满足自动授权则 `approved`；
- **不直接调用 executor**。

### 2.5 验收

- 非法 verdict 拒绝；
- benign 不生成 block；
- malicious 只生成 `pending`，校验后才是 `validated/approved`；
- `pending` 执行器不可见；
- LLM 不能直接调用 executor；
- `event_confidence` 与 `llm_confidence` 不混用。

---

## 3. Step 2：只读工具层

工具：

- `get_event(event_id)`；
- `query_events`：时间/IP/端口/协议/原生 ID/事件类型，限制行数；
- `get_evidence(event_id)`；
- `get_timeline(ip, window)`。

限制：

- 只读；
- 最大返回行数、最大时间窗；
- 不允许 SQL/文件路径/shell；
- 证据路径限制在 DATA_ROOT/`/var/log`；
- 所有调用审计；
- 不能创建策略/执行。

验收：

- 注入/越权参数拒绝；
- 证据不存在返回不可用；
- 行数/超时限制生效。

---

## 4. Step 3：Stub LLM 闭环（核心里程碑）

**不接真实模型。** 使用明确标注的 `StubLLMClient`（测试桩，不叫真实 LLM）。

### 4.1 场景

```text
攻击源：192.168.10.20
目标服务：192.168.10.100:8080
其他正常 IP：192.168.10.30
```

步骤：

1. 正常 IP 访问目标服务成功；
2. 攻击源产生低置信度事件（`event_confidence` 0.60–0.89）；
3. 入队 `analysis_requests`；
4. Stub LLM 返回 `malicious`，`llm_confidence=0.95`；
5. 策略中心校验：白名单/范围/TTL/证据；
6. 自动授权 → `validated/approved`；
7. executor 只领取 `approved`，下发动态规则；
8. 攻击源后续访问失败；
9. **其他正常 IP 仍可访问**；
10. TTL 到期后攻击源恢复访问；
11. 撤销后恢复访问；
12. 全程记录 `event_confidence` 与 `llm_confidence` 两个值。

### 4.2 阻断证据要求

不能只看 curl 失败。必须同时记录：

- 策略状态：`approved → active`；
- `policy_enforcements`：executor/target/state/result；
- 执行器状态文件；
- Suricata dataset lookup（命中）；
- 规则命中/计数器；
- 目标端日志（攻击请求无记录）；
- 其他 IP 的对照成功日志；
- TTL/撤销后的恢复日志。

如果只有 curl 失败、没有执行器状态和目标端对照，不能判定为防火墙阻断。

### 4.3 失败场景

- Stub 超时/非法 JSON → 不生成策略，不阻断；
- Stub 返回 benign → 不阻断；
- 白名单 → 拒绝 block；
- `event_confidence <0.5` 不进入 LLM；
- LLM 失败不影响原有检测/阻断。

### 4.4 验收

- 只有 `approved` 策略实际生效；
- `pending` 不执行；
- 攻击源失败、正常 IP 成功、TTL/撤销恢复；
- 两个置信度字段分开记录；
- 64 tests + 16 lab PASS 回归。

---

## 5. Step 4：真实模型接入与单次评测

**先只做单次模型研判，不做 Agent 自主循环。**

做：

- OpenAI-compatible 模型；
- prompt v1；
- JSON schema；
- 超时/重试/成本/并发限制；
- 用现有 PCAP/标签构造评测集；
- 对比“规则 only”和“规则 + 单次 LLM”；
- 指标：precision/recall/F1、误报/漏报、延迟、成本、不可用率；
- 模型输出不直接执行，仍走策略中心。

验收：

- 模型不可用不影响检测/阻断；
- 评测可复现；
- 没有评测集不宣称“智能研判有效”。

---

## 6. Step 5：Agent 多轮工具调用

**与 Step 4 分开。**

做：

- 有界多轮（建议 3–5 轮）；
- 工具白名单；
- 停止条件；
- evidence 引用；
- 输出 schema；
- Prompt Injection 测试；
- 审计 model/prompt/input hash/tool trace/output；
- 失败降级。

验收：

- 不能无限循环；
- 不能越权；
- 能根据工具结果修正判断；
- 最终仍由策略中心授权。

---

## 7. Step 6：前端、运维与软件发布

做：

- 研判队列/结果页；
- 事件/证据/策略/执行联动；
- 工具调用轨迹；
- 监控指标；
- 认证/RBAC（按发布要求）；
- 软件打包/部署文档；
- 回归和发布检查。

不做：

- 物理网卡、交换机/TAP、硬件 bypass/HA；
- PCAP 捕获/滚动存储；
- HTTPS 解密（除非单独立项）。

---

## 8. 明确禁止

1. 不把 `event_confidence` 和 `llm_confidence` 混成一个字段。
2. 不让 `pending` 策略进入执行器。
3. 不把 Stub 结果写成真实 LLM 研判。
4. 不只凭 curl 失败宣称阻断。
5. 不在 Step 4 前做 Agent 自主多轮。
6. 不让 LLM 直接访问 DB/文件/shell/执行器。
7. 不把目标能力写成已实现。
