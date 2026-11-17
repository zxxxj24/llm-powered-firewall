# LLM-Powered Intelligent Firewall 软件需求规格说明书

**文档编号**：SRS-LLMFW-001  
**版本**：V1.1（软件范围修订版）  
**编写日期**：2026-11-17  
**文档状态**：目标需求基线；当前实现状态见第 8 节  
**修订说明**：基于 V1.0 修订，明确项目只交付软件；物理网卡/硬件设备/硬件 HA 不在项目范围；修正 LLM 现状、策略授权口径和可测试边界。

---

## 1. 引言

### 1.1 编写目的

定义 LLM-Powered Intelligent Firewall 的目标、功能、非功能、接口和验收基线，指导设计、开发、测试和部署。

### 1.2 项目背景

传统 IDS/IPS/WAF 依赖规则、特征和阈值，对已知攻击有效，但对规则未覆盖、上下文复杂、跨事件关联不足的可疑行为需要额外研判。

本项目用 Suricata、Zeek、Coraza 做检测，用统一事件模型做标准化，用置信度分流决定处理路径，用 LLM/Agent 对中间置信度事件做上下文研判，由策略中心统一校验，由软件执行器执行。

核心原则：

> 引擎负责检测，LLM 负责复杂研判，策略中心负责动态策略校验与授权，执行器负责动态策略执行。LLM 不直接拥有防御执行权限。

### 1.3 系统定位

**纯软件部署的 LLM 增强型智能威胁检测与响应平台。**

- 支持离线 PCAP 检测；
- 支持 Linux/VM/容器/WSL/netns 等软件环境中的在线检测实验；
- 不交付硬件安全设备；
- 不负责物理网卡、交换机、TAP、光模块、硬件 bypass 的选型和实施；
- 物理网络接入由部署方负责，项目提供软件能力和部署说明。

### 1.4 术语

| 术语 | 说明 |
|---|---|
| IDS/IPS | 入侵检测/防御系统 |
| WAF | Web 应用防火墙 |
| EVE JSON | Suricata 事件输出 |
| Flow ID | Suricata 流标识 |
| UID | Zeek 连接标识 |
| Transaction ID | Coraza HTTP 事务标识 |
| Telemetry | 网络行为观测数据，不是安全告警 |
| Agent | 具备受控工具调用和多轮研判能力的智能体 |
| LLM | 大语言模型 |
| CRS | OWASP Core Rule Set |
| TTL | 策略有效期 |

---

## 2. 总体描述

### 2.1 产品目标

1. 接入离线 PCAP 或软件网络环境中的流量。
2. 使用三个引擎独立检测。
3. 将引擎数据标准化为统一事件并持久化。
4. 根据平台置信度分流：`auto_block`、`llm_review`、`record`。
5. 对中间置信度事件进行 LLM 研判。
6. 允许 Agent 通过平台只读工具查询上下文和证据。
7. 将研判结论提交策略中心校验。
8. 通过软件执行器执行经授权的动态策略。
9. 提供事件、研判、策略、执行结果的可视化和查询能力。

### 2.2 用户角色（目标）

| 角色 | 职责 |
|---|---|
| 系统管理员 | 配置、引擎、策略、运行状态 |
| 安全分析人员 | 查看事件、研判结果、证据 |
| 安全运维人员 | 策略、执行结果、异常处理 |
| 观察用户 | 只读查看授权范围 |

当前版本尚未实现认证、RBAC、多租户；这些属于软件后续能力，不是硬件事项。

### 2.3 运行环境

- Linux / WSL2 / VM / Docker Compose；
- Python/FastAPI 后端；
- PostgreSQL；
- Vue/TypeScript 前端；
- Suricata、Zeek、Coraza；
- LLM API（目标，当前未配置）。

**不包含**：硬件设备、物理网卡驱动/固件、交换机/TAP、硬件 bypass、硬件 HA。

### 2.4 系统边界

**范围内**：

- 软件检测、解析、事件、查询、证据；
- 软件网络环境中的 L2 转发实验；
- 软件策略中心和执行器；
- LLM/Agent 软件链路；
- 软件部署脚本和文档。

**范围外**：

- 物理双网卡选型/接线/驱动/固件；
- 交换机、TAP、光模块、硬件 bypass；
- 硬件 HA/设备级冗余；
- 真实生产网络割接；
- 实时 PCAP 捕获和滚动存储；
- HTTPS 中间人解密；
- 认证/RBAC/多租户（后续软件能力，非本期）；
- LLM 直接执行阻断。

### 2.5 授权模型（关键）

采用两层：

1. **静态预授权层**：Suricata 原生 `drop` 规则、Coraza CRS 拦截；它们是经过人工审核的预授权动作，不经过每次策略中心审批。
2. **动态策略层**：Zeek 行为、LLM 研判、人工创建等动态策略；必须经过策略中心校验，并由动态执行器执行。

因此：

> 策略中心是**动态策略**的唯一授权点；不是所有原生静态动作的逐次审批点。

如果未来要求所有动作统一经过策略中心，需要单独设计并接受延迟/复杂度变化，不属于当前基线。

---

## 3. 功能需求

### FR-001 流量接入

1. 支持离线 PCAP 导入和检测。
2. 支持软件网络环境中的在线检测实验（netns/veth/容器）。
3. 离线与在线共用事件标准化/持久化。
4. 保留来源、采集器、任务信息。
5. 不实现物理 PCAP 捕获和滚动存储。
6. 不把硬件接入作为验收条件。

**当前**：离线 PCAP 已验证；软件 lab 在线链路已验证；物理网络接入为部署方外部事项。

### FR-002 Suricata 网络检测

1. 使用 Suricata 原生规则，不重建规则库。
2. 输出 EVE JSON。
3. 处理 Alert、Flow、DNS、HTTP、TLS。
4. 保留 `suricata_flow_id`。
5. 在支持 inline 的软件环境中执行 PASS/DROP。
6. Alert 与普通 telemetry 分开，telemetry 不当作告警。

**当前**：10 条规则，5 条 drop、5 条 alert；离线 7.0.11、实验 7.0.17；lab 已验证真实 SQLi 丢弃。生产镜像 7.0.11 仍需复测。

### FR-003 Zeek 网络行为分析

1. 处理 conn/dns/http/ssl 日志。
2. 保留 `zeek_uid`。
3. 使用现有行为检测器生成行为事件。
4. 行为事件进入统一事件/策略链路。
5. Zeek 不是 IPS，不返回 packet verdict。
6. 不把行为检测器描述为 Notice Framework。

**当前**：JSON 日志、行为检测、策略联动 lab 已验证；Notice Framework 未启用。

### FR-004 Coraza Web 防护

1. 使用 Coraza/CRS 检测和拦截明文 HTTP。
2. 保留 `coraza_transaction_id`。
3. 提取 method/host/uri/client/host/status/headers/body 长度等。
4. 可信代理转发地址必须显式配置；未配置时使用直接 peer。
5. 状态未知时记录 unknown，不伪造 403。
6. 不把测试反代描述为生产 Web/HTTPS 防护。

**当前**：CRS 4.25.2、明文 HTTP 403 已验证；目标 IP 在当前 Docker/Caddy 环境中常缺失；HTTPS 未实现。

### FR-005 统一事件

1. 解析三引擎事件。
2. 保留原始记录和来源。
3. 统一时间、类型、地址、端口、协议、风险。
4. 原生标识符独立：
   - `suricata_flow_id`
   - `zeek_uid`
   - `coraza_transaction_id`
5. `flow_id` 仅历史兼容，不作为跨引擎统一 ID。
6. 区分告警和 telemetry。
7. 支持持久化、查询、证据追溯。
8. event_id 唯一/幂等；不跨引擎合并事件。

**当前**：已实现；74 tests；迁移 0006（`0006_decision_contract`）。

### FR-006 置信度分流

必须区分两个置信度：

| 字段 | 含义 | 产生者 | 用途 |
|---|---|---|---|
| `event_confidence` | 原始检测/行为事件置信度 | 引擎 + 平台分类器 | 决定 `auto_block` / `llm_review` / `record` |
| `llm_confidence` | LLM 基于上下文和证据的研判置信度 | LLM verdict | 策略中心是否接受 LLM 建议、是否人工复核 |

禁止把 LLM 置信度写回 `event_confidence`，也禁止用 LLM 置信度重新驱动事件分流。

事件置信度精确规则：

```text
[0.90, 1.00] auto_block
[0.50, 0.90) llm_review
[0.00, 0.50) record
```

要求：

1. `event_confidence` 由平台分类逻辑产生，不使用单一引擎 severity/priority 代替。
2. `auto_block` 仅是路由结论；是否实际阻断还取决于原生动作/执行器/策略校验。
3. 高置信但仅有 alert 动作的 Suricata 规则不得直接宣称已阻断。
4. 中间置信度进入 `llm_review` 队列，并冻结 `analysis_requests.event_confidence`。
5. 低置信度只记录，不直接封禁。
6. 数据库故障时低置信度不得降级为封禁。
7. LLM 返回的 `llm_confidence` 独立保存，不与事件置信度混用。

**当前**：阈值和路由已实现；`security_events.event_confidence` 已新增并与旧列 `confidence` 同值写入（旧列保留兼容），`analysis_requests.event_confidence` 在入队时冻结；`analysis_requests.llm_confidence` / `llm_verdict` 由 verdict 入口独立写入，两者不互写（迁移 0006）。

### FR-007 LLM 智能研判 Agent（目标）

1. 接收 `analysis_requests`。
2. 读取事件摘要、原生 ID、证据引用。
3. 通过平台只读工具查询事件、时间线、同源/同目标行为、原始证据。
4. 支持有界多轮工具调用。
5. 输出结构化 verdict：verdict/`llm_confidence`/attack_type/severity/rationale/evidence_refs/recommended_action；不得复用事件置信度字段。
6. 不直接访问数据库、文件系统、shell。
7. 不直接执行防御动作。
8. 外部内容视为不可信，防 Prompt Injection。
9. 有最大轮次、超时、token/成本限制。
10. 输出必须 schema 校验；失败/超时降级，不影响检测/阻断。

**当前**：verdict schema 与策略中心入口已实现（Step 1）；有界只读工具层已实现（Step 2：`get_event` / `query_events` / `get_evidence` / `get_timeline`，行数/时间窗/证据字节均设上限并全量审计）；`StubLLMClient`（明确标注测试桩，`llm_provider=stub`）已跑通 verdict→策略中心的集成闭环（Step 3）；**真实模型调用与多轮 Agent 工具循环尚未实现**。

### FR-008 策略中心

1. 接收引擎/LLM/人工的处置建议。
2. 校验来源、`event_confidence`、`llm_confidence`、白名单、作用范围、TTL、去重/冲突。
3. v1 动态 block 仅支持源 IP；目的 IP/端口/协议范围明确拒绝。
4. 支持撤销、过期、执行审计。
5. LLM 结论不得绕过校验直接执行。
6. 静态原生规则属于预授权层，不逐次走策略中心。

动态策略状态机：

```text
proposed → pending → validated → approved → active → expired/revoked
```

- `pending`：等待策略中心处理，**执行器不可见**；
- `validated`：校验通过，未授权；
- `approved`：自动/人工授权，**只有 approved 可被执行器领取**；
- `active`：执行器成功下发并生效；
- `pending/validated` 绝不能直接进入执行器。

自动处置允许策略中心在满足条件时自动完成 `validated → approved`，不强制人工。

**当前**：策略中心支持源 IP、白名单、TTL、撤销、执行记录；状态机已按本节实现（`pending → validated → approved → active`，迁移 0006），执行器只领取 `approved`，`mark_applied` 拒绝非 `approved` 状态；LLM verdict 入口已实现（`POST /api/v1/internal/llm/verdicts`，只接受 `source=llm`，不信任 `recommended_action`，不直接调用执行器）。

### FR-009 软件执行器

1. 只接收策略中心 `approved` 的动态策略；`pending/validated` 不可执行。
2. 透明桥动态阻断使用 Suricata dataset。
3. Coraza 使用原生 CRS 拦截。
4. Zeek 行为策略通过现有执行器落 dataset。
5. nftables 仅作为主机栈/独立 L3 模式的可选执行器；不能阻断 AF_PACKET 已接管的转发帧。
6. 记录执行成功/失败/原因。
7. 不开发硬件 bypass/HA。

**当前**：Suricata dataset、Coraza 原生拦截、Zeek 策略执行已验证；nftables 非透明桥执行点。

### FR-010 查询与证据

1. 支持时间、source、event_type、src/dst IP、src/dst port、protocol、原生 ID、severity/label、collector、route 查询。
2. 未支持参数返回 422，不静默忽略。
3. `GET /events/{id}/evidence` 返回原始日志行或明确的不可用原因。
4. 证据路径限制在 DATA_ROOT/`/var/log`。
5. 不返回伪造内容。

**当前**：已实现并测试。

### FR-011 Web 管理

目标：总览、事件、详情、行为查询、LLM 研判、策略、执行记录、运行状态。

**当前**：已有事件/引擎/任务/策略页面；LLM 研判页未实现；认证未实现。

---

## 4. 非功能需求

### 4.1 性能

- 引擎检测不等待 LLM；
- LLM 异步，不阻塞转发；
- 查询分页、结果上限；
- 具体吞吐/延迟目标由目标软件环境压测确定，不在未测试前承诺。

### 4.2 可靠性

- 单引擎故障不破坏其他解析；
- DB 故障使用 spool；
- LLM 超时/失败不影响检测/阻断；
- 策略执行失败记录原因；
- 证据不可用明确反馈；
- inline 软件链路当前 fail-closed，HA 不在本期。

### 4.3 安全

- LLM 不直连 DB/文件/shell；
- LLM 不直接执行；
- 工具调用后端校验、只读、限行；
- 日志/HTTP/证据视为不可信；
- 策略必须校验；
- 可信代理显式配置；
- 证据路径限制；
- 密钥不入前端；
- 发送 LLM 前做数据最小化/脱敏（目标）。

### 4.4 可维护性

- 引擎独立；
- 统一事件与原生格式解耦；
- 查询/解析/执行职责分离；
- 配置管理；
- Alembic 迁移；
- 自动化测试。

### 4.5 可扩展性

支持新增引擎、协议、模型、执行适配器，不整体重构。

### 4.6 版本与兼容

必须记录并验证：

| 组件 | 当前生产/Compose | 当前实验 |
|---|---|---|
| Suricata | 7.0.11 | 7.0.17 |
| Zeek | 6.0.4 | 9.0.1 |
| Coraza | 4.25.2 | 4.25.2 |

未验证版本不得声称同等行为。

---

## 5. 外部接口

### 5.1 引擎

- Suricata：流量/PCAP → EVE JSON；
- Zeek：流量/PCAP → JSON 日志；
- Coraza：HTTP → audit/拦截结果。

### 5.2 后端 API

- `GET /api/v1/events`
- `GET /api/v1/events/{event_id}`
- `GET /api/v1/events/{event_id}/evidence`
- `POST /api/v1/detection/tasks`
- `GET /api/v1/detection/tasks`
- `GET/POST /api/v1/policies`
- `POST /api/v1/policies/{id}/revoke`
- `GET /api/v1/policies/{id}/enforcements`
- `GET /api/v1/analysis/requests`
- `GET /api/v1/analysis/requests/{id}`

LLM verdict 入口、Agent 工具接口为后续。

### 5.3 数据库

PostgreSQL 存事件、任务、策略、执行、分析队列；原始日志独立文件；不将完整 PCAP 写库。

---

## 6. 数据需求

统一事件至少包含：

`event_id`、`source`、`event_type`、`event_time`、`src_ip/src_port`、`dst_ip/dst_port`、`protocol`、`severity`、`label`、`action`、`confidence`、`decision_route`、`analysis_status`、`raw_ref`、`raw_data`、原生标识符。

网络行为数据：Suricata Flow/DNS/HTTP/TLS、Zeek conn/dns/http/ssl、Coraza HTTP 审计。

原始证据：文件独立保存，DB 存引用；不要求 PCAP 包入库。

---

## 7. 验收要求

### 7.1 检测/数据

- 三引擎输出可解析；
- 原生 ID 独立；
- Suricata 四类行为可持久化/查询；
- 统一事件查询/证据追溯；
- 证据缺失明确反馈；
- 不影响告警/阻断/分流。

### 7.2 软件实时实验

- 软件 netns/veth 双向转发；
- AF_PACKET IPS 实验 PASS/DROP；
- Zeek 行为联动；
- Coraza 明文 403；
- 16 项 lab 回归通过（当前证据）。

### 7.3 LLM（目标，尚未验收）

- 接收队列；
- 只读工具调用；
- 有界多轮；
- 结构化 verdict；
- 策略中心可拒绝；
- 不绕过执行器；
- Prompt Injection/超时/非法输出测试。

### 7.4 防御

- 动态策略经策略中心；
- 白名单/TTL/撤销/审计；
- 实际目标端验证；
- 静态原生动作与动态策略边界清晰。

---

## 8. 当前实现状态（2026-11-17）

**已实现/验证**

- 三引擎检测链路；
- 离线 PCAP；软件 lab 实时链路；
- Suricata AF_PACKET IPS lab PASS/DROP；
- Coraza CRS 明文拦截；
- Zeek 行为联动；
- 统一事件/原生 ID/查询/证据；
- 事件置信度分流/低置信度队列；
- 5 条 Suricata 原生 drop；
- 后端 88 tests；lab 16 PASS + 1 NOTE（NOTE 为证据目录说明，非缺陷）。

**已由 Step 1 解决（迁移 0006）**

- `security_events.event_confidence` 已落库；旧列 `confidence` 保留为兼容列，两者
  始终承载同一个“事件置信度”，不会写入 LLM 置信度；
- `analysis_requests.llm_confidence` / `llm_verdict` 已独立落库，与 `event_confidence` 分离；
- 执行器只消费 `approved`；`mark_applied` 拒绝非 `approved` 状态；Lab 证据
  `created_state` 已从 `pending` 变为 `approved`。

**仍待 Step 3**

- LLM verdict → approved 策略 → 动态执行器的端到端闭环尚未跑通（Stub 客户端未接入）；
- `llm_confidence ≥ 0.90` 的自动授权阈值目前只有单元测试覆盖，缺少端到端证据。

**已实现骨架、未生产**

- LLM client/worker；默认关闭；无模型调用；
- 策略中心动态源 IP 策略；LLM verdict 未接入；
- Compose 管理面；lab 数据面。

**未实现**

- LLM Agent/工具循环；
- LLM verdict→策略→执行；
- 前端 LLM 研判页；
- 认证/RBAC/多租户；
- HTTPS 解密；
- 实时 PCAP 捕获；
- 生产级性能/容量。

**明确不在范围**

- 硬件设备、物理双网卡、交换机/TAP、光模块；
- 硬件 bypass、硬件 HA；
- 物理网络割接和硬件验收。

---

## 9. 变更记录

| 版本 | 日期 | 变更 |
|---|---|---|
| V1.0 | 2026-11-17 | 初始需求基线草案 |
| V1.1 | 2026-11-17 | 明确纯软件范围；修正 LLM 现状；拆分静态/动态授权；修正置信度边界；移除硬件验收 |
