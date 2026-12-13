# LLM 增强型实时威胁检测与阻断系统设计方案

**版本** V1.1 · 2026-12-02\
**用途** 工程实现、隔离实验验收、创赛演示和论文实验。\
**状态** 实施设计。文中参数是首轮 Lab 初值，新增模块、SQL 迁移及动作均需按第 10 节验收。

开发依赖、代码落点和逐项验收见[实施计划](../development/VERIFIED_FIREWALL_IMPLEMENTATION_PLAN.md)。

## 1. 产品目标与范围

首发保护自建 Web 服务。Coraza/CRS 在 HTTP 入口同步处理已授权规则。需要补充判断的行为告警异步进入队列，由应用用固定 PostgreSQL 查询生成脱敏摘要，LLM 提出继续观测、限速或挑战建议。Zeek 作为可选的旁路上下文来源。已验证的 Suricata L2 能力保留为网络基线，整 IP 封禁留给可独立核实的直接源人工应急处置。

**异步语义。** 请求 A 入队以后，请求 A 与同源后续请求继续按当时已生效的规则处理。请求 B 不等 A 的模型结果。策略只对生效之后到达执行点的流量产生作用。论文中的处置召回应区分是否在仍有后续活动时生效。

**首个交付。** 使用 Linux 或 WSL2 的隔离 netns/veth，团队控制客户端、共享出口和目标服务。模拟请求必须实际通过网关与目标服务，标签由生成清单和目标侧记录独立提供。整个方案通过验收后，再部署自有服务。首个软处置场景为可疑请求与正常访问共用同一出口，并且在同一个业务服务上有不同的会话。低速探测用于检验时序上下文；认证异常只有在应用日志能提供真实登录结果和关联标识后才列为验收场景。

**范围和兼容。** 保留离线 PCAP 导入检测、在线软件网关和现有事件查询。二层网关负责双向转发，管理口独立。硬件接入由部署方负责。实时 PCAP 捕获、HTTPS 解密、HA 和生产级认证/RBAC 暂未实现。应在实际部署的引擎版本上重跑相应的检测与执行验收。

| 能力 | 仓库已存在的基线 | 本方案落地 |
|---|---|---|
| 网络检测与执行 | Suricata AF_PACKET IPS、Zeek 镜像观测、Coraza 测试反代，动态封禁使用 Suricata dataset | 复用现有 L2 转发与检测规则。将会话级动作放到受保护服务的 HTTP 执行点 |
| 事件与模型 | PostgreSQL 统一事件、分析队列、单事件 LLM 调用 | 固定 SQL、覆盖度、摘要契约、截止时间和受控并发 |
| 策略 | 审批状态机、源 IP TTL、撤销、执行审计 | 引入确定性复核、可信归因和 HTTP 策略状态，关闭旧模型自动封禁入口 |
| 验收 | 单次真实模型到源 IP 阻断闭环，200 条合成 HTTP 请求分类基线 | 实际限速、共享出口隔离、人机验证、防误封、TTL 与端到端延迟验收 |

现有证据见 [隔离 Lab 验收](../evidence/phase3/summary.txt)、[真实模型闭环](../evidence/step4/real-closure-20261117-204031.txt)和[单请求评测](../evidence/step4/eval-20261117-130429.md)。双向拓扑、接口配置和故障行为见[网关部署手册](../../gateway/README.md)。

## 2. 系统架构与请求路径

蓝色表示已有 Lab 基线组件，橙色表示本方案新增或改造的路径。绿色表示业务结果或目标端验证。虚线表示遥测。首发流程图覆盖同步规则和会话处置，人工 IP 应急见第 6.2 节。

~~~mermaid
---
config:
  theme: base
  themeVariables:
    fontFamily: '"Microsoft YaHei", "Noto Sans CJK SC", sans-serif'
    fontSize: 15px
    lineColor: '#607187'
    edgeLabelBackground: '#ffffff'
    clusterBkg: '#f8fafc'
    clusterBorder: '#cbd5e1'
  flowchart:
    curve: linear
    nodeSpacing: 34
    rankSpacing: 49
---
flowchart TB
  subgraph LIVE["① 数据面 · 当前请求按已生效规则处理"]
    client(["入站请求"]) --> native["流量入口<br/>部署 L2 网关时由 Suricata 先检查"]
    native -->|"网络规则拦截"| denied["当次请求被阻断"]
    native -->|"通过，进入受保护 Web 服务"| waf["Coraza WAF / CRS<br/>按预授权 HTTP 规则检查"]
    native -->|"其他通过检查的流量"| upstream["正常转发"]
    waf -->|"原生规则拒绝"| denied
    waf -->|"通过"| guard{"ASGI · 执行点 A<br/>匹配已加载的服务与会话控制"}
    guard -->|"无需限制或验证通过"| handled["业务处理器收到请求"]
    guard -->|"令牌不足或需要验证"| limited["429 限速或 403 挑战<br/>本次不进入业务处理器"]
  end

  subgraph INTAKE["② 观测与分流 · 不等待模型"]
    capture["Coraza 审计 / 可信应用观测<br/>可选 Suricata EVE、Zeek 旁路日志"]
    capture --> pg["统一事件与原始引用入 PostgreSQL<br/>数据库故障时先写本地暂存"]
    pg --> route{"按原生动作、证据和置信度分流"}
    route -->|"遥测、执行事件、原生处置结果"| record["记录和关联证据"]
  end

  subgraph REVIEW["③ 待研判告警 · 异步软处置"]
    queue["Worker 有界领取<br/>排队、查询和推理共享截止时间"]
    queue --> summary["固定 SQL 按观测域和时间窗聚合<br/>生成带覆盖标记的脱敏摘要"]
    summary -->|"摘要可用"| model["云端或本地 LLM<br/>只接收摘要并返回结构化建议"]
    summary -->|"缺失、超时或必要数据不足"| watch["继续观测或转人工<br/>记录原因，保持已有规则"]
    model -->|"allow 或 monitor"| nochange["关闭告警或继续观测<br/>不新增控制"]
    model -->|"无效、超时或引用不符"| watch
    model -->|"rate_limit 或 challenge"| soft{"策略中心复核证据、时效和会话<br/>共享出口只允许控制可归因会话"}
    soft -->|"复核不通过"| watch
    soft -->|"复核通过"| sa["批准 HTTP 控制<br/>初始 TTL 10 分钟"]
    sa --> se["执行点 A · ASGI 加载策略<br/>Redis 令牌桶或浏览器挑战"]
  end

  subgraph RESULT["④ 独立验证与生命周期"]
    proof["独立核对目标端日志和正常对照<br/>关联审批、执行及请求 ID"]
    proof --> stop["持续观测、TTL 到期或主动撤销<br/>检查移除与访问恢复，留存审计"]
  end

  native -.-> capture
  waf -.-> capture
  handled -.-> capture
  route -->|"模糊、仍需处置"| queue
  se --> proof

  classDef baseline fill:#e8f1fd,stroke:#6190cf,color:#142b4c;
  classDef target fill:#fff4e8,stroke:#cb8d43,color:#4a2e15;
  classDef result fill:#e8f6ef,stroke:#5f9c7e,color:#163c2d;
  classDef neutral fill:#f1f5f9,stroke:#94a3b8,color:#26384a;
  class native,waf,capture,pg,record baseline;
  class guard,queue,summary,model,soft,sa,se target;
  class handled,upstream,limited,denied,proof,stop result;
  class client,route,watch,nochange neutral;
~~~

**数据面**负责当前流量的通过、丢弃或响应。Web 路径由 Coraza 执行预授权 HTTP 规则，ASGI 中间件执行已验证的会话控制。第一版需控制目标服务或能在其入口集成中间件，业务端口只接受受控反代或测试网段的连接。需要网络层保护的部署可继续接入 Suricata L2 网关，其动态网络执行点仍是 dataset。通用 TCP、HTTPS 透传和未接入的第三方服务使用已有网络动作或记录观测。受管 TCP 的新连接限速需要在实际经过的代理上单独部署和验收。

**控制面**负责采集、SQL、模型、审批和审计。HTTP 中间件查询短时本地策略快照，只有命中限速策略才访问 Redis 计数。首发软处置依赖 Coraza 与可信应用会话观测，Zeek 正常采集时为模型补充网络视角。无 Zeek 的部署仍可按已有 HTTP 字段进行研判，将缺失的网络统计标为不可用。模型任务与数据面的连接建立和包处理分开。

~~~mermaid
sequenceDiagram
  participant U as 客户端
  participant G as 网关与业务入口
  participant W as 异步研判 Worker
  participant P as 策略中心
  U->>G: 请求 A
  G-->>U: 按已有策略处理 A
  G-->>W: 发布已采集的待研判告警
  U->>G: 同源请求 B
  G-->>U: 按当时已有策略处理 B
  W->>P: 提交限速或挑战建议
  P->>G: 已验证的新控制生效
  U->>G: 同源请求 C
  G-->>U: 如匹配新控制，限速或发起验证
~~~

| 可信边界 | 允许携带的数据 |
|---|---|
| 采集器 → PostgreSQL | 现有统一事件、受控来源标识、时间、网络元数据和证据引用。原始证据留在受控区 |
| 研判 Worker → 模型 | 枚举、布尔值、限长数字和每次研判的特征编号。保留脱敏后的规则族或编号别名 |
| 策略中心 → 执行点 | 经验证的 IP 或内部会话键、服务范围、限额、TTL、版本和策略 ID |
| 目标端 → 验收记录 | 请求相关 ID、业务处理器是否收到、独立访问日志、响应和时间。目标端验证来自目标或专门的 Lab 探针 |

## 3. 告警分流与源地址归因

现有分类逻辑在 [confidence.py](../../backend/policy/confidence.py)。现有数值分流在 0.90 和 0.50 设界，但原生动作和分流字段应同时保留。原生告警记录无实际 drop 时，界面显示告警或候选。现有 dataset 执行规则 SID `9000301`、`9000302` 生成的是执行侧事件，应记录并关联策略，避免回流成新封禁建议。

| 输入 | 处置 |
|---|---|
| 已预授权静态规则实际命中 | 引擎直接执行该条规则，保留原生动作和目标端验证 |
| 已识别的普通遥测 | 入库作为上下文 |
| 非高置信且需要处置的告警 | 进队列，采集证据，模型建议只可进入软处置路径 |
| Zeek 行为证据 | 保存为旁路观测及可关联证据。首发可用于 HTTP 研判的补充上下文 |
| 运维发起的直接源封禁申请 | 策略中心校验证据引用、对象和封禁范围。满足第 6.2 节条件时可启用网络应急能力 |

### 3.1 谁是直接攻击源

在策略中心维护 `source_attribution`，包含 `observation_domain`、`ip`、`kind`、`provenance`、`valid_until` 和版本。来源类型为 `direct`、`shared`、`protected`、`unknown`。

- `direct` 需要有效的来源证明。在 Lab，由拓扑清单绑定受控客户端原始地址，并验证所选接口位置能看到 NAT 之前的真实源。自有服务试点可使用受信任的资产或地址绑定记录，带有效期和责任来源。仅仅未出现在代理清单中的地址保持 `unknown`。
- 已知代理池、共享出口、受信任反代或共享网段归为 `shared` 或 `protected`。受保护地址和共享归因优先于直接源候选。
- 网关以采集点实际观察到的源地址作为网络执行键。应用只在连接对端属于显式信任的反代时读取该反代重写的来源字段。外部请求自带的转发头、会话头在入口处清除或重写。
- HTTP 会话键采用业务应用已验证的登录会话或入口签发的随机签名 Cookie。使用服务端 HMAC 得到内部会话键，绑定 `service_id`。只依据同一 IP 下的观测无法选定共享出口内的会话，继续观测即可。会话身份被篡改、过期或关联存在多义时，无法产生有目标的软策略。

### 3.2 L2 封禁范围

现有 [dataset 规则](../../gateway/suricata/phase3-enforcement.rules)分别匹配 `ip.src` 和 `ip.dst`。因此“封源 IP”指**用已验证的攻击源地址作为地址键，双向阻断这个地址的流量**。执行范围覆盖桥接链路，无法按服务、账号或会话收窄。对共享出口的自动动作限定在 HTTP 会话级。

## 4. PostgreSQL 上下文实现

### 4.1 数据来源与迁移

统一事件分别保留 `suricata_flow_id`、`zeek_uid`、`coraza_transaction_id`。旧 `flow_id` 仅供兼容。仍按事件 ID 保持采集幂等与证据追溯。数据库暂不可用时，现有采集器先将记录写入本地暂存文件，恢复连接后补写。

保留 PostgreSQL 16、SQLAlchemy 2 和 Alembic。迁移 `0006_decision_contract` 是现有基线。新增字段时先允许空值，再让在线适配器填充并监控覆盖。无明确采集域的历史行可读，禁用其自动处置资格。

| 表或字段 | 来源与用途 |
|---|---|
| `security_events.observation_domain` | 填充采集域，例如一个受管网关观察点。禁止不同网段重叠地址跨域聚合 |
| `security_events.event_time / ingest_time` | 分别表示引擎观测和采集可见时间。采用 UTC，并按观测点记录采集心跳、最近记录和断档 |
| `security_events.src_ip / dst_ip / dst_port` | 采集时规范化 IPv4/IPv6 文本。连接计数以同一观察点的 Zeek `network_connection` 为权威来源，避免把 EVE 与 Zeek 重复计为两条连接 |
| `security_event_rule_hits`（新） | 在事件写入事务内写 `event_id`、`engine`、`rule_key` 和经配置映射的 `rule_family`。唯一键为三元组 `(event_id, engine, rule_key)`。Suricata SID、Coraza CRS ID 和 Zeek 行为名分别使用各自命名空间 |
| `service_observations`（新） | 受保护应用的内部观测流。最少带 `request_id`（服务内唯一）、`service_id`、`session_key`、`observed_at`、`ingest_time`、`status_code`、`path_key` 及可用的认证结果枚举。`path_key` 由服务端规范化路径后计算 HMAC，不保留查询串。只接受受信任生产者，禁止由请求头声明结果 |
| `analysis_contexts`（新） | 每个 `analysis_id` 固定一个受版本控制的摘要，保存特征值、SQL 版本、截止点、覆盖信息和摘要哈希。内部另存从特征到证据快照的关联 |

`Zeek conn.log` 通常在连接结束或会话过期后才形成记录。`event_time` 代表连接相关时间，`ingest_time` 决定数据库何时可见。首版不能把缺少连接记录直接解释成近期没有连接。目标 IP 的“访问来源数”是当前观测域内去重的源地址数，指标不推断物理主机数量。

### 4.2 固定查询与窗口

以告警 `event_time` 为事件截止点 `anchor_at`。首轮快窗 5 分钟，历史窗 30 分钟。Worker 在领取时从数据库取 `snapshot_at`，随后以同一个只读、`REPEATABLE READ` 的事务运行固定查询。每条查询同时限制 `event_time ∈ (window_start, anchor_at]` 与 `ingest_time ≤ snapshot_at`。数据库只读账号只读授权的特征投影和聚合所需表，不能查询原始载荷列。提交后再由 Worker 专用写入权限保存摘要，模型调用在事务外执行。

下面的三条 PostgreSQL 语句以 SQLAlchemy `text()` 的绑定参数表示。`observation_domain` 和规则命中表是上述迁移后的目标结构。`scan_limit` 取总行预算加一，`top_k` 默认 10。上一层根据数据库实际返回的行数和心跳决定覆盖标志。

~~~sql
-- Q1: source destination-port distribution and total observed connections
WITH recent AS MATERIALIZED (
    SELECT dst_port, protocol
    FROM security_events
    WHERE observation_domain = :domain
      AND source = 'zeek' AND event_type = 'network_connection'
      AND src_ip = :src_ip
      AND event_time > :window_start AND event_time <= :anchor_at
      AND ingest_time <= :snapshot_at
    ORDER BY event_time DESC, event_id
    LIMIT :scan_limit
), buckets AS (
    SELECT protocol, dst_port, count(*) AS connection_count
    FROM recent
    WHERE dst_port BETWEEN 1 AND 65535
    GROUP BY protocol, dst_port
)
SELECT (SELECT count(*) FROM recent) AS observed_rows,
       (SELECT count(*) FROM recent WHERE dst_port BETWEEN 1 AND 65535) AS rows_with_port,
       (SELECT count(DISTINCT dst_port) FROM buckets) AS unique_destination_ports,
       COALESCE((
           SELECT jsonb_agg(to_jsonb(x) ORDER BY x.connection_count DESC, x.dst_port, x.protocol)
           FROM (
               SELECT protocol, dst_port, connection_count
               FROM buckets
               ORDER BY connection_count DESC, dst_port, protocol
               LIMIT :top_k
           ) AS x
       ), '[]'::jsonb) AS top_ports;
~~~

~~~sql
-- Q2: target popularity as observed unique source addresses
WITH recent AS MATERIALIZED (
    SELECT src_ip
    FROM security_events
    WHERE observation_domain = :domain
      AND source = 'zeek' AND event_type = 'network_connection'
      AND dst_ip = :dst_ip
      AND event_time > :window_start AND event_time <= :anchor_at
      AND ingest_time <= :snapshot_at
    ORDER BY event_time DESC, event_id
    LIMIT :scan_limit
)
SELECT count(*) AS observed_rows,
       count(src_ip) AS rows_with_source,
       count(DISTINCT src_ip) AS distinct_source_ips
FROM recent;
~~~

~~~sql
-- Q3: rule history for the candidate source in the same observation domain
WITH candidate_events AS MATERIALIZED (
    SELECT event_id
    FROM security_events
    WHERE observation_domain = :domain AND src_ip = :src_ip
      AND event_time > :window_start AND event_time <= :anchor_at
      AND ingest_time <= :snapshot_at
    ORDER BY event_time DESC, event_id
    LIMIT :scan_limit
), counts AS (
    SELECT h.engine, h.rule_key, count(*) AS match_count
    FROM candidate_events AS e
    JOIN security_event_rule_hits AS h ON h.event_id = e.event_id
    WHERE h.rule_family = :rule_family
      AND NOT (h.engine = 'suricata' AND h.rule_key IN ('9000301', '9000302'))
    GROUP BY h.engine, h.rule_key
)
SELECT (SELECT count(*) FROM candidate_events) AS observed_rows,
       COALESCE((
           SELECT jsonb_agg(to_jsonb(x) ORDER BY x.match_count DESC, x.engine, x.rule_key)
           FROM (
               SELECT engine, rule_key, match_count
               FROM counts
               ORDER BY match_count DESC, engine, rule_key
               LIMIT :top_k
           ) AS x
       ), '[]'::jsonb) AS top_rule_hits;
~~~

候选索引使用 `(observation_domain, src_ip, event_time DESC, event_id)` 和 `(observation_domain, dst_ip, event_time DESC, event_id)`。开始开发先在 PostgreSQL 16 用真实分布的数据运行 `EXPLAIN (ANALYZE, BUFFERS)`，按查询计划决定是否为 Zeek 连接加部分索引。SQL 的行预算限制计算结果输入，数据库自身还需 `statement_timeout` 保护实际查询成本。行数达到探测上限时记为 `truncated`，返回的计数只视为下界。数据源健康、窗口有采集覆盖且零条才记为观测值零，缺字段、断档和失联分别记为 `missing`、`partial`、`stale`。

### 4.3 共享出口内的会话特征

HTTP 软处置还需要服务自身的会话证据。Lab 由目标服务在处理完成后写出结构化观测，通过受控采集器入库。首轮只在配置了 Lab 触发器的服务启用一条弱信号：同一可信会话在最近 60 秒内至少 4 次 `404`，涉及至少 3 个不同路径键。它只创建待研判告警，不触发封禁或代替现有引擎。入队携带同服务的可信会话引用和窗口截止点。阈值在评测开发集调整，保留正常缺失资源与巡检作为反例。

热路径索引使用 `(service_id, session_key, observed_at DESC, request_id)`。Q4 输出是软处置条件的一部分，源 IP 聚合只能作为背景特征。

~~~sql
-- Q4: corroborating observations from a single trusted service session
WITH recent AS MATERIALIZED (
    SELECT status_code, path_key
    FROM service_observations
    WHERE service_id = :service_id AND session_key = :session_key
      AND observed_at > :window_start AND observed_at <= :anchor_at
      AND ingest_time <= :snapshot_at
    ORDER BY observed_at DESC, request_id
    LIMIT :scan_limit
)
SELECT count(*) AS observed_rows,
       count(*) FILTER (WHERE status_code = 404) AS not_found_count,
       count(DISTINCT path_key) FILTER (WHERE status_code = 404) AS distinct_not_found_paths,
       count(*) FILTER (WHERE status_code BETWEEN 200 AND 299) AS success_count
FROM recent;
~~~

## 5. 异步任务与模型契约

### 5.1 候选领取和时间预算

复用 `analysis_requests.event_id` 的唯一约束。告警处理与入队同事务，幂等插入。保留现有状态枚举，新增 `contract_version`、`deadline_at`、`claim_token`、`lease_until`、`attempts`、`decision_action` 和 `failure_reason`。旧记录继续可查，启动新版时只领取明确标记新版契约的任务。不要把历史模型 verdict 重新下发。

Worker 在短事务中按创建时间领取一条任务，PostgreSQL 用 `FOR UPDATE SKIP LOCKED` 跳过其他 Worker 持有的行。领取后立即提交，再读取摘要或调用模型。每个工作槽一次领取一条，首轮并发 4，按 PostgreSQL 和模型配额压测调整。回写需同时匹配 `analysis_id`、`claim_token` 和当前状态。旧领取者、晚到响应与过期策略在入库或下发前被拒绝。租约到期可由新 Worker 领取仍有预算的任务；已过截止时间的任务转 `skipped`，记录 `deadline_exceeded`。

~~~sql
-- Q5: acquire one worker lease and return its fencing token
WITH next_job AS (
    SELECT analysis_id
    FROM analysis_requests
    WHERE contract_version = 'decision-v2'
      AND deadline_at > CURRENT_TIMESTAMP AND attempts < 2
      AND (status = 'queued' OR (status = 'processing' AND lease_until <= CURRENT_TIMESTAMP))
    ORDER BY created_at, analysis_id
    LIMIT 1
    FOR UPDATE SKIP LOCKED
)
UPDATE analysis_requests AS job
SET status = 'processing',
    attempts = job.attempts + 1,
    claim_token = :claim_token,
    lease_until = LEAST(job.deadline_at, CURRENT_TIMESTAMP + INTERVAL '6 seconds'),
    updated_at = CURRENT_TIMESTAMP
FROM next_job
WHERE job.analysis_id = next_job.analysis_id
RETURNING job.analysis_id, job.event_id, job.claim_token, job.deadline_at;
~~~

回写事务锁定任务行并核对 `lease_until`、`deadline_at` 与领取令牌，使过期 Worker 无法写审计结果或创建策略。到期清理只改符合期限的任务。已用完领取次数的任务按 `attempts_exhausted` 结束。模型端重试仍受总截止时间和短租约约束。

| 初始预算 | 数值与规则 |
|---|---|
| 告警入库到可接收结论 | 8 秒，计入排队。服务端如实记录逾期，即便模型最终成功也不得用于自动处置 |
| SQL | 每语句 250 ms，上下文组装阶段最多 700 ms。每个窗口最多读取预算 5,000 行再加一行检测截断 |
| 模型 | 单次推理总等待至多 4 秒且受剩余预算限制。默认一次，只有瞬时错误且有足够预算时才可重试一次 |
| 控制分发 | HTTP 节点每 500 ms 拉取，快照 2 秒到期。资格和策略 TTL 校验仍在每次使用时执行 |

这些值是压测起点。监测时钟偏差，跨主机时间戳统一 UTC，单进程阶段耗时用单调时钟。如果仅数据库可用而模型超时，系统仍按既有检测和业务策略处理请求，并记录 `model_timeout`。

### 5.2 模型输入与输出契约

应用基于 Pydantic 严格类型生成 JSON，字段白名单校验在发送前与测试中均生效。数字用范围约束，所有特征列表有限长。云端默认仅收到一次研判可用的特征别名。真实 IP、账号、会话键、原始日志、路径、原始规则描述和自定义元数据全部留在本地。示例数字用于说明接口。

~~~json
{
  "schema_version": "context-v1",
  "traffic_class": "transport",
  "alert_family": "network_probe",
  "actor_kind": "shared",
  "features": [
    {"id": "F01", "name": "source_unique_destination_ports", "value": 9, "window_s": 300, "coverage": "complete"},
    {"id": "F02", "name": "target_distinct_source_ips", "value": 32, "window_s": 300, "coverage": "complete"},
    {"id": "F03", "name": "related_rule_hits", "value": 2, "window_s": 1800, "coverage": "partial"}
  ]
}
~~~

首个协议输出为 `allow|monitor|rate_limit|challenge`。`allow` 结束本次研判，保留已有策略。`monitor` 继续观测。`rate_limit` 和 `challenge` 进入软处置资格校验。`block` 作为旧协议动作保历史可读。新版模型响应里的 `block`、任意额外字段、无效证据编号和自由格式响应一律进入 `invalid_model_output`。模型输出里的理由只用于显示和审计。有效响应示例：

~~~json
{
  "action": "rate_limit",
  "reason": "同源端口分布异常，规则命中记录仍有缺口，建议短时降低请求速率。",
  "feature_refs": ["F01", "F03"]
}
~~~

模型示例仅展示格式。这个传输层样例若没有可信的服务会话或来源绑定，验证器会将动作降为 `monitor`。输入摘要用固定序列化方法生成哈希，由后端绑定到 `analysis_id`。一条请求只有一个合法摘要，模型不接触数据库或工具。云模型和本地模型实现同一 `analyze(summary, deadline)` 接口，复用现有 OpenAI 兼容 HTTP 适配思路。允许的云端点通过部署配置固定，隔离实验可启用，真实环境依其数据规则选择云端、本地或停用模型。停用模型时保留已有检测、人工处置和独立确定性路径。

## 6. 策略验证与人工应急

~~~mermaid
flowchart TB
  start["待处理信号"] --> kind{"信号来源"}
  kind -->|模型建议| snapshot{"摘要绑定和特征引用有效且未超时"}
  snapshot -->|否| monitor["观测或转人工，记录原因"]
  snapshot -->|是| recommendation{"结构化建议"}
  recommendation -->|关闭或观测| record["记录告警处置"]
  recommendation -->|限速或挑战| target{"有可信且受支持的执行对象"}
  target -->|否| monitor
  target -->|是| http["策略中心批准 HTTP 软处置"]
  kind -->|授权运维发起 IP 应急| evidence{"已有独立高置信证据<br/>引用有效且确认直接源"}
  evidence -->|否| monitor
  evidence -->|是| checks{"保护地址、冲突、范围和 TTL 校验通过"}
  checks -->|否| monitor
  checks -->|是| approved["策略中心批准限时整 IP 封禁"]
  approved --> applied["Suricata dataset 应用与核验"]
~~~

### 6.1 软处置资格

策略中心使用自身存储的任务和摘要，检查任务有效、响应与唯一摘要绑定、引用编号存在、引用对应的必要来源具有可用覆盖、源归因与服务范围已验证。Lab 的 HTTP 弱信号还要求同会话的 Q4 结果达到第 4.3 节所述最低条件，引用与当前会话证据一致。模型给出的地址、阈值、封禁时长一律不进入写路径。没有可信执行对象时，保存 `monitor` 和可排查的原因。执行对象和动作由应用按以下映射确定。

| 归因 | 模型建议后的最大自动动作 | 条件 |
|---|---|---|
| `direct` | 对该 HTTP 服务中的源地址短时限速，或对可信 Web 会话触发挑战 | 地址范围绑定 `service_id`。浏览器挑战要求可信会话。直连服务不可执行时继续观测 |
| `shared` | 对该服务下的可疑会话短时限速或挑战 | 需要可追溯的同服务会话证据。共享 IP 仅用于关联，永远不会成为整个出口的限速键或封禁键 |
| `protected` | 记录并通知运维 | 自动动作关闭 |
| `unknown` | 继续观测；已知可信 Web 会话可走会话级软处置 | 确认会话关联前不改变访问 |

`monitor` 保持已生效的控制，触发后续观测窗口。建议软策略的失效期默认 10 分钟。单一 `service_id + scope + trusted_key` 只保留一个有效控制，顺序为挑战、限速、无处置。数据库对同一对象的状态变更串行化。重复的研判和重试只更新审计，默认不延长 TTL。挑战不适用于非浏览器客户端时，可在原有可信对象范围内降为限速。未配置挑战或没有可信键时，记录相应原因。

### 6.2 直接源 IP 封禁作为可选人工应急能力

日常 HTTP 拦截由 Coraza/CRS 当场完成。Zeek 记录网络行为和证据引用，首发配置仅采集这些记录。旧 Lab 的 Zeek 策略联动保留为历史回归能力。项目首版的自动动作限于 HTTP 软处置。

如需在部署了 Suricata 的网络中做临时整 IP 封禁，授权运维应从受信任的高置信证据发起申请，给出事件 ID、原因和影响范围。策略中心核对事件来源、时效、申请对象和已核验的来源身份。检测条件由引擎维护和运行，策略中心只做授权复核。模型分数、挑战失败和限速命中只进入后续观察。通过挑战只解除对应会话的挑战状态。 [旧 Lab Zeek 行为检测器](../../gateway/policy_detector/detector.py)

在证据充分后，用后端解析出的直接源地址构造 `PolicySelector`，检查当前来源证明、共享出口、保护清单、允许的 IP 版本和作用范围。默认 TTL **1 小时**，首轮配置要求上限不超过现有数据库约束的 24 小时。策略键绑定检测事件与主体，同一事实的重试不创建多条策略或延长到期。到期前仍有风险时须重新取得独立证据并重新批准。

人工网络策略继续沿用 `proposed → pending → validated → approved → active`。只有 `approved` 给执行器消费。被拒绝的候选保留可见原因，例如 `source_shared`、`source_unverified`、`evidence_stale`、`evidence_missing`、`scope_conflict`、`whitelisted`。共享出口始终排除在整 IP 封禁之外。记录申请及批准身份、理由和证据引用。

### 6.3 防止旧入口绕过

现有 Worker 和 `POST /api/v1/internal/llm/verdicts` 共用旧版 intake，旧版可按模型置信度审批。现有 Zeek 行为检测器也可提交网络策略。新版启用条件是关闭两条旧自动封禁写路径，旧数据和只读查询继续可用。Worker 与策略中心同进程部署时直接调用服务层。需要跨进程时只在管理网暴露带服务身份验证的内部入口，并显式禁止前端反代转发这些路由。回归验收证明已认证的调用方也不能越过策略校验。数据库写权限只授予策略中心和各自职责明确的执行组件。

## 7. 执行层的具体实现

### 7.1 HTTP 会话限速

新增 `gateway/service_guard/`，提供 ASGI 中间件和受控演示应用。首发 Web 链路复用 Coraza/Caddy 入口，把原有测试上游替换为受控 FastAPI 目标服务。预授权 WAF 规则先检查当前请求，通过后才进入目标服务的会话中间件。验收时独立记录 WAF、准入中间件和业务处理器的观测。自有服务部署时，确保路由无法绕过 WAF 或中间件。若使用 HTTPS，应由授权的应用入口终止 TLS，并对实际接入单独验收。归档的 Coraza 证据来自明文测试反代。

控制面新增 `service_controls`，承载 HTTP 控制及版本、主体类型、`service_id`、`active_from`、`expires_at`、审核结果和执行审计。它沿用只有 `approved` 可初次消费的约束。HTTP 控制与网络 `policies` 分表，防止旧网络执行器把未知动作误记为成功。HTTP 进程以服务身份拉取自己服务中仍有效的 `approved` 和 `active` 控制，交换不可变的进程内快照。初次发布版本确认后记录 `active`，后续刷新保留已加载且仍有效的控制。多副本分别上报已加载版本，管理面显示覆盖范围。请求路径内无 PostgreSQL 或模型调用。

Redis 7 使用 `redis-py asyncio`。每个限速键为 `guard:rate:<service_id>:<control_id>:<subject_key>`，其中主体键只用服务器生成的标识。固定 Lua 脚本以 Redis `TIME` 为统一时钟，把“读取上次时间 → 补充令牌 → 扣减 → 更新并设置过期”作为一次原子操作：

~~~text
elapsed_ms = max(0, now_ms - last_ms)
tokens = min(capacity, stored_tokens + elapsed_ms * refill_per_ms)
allowed = tokens >= 1
if allowed:
    tokens = tokens - 1
retry_after_ms = 0 if allowed else ceil((1 - tokens) / refill_per_ms)
write(tokens, now_ms, ttl=min(control_remaining_ms, idle_expiry_ms))
~~~

将令牌数用定点整数存储，例如一令牌等于 1,000 个计量单位，避免浮点误差。首轮演示策略每秒补 2 个，容量 4 个。每个经过受保护业务路由的请求消耗一个令牌。拒绝时返回 HTTP `429 Too Many Requests` 和整数秒 `Retry-After`，并在业务处理器前结束。放行后由原业务处理。首次新增控制与生效 ACK 生成审计，后续命中记计数和采样日志。观测请求与普通客户端流量都通过同一业务入口，保持测量可比。

Redis 超时、无有效快照或签名会话无效时，不扩大动作范围；应用按已有业务策略处理并在独立日志标记 `guard_degraded`。策略过期以绝对时间判断，即使 Redis 留有计数也停止执行。短时快照在不可刷新时自动失效。这个降级选择优先保护业务可用性。需要严格强制认证的服务继续由自己的身份认证层决定访问。

这里限制的是**HTTP 请求速率**，可对同一共享出口的不同会话精确执行。它不会改变 IP 网络上的 TCP 握手速率。没有 HTTP 会话标识的流量只能进入有明确网络证据的路径或继续观测。

### 7.2 浏览器人机验证

首版定义 `ChallengeProvider`，实际浏览器验证接入 Cloudflare Turnstile，只有允许挑战组件及站点验证流量出网的环境启用。默认可交付的软动作是限速；未配置真实验证提供方时，界面显示未启用。独立的人机验证开关遵循服务的数据和网络规则。出网协议参考 [Cloudflare 服务端验证](https://developers.cloudflare.com/turnstile/get-started/server-side-validation/)。

~~~mermaid
sequenceDiagram
  participant B as 浏览器
  participant G as ASGI 准入中间件
  participant C as 挑战控制器
  participant P as 验证提供方
  participant A as 业务处理器
  B->>G: 带可信会话的受保护请求
  G-->>B: 403 和本地验证入口
  B->>C: 获取验证页和一次性随机数
  B->>C: 提交令牌、随机数和同一会话
  C->>P: 服务端提交令牌并验证
  P-->>C: 返回有效性和站点信息
  C-->>B: 成功后签发短有效期验证凭证
  B->>G: 发起新的业务请求
  G->>A: 校验凭证及会话后转交业务
~~~

挑战对象绑定服务、会话、控制 ID、签发时间和一次性随机数。页面在本地路径 `/__fw/challenge`，POST 验证入口检查同源和随机数，成功后原子地消费该随机数。使用传输保护和服务端密钥调用 `siteverify`，检查 `success`、预期 `hostname` 与 `action`，单次使用校验和 TTL 状态共同拦截重放。验证通过后签发绑定当前会话和控制 ID 的短期凭证，有效期最多 5 分钟且不超过控制剩余有效期。启用 HTTPS 时 Cookie 使用 `Secure`、`HttpOnly` 和 `SameSite=Lax`。服务端密钥和验证签发密钥分配置管理。客户端 IP 不作为 `siteverify` 的显式参数传送。可选第三方组件的数据处理仍按试点规则审核。

验证后由客户端重发请求。非幂等请求交由客户端和应用自身的防重机制处理，网关不代为缓存或重放。验证提供方超时仅将这个会话降为已批准的会话限速或观测。API 客户端使用 `429` 或相应的结构化响应。验收分别测通过、失败、过期、重放、控制到期和提供方不可用。提供方的测试密钥用于确认集成契约。增加一次实际站点验证后，才能记录真实浏览器验证结果。

### 7.3 可选的 Suricata 应急执行与回滚

复用 `gateway/policy_executor/executor.py`、现有 UNIX socket 和 `phase3_blocked`。Lab 执行器轮询目前为 0.5 秒。执行流程：

1. 从 `approved_policies()` 获取经过审批的候选。网络执行器只认支持的 `block`，再次检查归因、白名单、启停开关、策略版本和启动期限。
2. 从可信数据库字段读取规范化的 IP，并在写入前持久化本地操作意图与绝对 `expires_at`。一个执行点只有一个 dataset 写入者。调用现有 `dataset-add` 并校验 `dataset-lookup` 的**命中语义**。针对部署的 Suricata 版本回归“调用成功但元素未找到”的返回格式。
3. 只有证明集合中存在该元素、操作版本有效且策略仍允许时才写 `active` 与 `applied`。数据库更新失败时记录待对账的意图，重启后以权威的有效策略重建期望成员。无法确定授权时撤除该操作新增且无其他授权持有的成员。
4. 到期或撤销时从目标成员集合去掉此策略。若同一地址仍有其他有效授权，保留其集合成员。没有其他授权时执行删除并验证缺席。原生规则仍可独立处置后续流量。

现有 dataset 本身不托管 TTL，本地到期清理依赖执行进程。启用应急能力时，在加入前保存绝对到期时间并在重试间复用。通过 systemd 重启和独立计时健康监测覆盖执行进程故障。Lab 需验证数据库断开时仍可清理、执行器重启不续期、撤销与到期并发、Suricata 重启后的成员重建。socket 长时间不可用时记录 `cleanup_overdue` 并告警，恢复后先清过期再同步有效集合。要求严格到点解封的试点还需验证独立清理机制和最坏失效时长。

集合命中是执行点确认。独立的目标端观测才支持「流量被阻断」结论。界面和审计分开保存审批、集合状态、数据面验证。

## 8. 代码、接口与运维落点

| 现有或拟新增入口 | 实施任务 |
|---|---|
| [backend/realtime/records.py](../../backend/realtime/records.py) 和 [backend/detection/adapters.py](../../backend/detection/adapters.py) | 写入采集域、可信时间、结构化规则命中与来源角色；沿用原生 ID |
| [backend/policy/analysis.py](../../backend/policy/analysis.py) 和 [backend/llm/worker.py](../../backend/llm/worker.py) | 切到任务领取与过期语义；先组装固定快照再调用模型 |
| 拟新增 `backend/llm/context.py`、`backend/schemas/analysis_decision.py` | 固定查询、输入字段投影、输出结构验证与摘要引用绑定 |
| [backend/policy/llm_intake.py](../../backend/policy/llm_intake.py)、[backend/policy/service.py](../../backend/policy/service.py) 与拟新增 `backend/policy/verification.py` | 关闭旧自动封禁写路径，落地软处置验证、可选人工应急的授权和审计 |
| 拟新增 `gateway/service_guard/` 与现有 [gateway/policy_executor/](../../gateway/policy_executor/) | 前者负责 HTTP 限速和挑战，后者继续负责 Suricata dataset |
| [frontend/src/router/index.ts](../../frontend/src/router/index.ts) 和现有事件、策略页面 | 新增研判工作台与审计关联；保留只读的历史 verdict |

**管理接口。** 现有 `GET /api/v1/analysis/requests` 和详情接口可扩展只读返回。建议字段包括触发事件、脱敏摘要、模型建议、`verified_action`、验证代码、动作范围及 TTL、执行确认及目标侧证明的状态。`/api/v1/internal/service-controls` 为拟新增服务级读取入口，使用服务身份和服务范围授权。业务用户访问 `/__fw/challenge` 时只处理自己的挑战。运维的停用及撤销有明确权限和审计。显示顺序是事件证据、模型建议、策略审批、执行反馈、独立验证，分别呈现失败原因。

现有事件查询继续对未知参数返回 `422`。原始证据接口 `GET /api/v1/events/{event_id}/evidence` 只读取配置的数据目录及 `/var/log`，证据不可用时说明原因。管理面接口列表见[仓库 README](../../README.md#5-api)。

**上线阶段。** 首发使用 `shadow` 和 `soft_actions`。影子模式记录建议和验证结果，软模式执行限速和挑战。模式切换保留既有原生规则。紧急开关停发新控制，现有控制通过有审计的撤销流程清理。旧实验和新版策略作明确标记，历史队列只用于查询。人工网络应急另行按第 6.2 节启用。

**可观测性。** 记录 `queue_age`、`context_ms`、`model_ms`、`verify_ms`、`apply_ms`、`alert_to_effect_ms` 和故障码计数。标签只用低基数的来源、动作与原因，禁止把地址、会话或事件 ID 放进时序指标标签。每次演示归档事件、摘要版本、模型版本、策略、执行和目标端证据的时间顺序。对模型不可用、SQL 超时、快照过期、数据断档、Redis 超时、执行器失联和清理逾期设置各自状态。

**安全与发布。** 签发密钥、模型和挑战密钥使用运行时密钥管理。样本及报告审查数据授权、原始数据留存和输出字段。前端仅以文本显示模型理由。PostgreSQL 不向业务网开放，管理 API 与业务流量分离，网关 UNIX socket 仅对执行账户可访问。队列按采集域和主体限量，防止单一来源挤占全部研判资源。上线前确认服务不可绕过、可信反代清除不受信任头部、共享地址永远无法进入网络封禁流程。保留配置版本和运行审计，以便重现一次错误决策。

**模拟环境。** 继续使用网关仓库已有的 `gateway/lab`，Lab 控制端口 8100，Compose 管理面端口 8000。新增独立的受保护业务服务和两个共享出口下的会话。使用受控模拟负载和业务日志，保持 Suricata、Zeek、PostgreSQL、业务服务的观测可以关联。现有 `run-acceptance.sh` 是历史网络回归入口，新增服务级和聚合验收接在其后执行。自有服务仅在隔离验收完成后接入，按实际拓扑重新检查会话身份、代理信任、数据出网和阻断适用范围。

## 9. 实施次序与退出条件

| 顺序 | 落地内容 | 提交验收的产物 |
|---|---|---|
| 1 | WAF 基线 | 目标端拒绝和正常对照、请求 ID、旧自动封禁入口关闭测试 |
| 2 | 会话级处置 | 使用固定阈值的共享出口 A/B 限速。目标端证据、TTL 和撤销恢复 |
| 3 | 异步 LLM 研判 | 固定 SQL 与脱敏摘要、队列并发和截止时间测试、处置通过与拒绝记录 |
| 4 | 复跑验收和对照实验 | 研判工作台、真实请求回放、版本清单、纯 WAF 与增量方案的可审查结果 |

具体顺序和通过条件见[实施计划](../development/VERIFIED_FIREWALL_IMPLEMENTATION_PLAN.md#1-第一批交付与执行顺序)。若缺少 Zeek 数据，记录相应特征缺失，并核对 HTTP 证据能否支撑处置。若共享出口的会话无法独立控制，软处置阶段判失败。若 LLM 在对照中无稳定增益，采用更简单的研判方案并如实报告。

## 10. 验收、创赛和论文

### 10.1 可复跑的验收矩阵

| 编号 | 输入或故障 | 通过条件 |
|---|---|---|
| V01 | 原生 WAF 拦截与正常客户端 | WAF 能同步拒绝已授权规则命中的请求，目标业务未收到，对照请求仍可到达。模型停用时结果相同 |
| V02 | 触发请求后，同源立即再发请求 | 第二个请求按当时已生效规则处理。阻断、限速或挑战从新策略生效开始计算 |
| V03 | 共享出口的会话 A 与 B，共用真实源地址 | 只有 A 命中新限速，A 收到 `429` 且对应请求未被业务处理。B 的对照请求继续到达。该出口未加入网络 dataset |
| V04 | 浏览器验证，在已批准的验证环境运行 | 验证前受保护请求未到达业务处理器；验证后新请求通过；无效、过期或重放令牌不通行 |
| V05 | 模型软处置证据不足，或收到旧模型及 Zeek 联动自动写入 | 拒绝原因可追溯。首发模式保持既有控制，旧入口无法生成新的整 IP 封禁 |
| V06（可选） | 授权运维为可归因直接源提出应急封禁 | `approved → active`，集合成员真实存在。后续真实请求在目标端无匹配记录，同时对照请求可到达。撤销与到期分别可恢复 |
| V07 | 模型超时、SQL 数据缺失、Redis 故障、Worker 重启 | 对应错误可区分。迟到结果不生效，不扩展至共享 IP 或新增硬封禁。原生路径和正常业务照常执行 |
| V08 | 多个并发任务、重复触发、同地址多个策略 | 无重复下发或 TTL 意外延长。撤销一个策略时其他有效策略仍可按范围生效 |
| V09 | 正常负载与突发负载 | 记录 p50、p95、逾期率、队列峰值和恢复时间。首轮 Lab 对 8 秒目标做测量，是否达标写进结果 |
| V10 | 出网摘要检查 | 含特殊文本的原始字段与真实地址保留在内部。从实际模型请求中确认只发约定字段 |

执行记录使用唯一请求 ID。对照请求用同一目标业务和观测窗口。合成与模拟是输入来源标识，目标观察必须来自真正经过 Lab 的请求。语义契约的测试桩可以给出可重复的建议，实验日志需标明测试桩。真实模型闭环用真实模型和真实执行单独运行。

### 10.2 创赛展示

先展示 WAF 同步拒绝已知风险请求，并验证目标未收到。再在同一共享出口跑两个会话，展示一条会话命中短时限速、另一条正常通过。工作台显示摘要特征、模型建议、会话范围复核以及目标端结果。撤销软策略后复测访问恢复。分别报告两个场景的处置时间和测试规模。

### 10.3 论文实验

核心假设是在**相同 SQL 特征和处置约束**下，LLM 能改善有歧义行为的判断。固定同一套传统 WAF 作基线，在相同流量会话上比较仅 WAF、WAF 加 SQL 特征与确定性阈值、WAF 加同一 SQL 特征与 LLM。后两组共用同一软策略验证器。现有单事件 LLM 保留为诊断对照。可补轻量分类器与介入前后的消融。验证器的判断差异使用离线反事实或影子模拟测量。

标注单位为一个会话或预先定义的行为窗。按采集批次切分，阈值只用开发集调整，并保留相似良性业务流量。报告原生引擎覆盖、进入研判后的召回、软策略处置率、良性访问受影响率、整 IP 误封数、模型调用量、端到端 p50/p95、逾期率和每次处置成本。包含提前结束的流量，单列「发现但已无后续请求可验证」的案例。引入人工基线时使用同组告警和相同的开始、结束条件。模拟流量、公开带标签回放及完成后的自有服务试点分别报告，区分时段、网络范围和观测缺失。

## 11. 术语

| 术语 | 在本项目中的含义 |
|---|---|
| **AF_PACKET IPS** | Suricata 通过 Linux AF_PACKET 配对接口接收和转发二层帧。在 IPS 模式可对当次帧执行丢弃 |
| **Telemetry（遥测）** | 连接、DNS 或 HTTP 统计等观测记录，供后续聚合，写入本身不构成告警 |
| **观测域** | 一个定义明确的采集边界。同一 IP 在不同观测域中分别管理 |
| **聚合摘要** | 由固定 SQL 统计得出的类型受控特征。模型看到的是统计和特征编号 |
| **策略验证** | 用受信任的事件、会话身份和配置规则复核一个建议能否执行。原生规则的判定仍由对应引擎负责 |
| **共享出口 / NAT** | 多个客户端在观测点表现为同一个出口地址。会话控制按可信会话键隔离这些客户端 |
| **ASGI** | Python Web 服务和应用之间的接口规范。准入中间件可在业务处理器前决定是否转交请求 |
| **令牌桶** | 按固定速率补充额度，允许有限突发；令牌不足时暂时拒绝后续请求 |
| **挑战** | 仅对指定 Web 会话要求完成额外验证，并据服务端校验决定发放短期凭证 |
| **TTL** | 动作自身的生存时间。与队列处理截止时间分开，重复结果不自动续期 |
| **Dataset** | Suricata 的集合匹配能力。本项目用动态维护的 IP 集合触发预配置的内联丢弃规则 |
| **影子模式** | 系统完成研判和验证、记录会如何处置，执行器不应用新增策略 |
| **p95 延迟** | 测量中约 95% 的样本在该时长内完成。超时样本另计，避免成功样本掩盖失败尾部 |
