# 创赛改进与技术选型调研

调研日期为 2026 年 12 月 2 日。用途为团队内部决策，参赛核心材料由团队成员独立撰写。

[可直接拆任务的实施计划](../development/VERIFIED_FIREWALL_IMPLEMENTATION_PLAN.md)逐项列出涉及模块、上线顺序与验收门槛。

## 建议结论

按**高教主赛道 · 创意组 · 新工科（网络空间安全）**筹备。前提是负责人和队员学籍、项目登记状态及知识产权满足实际参赛年度要求。项目先服务于**拥有自建 Web 服务、能控制入口和会话身份的小型运维团队**。把价值讲成一句可测的话：共享代理出口下，系统对可疑会话施加短时限制，同时尽量维持正常会话的可用性，运维能查明处置依据并撤销。

首轮使用 Coraza/CRS、PostgreSQL 和 FastAPI。先展示 WAF 当场拒绝已知风险，再展示共享出口下两个会话的真实限速对照。Zeek 与 Suricata 网络能力按需接入。论文固定同一套 WAF，比较确定性阈值、轻量分类器和单次 LLM 的增量效果。是否引入代理执行、流式数据库和本地模型，由试点需求和测量结果决定。 [系统设计](../architecture/VERIFIED_FIREWALL_SYSTEM_DESIGN.md)

## 1. 2026 官网标准与项目改进

全国大学生创业服务网首页公开的 2026 评审规则，正文第 1–2 页明确了高教主赛道创意组的四项评分。教育部通知教高函〔2026〕26 号的附件 1 将网络空间安全列入新工科。高教主赛道另外设置“人工智能+”类型。建议先按新工科准备，因为关键成果是低附带影响的防御执行和可追溯验证。后续实验若证明 LLM 本身有稳定增益，可依据校赛正式要求比较两种类型。2026 文件作为准备基准，报名时按实际参赛届次复核。 [官网入口](https://cy.ncss.cn/) · [2026 评审规则原件（ZIP）](https://t3.chei.com.cn/ncss/cy/web/lib/pingshenguize-2026.zip) · [2026 教育部通知原件（ZIP）](https://t3.chei.com.cn/ncss/cy/web/lib/dasaitongzhi-2026.zip)

| 正式维度 | 当前缺口 | 补出的材料和结果 |
|---|---|---|
| **个人成长 30 分** | 仓库记录了工程实现和历史实验。针对目标运维人员的现场问题、学生自主完成的关键技术取舍和迭代证据还需系统记录 | 访谈首类自建服务运维人员，记录过去怎么发现异常、怎么避免封到共享出口、谁有权限回滚。把每次发现对应到负责人、设计改动、代码记录和回归用例。展示两三次真正改变方案的证据，例如从整 IP 响应改为可归因会话处置 |
| **项目创新 30 分** | 引擎、LLM、限速和策略审批各有成熟先例。新设计的会话保护和组合收益还未经过独立验证 | 在同一共享出口现场运行 A/B 两会话，记录可疑会话的 `429` 与正常会话业务端日志。用相同特征和验证器做阈值、轻量模型与 LLM 对照，再用影子评测估计验证器避免了多少不合格的软策略 |
| **产业价值 25 分** | 完整方案尚在开发，已有闭环是隔离实验。实际使用对象、可部署范围和运行成本需量化 | 先锁定有自管业务入口的校园部门、小团队或自建服务运维。确认他们是否允许加中间件、如何识别会话、是否可出网。记录首次配置工时、告警人工处理时间、每千待研告警成本、正常业务附带影响和故障降级。把真实访谈、模拟运行、意向、实际试点分别列明 |
| **团队协作 15 分** | 仅列成员分工难以证实项目过程和实际投入 | 维护成员与产物对应表，至少覆盖数据面和 Lab、数据和模型、政策和运维界面、需求和评估。安排每个核心模块的交叉复核、一次由非开发者按文档复跑、成员独立解释异常和取舍 |

材料真实性是官方必要条件。官网通知还要求参赛团队为实际核心成员、项目由团队策划或经营。建议将上游依赖、修改、许可证、项目自身提交及归档证据逐一列明。创意组要求有较成型原型或服务模式并符合通知下发日前的登记状态。2026 高教主赛道团队规模为 3–15 人，学籍以本科生组或研究生组规定核验。实验数据、用户证明和市场口径分别标来源。 [通知附件 1、附件 8](https://t3.chei.com.cn/ncss/cy/web/lib/dasaitongzhi-2026.zip)

### 优先投入顺序

1. **调研和一条可复跑的业务闭环并行。** 调研确认是否需要改应用，以及正常用户对 `429`、重试提示和误限的容忍度。隔离 Lab 建立真实业务处理日志与请求 ID，记录限速前、命中时、到期后的结果。
2. **在同一数据和策略下测出增量。** 先冻结会话标签、数据切分、验证规则及指标。只在开发集调参。保留失败和超时记录，形成团队可以解释的对照表。
3. **验证可靠性，再接自有服务。** 确认已批准、已执行、目标端已验证三个状态能独立显示。通过共享出口、归因不足、模型超时、撤销和 TTL 用例后，再启动自有业务的影子观察。

## 2. 相似获奖作品能参考什么

下列名次和技术描述按举办届次、正式名单和校方披露标注。对 2024 高教主赛道，另检索教育部正式附件的项目名称，并用相应奖项分段和校方原文交叉核对。 [教育部 2024 获奖公告](https://www.moe.gov.cn/srcsite/A08/s7056/202504/t20250418_1187857.html) · [高教主赛道正式名单](http://www.moe.gov.cn/srcsite/A08/s7056/202504/W020250902544273269100.pdf) · [教育部 2025 获奖公告](https://www.moe.gov.cn/srcsite/A08/s7056/202602/t20260227_1429516.html)

| 作品与奖项 | 可核实的技术路线 | 对本项目的启发 |
|---|---|---|
| **策耀科技**，哈尔滨工程大学，2024 全国总决赛高教主赛道本科生创业组银奖 | 校方披露以 AI 参与日志监测预警、分析研判和应急响应，形成监测、研判、拦截、共享的一体化防御。这是本轮检索里产品路径最接近的案例 | 单靠联动防御链条难以形成我们的独立卖点。聚焦策略粒度选择、共享出口的正常用户影响和可验证回滚。校方报道未披露可确认的引擎、数据栈或模型型号。 [校方报道](https://news.hrbeu.edu.cn/info/1141/82811.htm) |
| **安网未来**，东南大学，2024 全国总决赛高教主赛道本科生创意组银奖 | 校方公开了 HPENP 网络处理器，以及可编程数据平面和服务平面上的全流量安全态势感知架构 | 这是最适合放进工程架构对照的同组项目。借鉴数据处理与策略服务的分离。我们用软件桥、受控会话及目标日志验证不同范围的处置，以此验证自身产品场景。 [校方报道](https://cyber.seu.edu.cn/2025/0117/c18222a517837/page.htm) · [官方名单第 38 页](http://www.moe.gov.cn/srcsite/A08/s7056/202504/W020250902544273269100.pdf#page=38) |
| **凌武科技**，杭州电子科技大学，2024 全国总决赛高教主赛道本科生创业组金奖 | 校方公开项目名称、技术赛道和国赛奖项。发布稿未披露可核实的策略、引擎或模型组件 | 作为网安项目从学生团队走向创业组的参照。技术栈仍以公开实现和自身测量决定。 [校方报道](https://www.hdu.edu.cn/2024/1023/c11547a271650/page.htm) · [官方名单第 11 页](http://www.moe.gov.cn/srcsite/A08/s7056/202504/W020250902544273269100.pdf#page=11) |
| **梦通网安**，南昌大学，第七届中国国际“互联网+”大学生创新创业大赛高教主赛道初创组金奖 | 校方披露面向工业互联网等场景，使用动态异构冗余做拟态防御，组合拟态蜜罐与取证溯源，交付软件加服务 | 学习其明确的交付对象和证据链。我们的对应成果是受保护服务上的真实限速记录和阻断验证。拟态与蜜罐可以服务不同产品价值。 [校方报道](https://cxcyxy.ncu.edu.cn/scdt/xwdt/e014fc021d5746c192f8a2721f11b42f.htm) |
| **INSE·网络安全守护神**，湖南信息职业技术学院，2024 全国总决赛银奖 | 校方披露聚焦取证、分析、保密，建设一组平台和系统，并披露了自主加密算法与实践背景 | 学习把多个技术能力落到具体工作和可回溯证据。我们可以让运维从告警查到证据快照、控制下发和真实请求结果。该作品属于相邻网安方向。 [校方报道](https://www.hniu.com:446/info/1043/9214.htm) |
| **寻声聚力**，南京信息工程大学，2025 全国金奖 | 学院披露以图文音联合熵筛选、多模态融合和语义－哈希溯源处理短视频舆情，公开了具体技术与实验指标的对应关系 | 学习「机制 → 对照 → 指标」的组织方式。我们分别测聚合上下文、模型选择、确定性验证对召回、误限和运行成本的贡献。该作品是 AI 研判与证据展示的相邻案例。 [校方报道](https://scs.nuist.edu.cn/2025/1018/c5922a291077/page.htm) |
| **“云”门盾甲**，东北师范大学，2024 全国高教主赛道铜奖 | 正式名单的项目名明确写出基于机器学习的智能一体化网络安全方向。当前依据只支持项目名和奖等 | 作为相近命题放入竞品图，可用来解释为什么仅凭“机器学习＋网安”难以区分项目。 [官方名单第 108 页](http://www.moe.gov.cn/srcsite/A08/s7056/202504/W020250902544273269100.pdf#page=108) |
| **智维网安**，新疆农业大学，2024 全国高教主赛道铜奖 | 正式名单确认项目名称及奖等，未提供可核的技术细节 | 作为数据驱动网安方向的补充检索对象。适合在后续能取得校方或团队技术说明时继续比较。 [官方名单第 203 页](http://www.moe.gov.cn/srcsite/A08/s7056/202504/W020250902544273269100.pdf#page=203) |

这些作品提供产品和论证参照。各作品未公开的依赖、源代码和参数不进入我们的选型依据。我们的机制与组件选择以公开论文、实现和自身实验为准。

## 3. 论文和公开实现提供的依据

| 参考 | 可用来决定的事 |
|---|---|
| **CORTEX**，Wei 等，2025 arXiv 预印本 | 它用多 Agent 处理 SOC 告警并关联证据。适合比较证据组织和审计程度。我们的单次摘要模型是为了做秒级、可控的边缘处置，论文可显式比较两种目标所需的证据与运行开销。文献中的效果来自其自身任务。 [论文](https://arxiv.org/abs/2510.00311) |
| **CaMeL**，Debenedetti 等 | 其思路是把不可信数据和程序控制分开，并用外部机制执行安全策略。我们的对应做法是固定字段摘要、无模型工具权限、外部验证和可执行动作隔离。将未知特征引用、自由格式输出及迟到响应做成反例。 [论文](https://arxiv.org/abs/2503.18813) |
| **LightGBM**，Ke 等，NeurIPS 2017 | 梯度提升树为统计特征提供强非 LLM 基线。当前输入以数字、枚举和覆盖标记为主，先用逻辑回归做低成本基线，有足够按批次划分的独立标签再加 LightGBM。 [论文](https://papers.nips.cc/paper_files/paper/2017/hash/6449f44a102fde848669bdd9eb6b76fa-Abstract.html) |
| **Kitsune**，Mirsky 等 | 在线自编码器适合作为另一路发现异常的参照。若已有规则的候选覆盖率不足，可做纯观测对照。异常分数仍须走来源和证据复核，且需要测试基线漂移和冷启动。 [论文](https://arxiv.org/abs/1802.09089) |
| **CICIDS2017 数据修复研究**，Engelen、Rimmer、Joosen，WTMC 2021 | 公开了原数据流构建和标签问题及修正。CICIDS2017 优先用修正版本做跨来源补充，也可用 UNSW-NB15 的公开 PCAP 和标签做网络侧回放。共享出口、签名会话、正常用户误限必须用团队自己的受控请求和目标日志验证。 [数据修复研究](https://intrusion-detection.distrinet-research.be/WTMC2021/index.html) · [UNSW-NB15](https://research.unsw.edu.au/projects/unsw-nb15-dataset) |

## 4. 技术选型清单

下表的成本为相对本仓库的改造和运维判断。切换门槛是进入小规模验证的条件，由团队决定预算及达标值。

### 4.1 采集、研判与策略

| 决策 | 选择 | 收益、代价和什么时候采用 |
|---|---|---|
| 观测与静态阻断 | **Coraza/CRS + 可信业务观测（首发）** | 复用 HTTP 测试反代和现有规则。用业务事件支撑实时会话。需要额外网络视角时引入 Zeek 旁路，已有 L2 场景可继续用 Suricata。 [Suricata IPS](https://docs.suricata.io/en/suricata-7.0.11/setting-up-ipsinline-for-linux.html) · [Zeek conn.log](https://docs.zeek.org/en/current/reference/logs/conn.html) · [Coraza](https://github.com/corazawaf/coraza) |
| 观测与静态阻断 | **Suricata + 业务观测精简部署** | 如果目标只需要单个 HTTP 服务的软处置，可关闭非必要采集以减部署成本。先测候选收录率、关联覆盖和日志延迟，再决定哪些模块可设为选装。 [Suricata 文档](https://docs.suricata.io/en/suricata-7.0.11/setting-up-ipsinline-for-linux.html) |
| 特征存储 | **PostgreSQL 固定 SQL + 复合索引** | 首发。只读、可追溯，复用现有事务和 `SKIP LOCKED` 队列。使用真实分布回放测扫描行数、聚合 p95、队列积压和晚到事件。 [PostgreSQL 16](https://www.postgresql.org/docs/16/sql-select.html) |
| 特征存储 | **PostgreSQL 时间桶预聚合 / Timescale 连续聚合** | 当大量事件重复查相同窗口，且索引后仍超过预算时有价值。要对齐刷新时间、事件时间与迟到处理。精确去重与增量结果需单独作一致性测试。 [连续聚合](https://www.tigerdata.com/docs/learn/continuous-aggregates) |
| 特征存储 | **ClickHouse 分离历史分析** | 适合多服务长周期、高吞吐的实验查询。保留 PostgreSQL 作策略和审计权威库。代价是同步、对账和额外服务。真实压力测试证明单库把业务研判挤出预算后再试。 [ClickHouse 增量物化视图](https://clickhouse.com/docs/concepts/features/materialized-views/incremental-materialized-view) |
| 研判 | **确定性阈值 + 逻辑回归** | 阈值作为解释清楚的基线和降级手段。逻辑回归用同样特征训练，按独立会话校准。数据量小且急着做首轮对照时优先。 [scikit-learn](https://scikit-learn.org/stable/modules/generated/sklearn.linear_model.LogisticRegression.html) |
| 研判 | **LightGBM / 单次云 LLM / 混合路由** | LightGBM 基线捕捉特征组合。云 LLM 使用同一脱敏输入和软动作格式。混合版可让简单样本由轻量模型处理、边界样本调用 LLM。按误限预算对齐比较，每加入一级都记录路由覆盖、召回、延迟和成本。 [LightGBM](https://lightgbm.readthedocs.io/en/stable/) · [CORTEX](https://arxiv.org/abs/2510.00311) |
| 模型部署 | **OpenAI 兼容云接口 / llama.cpp / vLLM** | 隔离实验用现有云客户端最快。内网低并发可评估 llama.cpp 和可用的量化模型。GPU 多并发再评估 vLLM。Qwen3-8B 可作为本地候选。固定模型版本、量化、提示词、输出契约和硬件后测 p95、输出合法率、内存和动作质量。 [llama.cpp Server](https://github.com/ggml-org/llama.cpp/tree/master/tools/server) · [vLLM 结构化输出](https://docs.vllm.ai/en/latest/features/structured_outputs/) · [Qwen3-8B](https://huggingface.co/Qwen/Qwen3-8B) |
| 策略验证 | **Python/Pydantic 校验 / OPA（Rego）** | 现有单项目优先 Python 类型和判定函数，可少一个运行依赖。若多个团队维护不同服务政策、需要独立发布同一套策略，再评估 OPA。继续由现有状态机授权和执行，OPA 负责作判定。 [OPA](https://www.openpolicyagent.org/docs) |

### 4.2 执行、验证与产品对照

| 决策 | 选择 | 收益、代价和什么时候采用 |
|---|---|---|
| L2 硬封禁 | **现有 Suricata dataset** | 延续已验收的桥内执行点。记录绝对 TTL、重启对账、目标端证据。按观测域和来源归因只接受确认的直接源。共享 IP 排除在集合外。 [Suricata dataset](https://docs.suricata.io/en/suricata-7.0.11/rules/datasets.html) |
| HTTP 限速 | **ASGI + Redis/Valkey** | 首发适合能改自有应用的场景。应用掌握已验证会话，服务端构造限速键。单进程内存桶可用于快速演练，多进程或多副本要共享计数源。Redis 和 Valkey 需按所选版本验证脚本兼容、过期与故障行为，并核对许可证。 [Redis Lua](https://redis.io/docs/latest/develop/programmability/eval-intro/) · [Redis 许可证](https://redis.io/legal/licenses/) · [Valkey EVAL](https://valkey.io/commands/eval/) |
| HTTP 限速 | **Envoy ext_authz + 全局限速服务** | 应用不能改动、有多种语言或多个副本时可评估。端到端确认服务或认证网关提供可验证会话身份，经过认证后才为限速服务生成描述符。代理、鉴权和计数服务分别给延迟预算。代理本身不能推断共享地址下是谁。 [外部鉴权](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/ext_authz_filter) · [全局限速](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/rate_limit_filter) |
| 低依赖代理控速 | **HAProxy stick tables / Envoy 本地限速** | 适用于受控单入口或已能可靠得到服务端标识的部署。会话分离要与代理类型、可信键和同步方式一起测试。本地 Envoy 桶的作用范围与部署配置有关。HAProxy 的受管 TCP 新连接控速是另一项独立试点。 [HAProxy stick tables](https://www.haproxy.com/documentation/haproxy-configuration-tutorials/proxying-essentials/custom-rules/stick-tables/) · [Envoy 本地限速](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/local_rate_limit_filter) |
| 额外验证 | **Turnstile / WebAuthn 二次认证 / ALTCHA 自托管** | Turnstile 适合允许外部验证服务的浏览器路线。WebAuthn 适合已有账号和注册凭证的风险复核。ALTCHA 的 PoW 是给自动化增加成本的自托管摩擦，验收按计算挑战口径。API 客户端优先使用 `429` 或现有身份协议。 [Turnstile](https://developers.cloudflare.com/turnstile/get-started/server-side-validation/) · [WebAuthn](https://www.w3.org/TR/webauthn-2/) · [ALTCHA](https://github.com/altcha-org/altcha) |
| 现成联动对照 | **CrowdSec / Wazuh Active Response / open-appsec** | CrowdSec 的检测、决策、bouncer 分层适合比较策略联动和 TTL。Wazuh 适合比较事件驱动的端点响应与撤销。open-appsec 可作 AI WAF 的 Web 防护产品对照。比较范围按项目实际能力和配置验证。 [CrowdSec](https://docs.crowdsec.net/u/bouncers/intro/) · [Wazuh](https://documentation.wazuh.com/current/user-manual/capabilities/active-response/index.html) · [open-appsec](https://github.com/openappsec/openappsec) |
| 运行证据 | **请求 ID、结构化日志 / OpenTelemetry** | 首轮把业务处理器日志作为独立证据，以请求 ID 连到告警和审批。服务增多后加 OpenTelemetry 把队列、推理、应用分发的延迟分段。保留目标侧结果作为真实处置验收。 [OpenTelemetry traces](https://opentelemetry.io/docs/concepts/signals/traces/) |

### 4.3 三种组合与决定条件

| 组合 | 可直接采用的栈 | 何时选 |
|---|---|---|
| **A · 参赛首版（推荐）** | Coraza/CRS、PostgreSQL、ASGI + Redis/Valkey、Python 验证器、阈值及逻辑回归、单次云 LLM、目标端日志 | 首要产出是原生 WAF 拦截、可归因会话的真实处置、共享出口对照和审计 |
| **B · 论文增强** | A 的生产试验链路，补 LightGBM、同条件消融和可选本地模型对照 | 已积累足够独立会话，有能力按批次分组和复跑。论文主结论基于相同误限预算下的端到端数据 |
| **C · 多服务试点** | 保留 L2 数据面，HTTP 执行按需改 Envoy，独立策略判定可用 OPA，历史分析按压测引入预聚合或分析库 | 已确认应用改不动、多个服务要共享控制、云出网限制或真实查询瓶颈。每个组件对应已发现的部署问题 |

**默认选 A，同时按 B 的口径采集实验资料。** 第一阶段先确认是否确实能得到可信会话；有会话和自控应用就用 ASGI。若已确认应用不可改，但入口网关能提供可信会话，再做 Envoy 的小规模技术验证。只有业务不能出网或实际延迟、成本不合要求，才把本地模型列为首发依赖。

## 5. 决策前用同一轮实验回答的问题

1. **共享出口下有没有保护效果？** 用两个可独立归因的会话从同一真实出口访问同一目标。记录可疑会话的 `429`、业务处理器是否收到请求，以及正常对照会话的成功率与延迟。加一项无可信会话的候选，预期只观测。
2. **LLM 改善了哪一段？** 所有组使用同一套 WAF。A0 仅 WAF，A1 加同一 SQL 特征的阈值，A2 加同特征的逻辑回归或 LightGBM，A3 加同特征的 LLM。A1–A3 共享同一软策略验证器。另记录进入研判的引擎覆盖。验证器的保护贡献通过影子反事实测量。
3. **效果够不够快？** 按采集批次划分开发集和测试集。同一会话、同一流量模板族尽量不跨集合。报告直接源硬封禁误伤、良性会话误限率、恶意会话处置召回、观测占比、p95、失败率、每千有效告警成本。记录标签与样本数，可用按批次的置信区间表达不确定性。固定误限预算用开发集选择，在未见测试集确认。
4. **现有证据足够说什么？** 当前仓库历史证据支持旧链路单次 Lab 阻断和撤销，以及 200 条合成请求的单次分类基线。新增会话防护、接入受控业务后的 WAF 效果、运行成本及实际部署收益都需单独验证。 [既有阻断证据](../evidence/step4/real-closure-20261117-204031.txt) · [合成分类基线](../evidence/step4/eval-20261117-130429.md)

## 6. 补充文献与独立技术证据

### 6.1 对照、数据和模型评估

| 来源 | 可迁移到项目的内容 | 下一步验证 |
|---|---|---|
| Arp 等，**Dos and Don'ts of Machine Learning in Computer Security**，USENIX Security 2022 | 以安全场景说明采样、泄漏、基线与实践假设的偏差。随机分拆生成记录容易高估同模板的效果 | 标签和生成模板只作评估。按模板或采集批次切分，留整批测试数据，并把经过验证的实际动作与初始预测分开计分。 [论文](https://www.usenix.org/conference/usenixsecurity22/presentation/arp) |
| Pendlebury 等，**TESSERACT**，USENIX Security 2019 | 原场景为恶意软件分类，给出按时间和真实分布控制空间、时间偏差的示例 | 增加后采集的一批请求，保留不同服务或生成分布。按时间和环境报告指标。 [论文](https://www.usenix.org/conference/usenixsecurity19/presentation/pendlebury) |
| Guo 等，**On Calibration of Modern Neural Networks**，ICML 2017 | 分类器输出的数字都需要检验是否具有概率意义。校准研究可指导轻量基线如何选阈值 | 在开发集报告可靠性或校准误差。LLM 的自报置信度仅供记录，授权条件继续由策略中心独立验证。 [论文](https://proceedings.mlr.press/v70/guo17a.html) |
| **LogBERT**、**LogLLM** | 代表基于序列的日志异常检测。原任务是系统日志，适合比较证据组织，以及上下文序列与统计摘要的代价 | 先做同决策时点的单事件与聚合摘要消融。若统计摘要不足，再加仅含结构化事件类别和相对时间的序列分支。评估延迟与数据保护。 [LogBERT](https://arxiv.org/abs/2103.04475) · [LogLLM](https://arxiv.org/abs/2411.08561) |
| **AgentDojo** | 针对有工具的模型测试不可信输入和动作边界。其测试思想可用于没有工具的摘要研判 | 从已有测试夹具构建无效引用、非法硬封禁建议、超时、重复和跨会话绑定等契约回归。报告每一项是否被策略中心拒绝。 [论文](https://arxiv.org/abs/2406.13352) |

### 6.2 标准与开源实现核对

| 对照 | 已明确的机制 | 对选型的影响 |
|---|---|---|
| **RFC 6269** 地址共享影响 | 运营者把公网 IPv4 作为执法或信誉单位时，地址共享会放大对其他用户的影响 | 把共享 IP 的附带影响写成独立指标。白名单和 TTL 只解决一部分风险，限制粒度还要识别可信会话。 [RFC 6269](https://www.rfc-editor.org/rfc/rfc6269.html) |
| **RFC 6585 `4** | 规定 HTTP `429 Too Many Requests`，响应可带 `Retry-After` | ASGI 验收不仅核对状态码，还要确认请求未进入业务处理器。按过期和客户端重试行为测恢复。 [RFC 6585 `4](https://www.rfc-editor.org/rfc/rfc6585.html#section-4) |
| **NGINX limit_req** | 按配置的键进行漏桶限速，可配置突发和限速响应 | 若入口已有由上游可信机制提供的键，NGINX 是比引入新代理更小的选项。验证同一共享地址的两个会话实际落到不同键，且默认拒绝状态调整为业务约定。 [模块文档](https://nginx.org/en/docs/http/ngx_http_limit_req_module.html) |
| **PostgreSQL `SKIP LOCKED` 与 Flink 水位线** | 前者适合并发队列跳过锁定行。后者在流式系统中区分事件时间、处理时间和晚到资料 | 首发用 PG 短事务领取以及明确的快照截止点。若后续压力测试证明多个事件源的实时聚合与迟到对账成为瓶颈，再验证 Flink 的事件时间窗口；届时需要消息输入、回放、状态与运维方案。 [PostgreSQL](https://www.postgresql.org/docs/16/sql-select.html) · [Flink](https://nightlies.apache.org/flink/flink-docs-stable/docs/concepts/time/) |
| **CrowdSec Local API** | 执行组件可拉取决策，新决策与删除均有明确同步机制 | 重点参考策略分发、撤销及失连恢复。HTTP 服务自己确认加载版本，最终仍要在目标业务查看执行效果。 [执行组件协议](https://docs.crowdsec.net/docs/local_api/bouncers/) |

补充文献分为直接相关、跨领域评估方法和组件规范。不同任务的论文分数保留各自数据、统计单位及部署边界。对于系统规模和延迟，采用 [实施计划](../development/VERIFIED_FIREWALL_IMPLEMENTATION_PLAN.md) 中的本地验证条件决定。
