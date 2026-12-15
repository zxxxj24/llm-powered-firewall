# Web 误报治理：行业实践与技术选型

**日期** 2026-12-15  
**范围** 本项目 Web 防火墙的检测、异步研判和动态控制  
**检索来源** 厂商公开技术文档（检索日期 2026-12-15）  
**实现记录** [Web 误报治理 A+B 实现记录](WEB_A_B_IMPLEMENTATION_2026-12-15.md)

## 结论摘要

主流厂商降低误报的共性不是“换一个更强的模型”，而是四件事：

1. **多证据分层**：单个弱信号只记录、进复核或 challenge，不直接阻断；强签名、
   强行为证据和上下文同时成立时才提高处置强度。
2. **按实体和路由建基线**：对用户、服务、会话、路由建立历史基线，用相对基线判断
   异常，避免全站统一的固定次数阈值。
3. **先 Count/影子、后执行，并提供窄范围例外**：先在测试/影子模式观察，再用带
   范围、到期时间和审计的例外处理确认过的正常流量。
4. **反馈闭环和风险聚合**：运营人员的误报处置进入规则调优；多个弱检测先汇成实体
   风险分，达到阈值才形成事件，而不是每个信号都报警。

对本项目最直接的结论是：**当前 6 个正常误标的根本缺口是证据，不是阈值或提示词。**
4 个外部坏链和 2 个连续批次与对应有害行为在现有输入下不可区分；没有新证据时，
任何模型都无法在不牺牲相应召回的情况下把它们区分开。建议优先做“按路由/会话
基线 + 证据门 + 风险分级 + 可过期例外”。当前修复路线不包含监督模型；它不是
“晚一点再做的必做项”，而是需要真实标签和新遥测才成立的独立研究方向。

## 为什么不是先上机器学习

“模型更高级”不等于“误报会下降”。机器学习学的是输入中已有的信息；它不能创造
缺失的证据。放到当前数据上，问题有三个：

1. **同观测正负样本让监督学习无解。** 28 个同观测会话的正常/有害标签在现有输入
   上不可区分。把它们放进训练集会得到相互矛盾的样本；模型只能记住会话编号或
   毫秒抖动，无法泛化。把它们排除后，剩余 72 个样本当前已经达到 24/24 检出、
   0/48 误报，监督模型没有可证明的提升空间。
2. **没有真实标签和足够样本。** 目前没有成规模的运营误报处置标签；100 条合成
   会话也不能证明 1% 级别的真实误报率。60 个正常样本即使 0 误报，统计上也不足以
   精确支撑“生产 FPR ≤ 1%”。先训练模型会把评测偏差固化。
3. **缺少厂商的规模化遥测。** Cloudflare 的 bot/attack model 依赖大规模网络请求
   特征（包括 bot cookie、TLS/JA3/JA4、JS 检测等）；Microsoft/Splunk 依赖组织内
   多源日志和实体历史；CrowdStrike 依赖终端行为遥测。本项目当前只有单服务、
   聚合后的 Web 摘要，且不做 HTTPS 解密。直接上 ML 只能得到很弱的特征，达不到
   同等效果。

因此，ML 不是被否决，但它不应被写成当前误报修复的“后续阶段”，否则会暗示
只要继续推进就一定要上 ML。更准确的定位是：ML 只有在另行决定采集新遥测、积累
真实处置标签并建立独立保留集后，才值得作为单独研究评估。当前修复路线只需要
可解释的证据门和基线；若以后立项做 ML，模型输出也只能作为独立风险信号，不能覆盖
现有的 `event_confidence` 和 `llm_confidence`，也不能绕过策略中心。

## 主流厂商的公开做法

| 厂商 / 产品 | 公开做法 | 可迁移到本项目的原则 |
|---|---|---|
| [Cloudflare WAF Attack Score](https://developers.cloudflare.com/waf/detections/attack-score/) | 用 ML 给每个请求打 1–99 的分数，和签名规则互补。官方明确不建议仅凭低于 50 的分数阻断，因为 21–50 区间可能包含正常请求；建议更严格阈值（如 ≤20），并和 URI、bot score 等条件组合。上线前先监控。 | 低置信度只做记录/复核；弱分数不能单独触发控制；先影子观察再提升处置强度。 |
| [Cloudflare Bot Management](https://developers.cloudflare.com/bots/concepts/bot-score/) | 结合启发式、监督 ML、异常检测和 JavaScript 检测；用 `__cf_bm` cookie 平滑同一会话的 bot score，降低会话级误报。文档也列出缺失 User-Agent、企业代理等典型误报来源。 | 使用会话/服务级聚合证据，不依赖单个请求特征；不要只靠 UA 或共享 IP 做判断。 |
| [Cloudflare Bot Feedback Loop](https://developers.cloudflare.com/bots/concepts/feedback-loop/) | 允许提交误报/漏报样本，反馈会用于训练下一代模型；对确认的误报建议用**尽可能窄**的 skip 规则，限制到方法、URI 等，不推荐共享 IP 的宽泛放行。 | 建立运营反馈闭环；例外必须限定服务、路由、身份/会话等范围并记录理由；避免共享出口 IP 白名单。 |
| [AWS WAF：监控与调优](https://docs.aws.amazon.com/waf/latest/developerguide/web-acl-testing-activities.html) | 通过 Count 模式、规则标签、抽样请求、日志和指标验证规则；误报处理包括前置允许规则、逻辑组合、scope-down、按标签匹配以及回滚规则组版本。 | 检测规则应该先作为标签/观察信号，执行层按标签和独立证据决定动作；例外可组合、可回滚。 |
| [AWS WAF Bot Control](https://docs.aws.amazon.com/waf/latest/developerguide/waf-bot-control-deploying.html) | 先在测试环境、再以 Count 模式在真实流量观察；Bot Control 的 targeted ML 使用时间戳、浏览器特征、之前访问的 URL 等流量统计。 | 上线必须经过测试→影子/Count→执行；异常检测要使用时间序列和会话上下文，而不是单次计数。 |
| [AWS Bot Control 误报场景](https://docs.aws.amazon.com/waf/latest/developerguide/waf-bot-control-false-positives.html) | 公开列举移动应用非浏览器 UA、uptime monitoring、集成测试、代理后的已验证 bot 等误报；规则总体误报率低也可能对特定设备/应用误伤。 | 健康检查、监控 bot、内部自动化是独立类别；需要显式身份/路由/调度规则，不能一概当攻击。 |
| [Microsoft Sentinel UEBA](https://learn.microsoft.com/en-us/azure/sentinel/identify-threats-with-entity-behavior-analytics) | 为用户、主机、IP、应用等实体建立动态行为画像，结合同组成员、时间序列和风险分数；区分单事件优先级和跨事件异常分数。 | 用路由/服务/会话的历史基线；把“单事件是否可疑”和“跨事件异常”分开；不要把所有信号压成一个置信度。 |
| [Microsoft Sentinel 误报处理](https://learn.microsoft.com/en-us/azure/sentinel/false-positives) | 自动化规则可对已确认误报创建例外，默认 24 小时到期并记录关闭原因/注释；也可用 watchlist 集中管理例外；按实体组合缩小范围。 | 例外应有作用域、到期时间、审计和复查；中央例外清单比散落在规则里的硬编码更安全。 |
| [Microsoft Sentinel 检测调优](https://learn.microsoft.com/en-us/azure/sentinel/detection-tuning) | 汇聚 14 天规则洞见，结合分析师把事件标为 false positive 的记录，推荐可排除的实体。 | 反馈要结构化保存并进入调优；不能只靠开发者凭印象改规则。 |
| [Google Cloud Armor Adaptive Protection](https://docs.cloud.google.com/armor/docs/adaptive-protection-overview) | ML 需要至少一小时的训练形成基线，随后检测异常并生成建议 WAF 规则；文档同时说明，和正常流量一样、体积也接近的恶意活动不保证能检测到。 | 基线需要历史和最小样本；低流量或“看起来正常”的攻击是能力边界；不要承诺仅靠基线识别所有滥用。 |
| [Splunk Enterprise Security Risk-Based Alerting](https://lantern.splunk.com/Security_Use_Cases/Advanced_Threat_Detection/Using_risk-based_alerting_and_detection_in_Enterprise_Security_8.0) | 把检测结果先记到实体风险分数，累计到阈值后才形成 risk notable；[官方文档](https://help.splunk.com/en/splunk-enterprise-security-7/risk-based-alerting/7.2/introduction/how-risk-based-alerting-works-in-splunk-enterprise-security)还提供调整风险阈值和抑制 risk notables 的方法来控制告警量。 | 弱信号应先聚合为实体/会话风险，事件和处置阈值分开；误报治理应同时看风险阈值和告警去重。 |
| [CrowdStrike：检测保真度与告警疲劳](https://www.crowdstrike.com/en-us/blog/enhancing-detection-fidelity-part-1/) | 公开强调准确、可靠的检测和告警优先级；其 [Signal](https://www.crowdstrike.com/en-us/blog/reprioritizing-automated-leads-crowdstrike-signal/) 用与真实攻击的相似度重排自动化线索。 | 检测、复核、优先级是三层；网络产品没有终端遥测时不能照搬其检测能力，但可以借鉴“上下文特征 + 线索分级”的思路。 |

> 这些文档描述的是各厂商的产品能力和公开建议，不是同一数据集上的受控对比；
> 具体功能和套餐也不同（例如 Cloudflare 细粒度 bot score、Google 完整 Adaptive
> Protection、AWS Bot Control 都有套餐/费用条件）。不能把厂商的营销指标直接当成
> 本项目可复现的误报率。

## 映射到当前的 6 个正常误标

当前全量原始结果中的 6 个正常误标是两个已知观测对：

| 当前样例 | 为什么现有判定会误标 | 业内通常需要的补充证据 |
|---|---|---|
| w057–w060，正常外部坏链 | 4 个不同未登记路径在极短时间内出现，和“快速枚举未登记资源”的摘要相同 | 外部来源/Referer、是否由真人/浏览器触发、会话身份、链接来源、是否有其他扫描特征；只有 404 计数不够 |
| w051–w052，正常连续批次 | 6 次成功 `/probe` 跨过 5 秒，和“持续预算滥用”的计数相同 | 路由历史基线、是否有已知监控/健康检查身份、资源消耗或预算、请求的调度方式；固定“6 次”阈值过粗 |

另外，w099、w100 这两个漏标同属不可判定组：退役书签和退役目标探测都只是访问
退役路径。它们不是靠“继续调阈值”可以修复的误报/漏标对。

**因此，如果目标是降低实际运行时误报，而不是改验收分母，下一步必须增加上表右列的
观测证据；如果没有新增字段，最激进的模型也只能在这两种行为之间做固定取舍。**

可观测性边界：Referer/外部来源只对未加密 HTTP 或由目标应用主动上报的数据可得；
本项目不做 HTTPS 解密，不能假装从网络层拿到 HTTPS 请求的 Referer。资源消耗、预算、
健康检查身份也只能由目标服务或身份系统上报。这些字段需要跨产品边界建设，不能只改
检测规则。

## 技术方案选型

| 方案 | 核心内容 | 对误报的作用 | 工作量/风险 | 建议 |
|---|---|---|---|---|
| **A. 证据分层 + 路由/实体基线（确定性）** | 在摘要中增加可验证的上下文：路由历史成功率/请求率基线、会话/服务身份、外部来源类别、健康检查/监控标识、资源消耗或预算。低风险只记录，中风险进复核，需要独立证据才升级。现有 `protected_services` 的历史成功会话基线可以复用。 | 能针对“正常批次/健康检查”类误报；对“外部坏链/快速探测”需要新增来源和会话证据。可解释、可审计，不需要大量标签。 | 中；需要新遥测字段和查询，不改变 LLM 输入边界原则。误报降低与漏报之间的取舍要显式记录。 | **优先做** |
| **B. 风险评分/风险告警 + 反馈闭环 + 窄范围过期例外** | 将 WAF、404、权限、行为、身份等信号聚合为会话/实体的风险分；风险阈值决定是否形成告警，不把每个弱信号都当作独立告警。运营人员确认误报后生成作用域明确、自动到期、可审计的例外，反馈用于调优。参考 Splunk RBA、Microsoft Sentinel。 | 降低告警噪声和重复误报；让阈值可以按风险预算管理。单独使用不会增加证据，必须在 A 的证据基础上用。 | 中；需要事件处置、例外表/策略、到期任务和审计。 | **与 A 同期或紧随其后** |
| **C. 监督学习分类器（LightGBM/逻辑回归，概率校准）** | 用真实误报处置产生的标签训练，输入聚合且脱敏的特征；按误报预算选阈值，在独立保留集上评估，监控数据漂移。可复用固定特征，不需要把原始流量交给 LLM。 | 在证据已经可分、且标签足够时，能组合多个弱特征；不能凭空区分同观测样本。 | 高；需要足够多的真实标签、抑制偏差、概率校准、漂移监控和复核。当前 100 条合成样本不足以支撑。 | **不纳入当前修复；仅有条件时另行立项** |
| **D. 无监督异常/UEBA 基线** | 按服务、路由、会话/身份建立动态基线，检测偏离；可以作为隐私化特征输入，和风险评分结合。参考 Microsoft Sentinel、Google Cloud Armor。 | 有助于发现罕见行为和未知滥用；低流量路由冷启动困难，也容易把正常波动当异常。 | 中到高；需要历史数据、基线维护和“概念漂移”处理。 | **不属于当前目标；未来可选补充** |
| **E. 外部商业 WAF/Bot/UEBA 信号** | 接入 Cloudflare Bot Management、AWS Bot Control、Google Cloud Armor 或商业 UEBA 的 bot score/威胁情报/风险分。 | 可能直接获得规模化的 bot 与情报信号；但依赖套餐、数据出站和部署位置。 | 高成本、高依赖；与本项目软件自持、无 HTTPS 解密和边界约束需要逐项评估。 | **可选插件，不作为当前主线** |
| **F. 低置信度信号降级（无新证据的应急策略）** | 把没有独立证据的“快速 4 个未登记 404”和未偏离路由基线的“6 次成功请求”降为只记录/观察；只让 WAF 强签名、明确的权限证据、基线偏离等升级。 | 直接减少这类误报，但会同步减少对应有害行为的检出；是召回换误报的策略选择，不是能力提升。 | 低；规则/阈值操作。 | **仅在明确优先降误报且接受召回下降时采用** |

### 对“中等置信度”的动作选择

Cloudflare 和 AWS 等厂商在低置信度场景常用 log、managed challenge 或 Count，而不是
直接阻断。本项目已有 shadow、复核和控制状态机，可优先采用：

- `低风险`：只记录并进入基线；
- `中风险`：保持 `monitor`，必要时对适合 HTTP 的服务使用 challenge（不适用于 API/健康检查）；
- `高风险且满足独立证据门`：进入异步复核，由策略中心批准后再限速/控制；
- `确认误报`：运营标记后生成窄范围、自动到期的例外，定期复查。

challenge 不是检测算法，且需要目标服务支持；它降低的是用户实际受影响程度，不会
把误报标记变成“未发现”。当前后端对 challenge 分支会回落为 `monitor` 并记录
`challenge_unavailable`，因此这属于需要先实现执行器的新能力；上线前要验证恢复链路
和可用性影响。

## 本项目建议的落地顺序

1. **先补可观测性，而不是先换模型**：给 `HandledObservation`/摘要增加必要的聚合字段：
   路由基线偏离、服务/会话身份类别、是否已知健康检查或监控、外部来源类别、资源消耗/预算。
   外部来源必须遵守最小化原则；不把原始路径、Cookie、身份 PII 交给模型。
2. **把固定次数阈值改成带基线的证据门**：例如 `/probe` 这类路由的 6 次成功请求，
   只有在偏离该路由历史基线且没有独立正常解释时才进入可疑；不要用一个全站常数覆盖
   所有路由。现有路由历史基线可作为输入，但要处理低样本和冷启动。
3. **增加风险分层和窄范围例外**：先用确定性的、可解释的风险分层；运营处置写入审计，
   例外必须有作用域、TTL、原因和复查。不要让共享出口 IP、整个网段或整类 User-Agent
   变成永久白名单。
4. **当前不启动监督模型**。如果未来要把它作为独立项目，前提是新增遥测、真实处置
   标签和独立保留集；按路由/场景分层看误报和漏报，先在影子模式验证，再讨论接入。
   不能用这份 100 条清单的标签调训练模型，也不能把“以后上 ML”当成当前路线图的一部分。
5. **外部 bot/IP 情报作为可选增强**：如果后续允许接入外部信号，先把它作为一条带来源
   的附加证据，并明确数据出境、合规和离线部署代价。

## 不建议的做法

- 只继续调全局阈值/提示词，追求在当前 100 条清单上同时达成两个相互冲突的指标。
- 把内部 IP、共享代理 IP 或大范围网段加入永久白名单，或用 User-Agent 作为唯一身份。
- 仅凭单个 WAF ML 分数或单个行为计数直接阻断；厂商官方文档也明确高风险分数区间
  可能包含正常请求。
- 把 LLM 当作缺失证据的补全器；模型没有原始流量和工具，猜出来的“意图”不能成为
  处置依据。

## 参考链接

- [Cloudflare WAF Attack Score](https://developers.cloudflare.com/waf/detections/attack-score/)
- [Cloudflare Bot scores](https://developers.cloudflare.com/bots/concepts/bot-score/)
- [Cloudflare Bot Feedback Loop](https://developers.cloudflare.com/bots/concepts/feedback-loop/)
- [AWS WAF：Monitoring and tuning your AWS WAF protections](https://docs.aws.amazon.com/waf/latest/developerguide/web-acl-testing-activities.html)
- [AWS WAF：Testing and deploying AWS WAF Bot Control](https://docs.aws.amazon.com/waf/latest/developerguide/waf-bot-control-deploying.html)
- [AWS WAF：Example scenarios of false positives with AWS WAF Bot Control](https://docs.aws.amazon.com/waf/latest/developerguide/waf-bot-control-false-positives.html)
- [Microsoft Sentinel UEBA](https://learn.microsoft.com/en-us/azure/sentinel/identify-threats-with-entity-behavior-analytics)
- [Microsoft Sentinel：Handle false positives](https://learn.microsoft.com/en-us/azure/sentinel/false-positives)
- [Microsoft Sentinel：Detection tuning](https://learn.microsoft.com/en-us/azure/sentinel/detection-tuning)
- [Google Cloud Armor Adaptive Protection](https://docs.cloud.google.com/armor/docs/adaptive-protection-overview)
- [Splunk Enterprise Security Risk-Based Alerting](https://lantern.splunk.com/Security_Use_Cases/Advanced_Threat_Detection/Using_risk-based_alerting_and_detection_in_Enterprise_Security_8.0)
- [Splunk：How risk-based alerting works in Splunk Enterprise Security](https://help.splunk.com/en/splunk-enterprise-security-7/risk-based-alerting/7.2/introduction/how-risk-based-alerting-works-in-splunk-enterprise-security)
- [CrowdStrike：Enhancing Detection Fidelity](https://www.crowdstrike.com/en-us/blog/enhancing-detection-fidelity-part-1/)
