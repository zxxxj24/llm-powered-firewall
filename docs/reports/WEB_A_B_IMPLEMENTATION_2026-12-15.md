# Web 误报治理 A+B 实现记录

**日期** 2026-12-15  
**范围** 受保护 Web 服务的观测、固定控制、研判风险门、运营反馈与临时例外

## 已实现

### A. 上下文证据与基线

- `service_observations` 增加三个由已认证目标服务上报的字段：
  - `automation_kind`：`health_check` / `monitor` / `integration_test`
  - `referrer_kind`：`external` / `internal` / `none`
  - `resource_units`：服务侧资源消耗单位
- `HandledObservation`、`gateway/service_guard/guard.py` 和 Lab 服务端均已支持这些字段；
  Lab 服务端按 Referer 主机是否为本服务来填写 `referrer_kind`。
- 成功的 6 次请求控制现在会：
  - 跳过 `automation_kind` 非空的已知自动化请求；
  - 查询最近 14 分钟、排除当前会话后的至少 3 个历史会话，按 10 秒桶计算 p95；
    如果当前 6 次成功没有超过该路由 p95，则不创建限速控制。
- 新增 `ix_service_observations_route_window`，为路由基线查询提供索引。
- 风险打分读取最近 60 秒的上下文聚合，不使用会话 ID、原始路径或请求内容。
  `resource_units_total` 已进入风险因素输出，目前用于运营可见性，尚未设置服务级资源预算阈值。

### B. 风险门、反馈与窄范围例外

- `analysis_requests` 增加 `risk_score`、`risk_band`、`risk_factors`。风险分只作为独立
  研判字段，不写入也不覆盖 `event_confidence` / `llm_confidence`。
- 当前风险基线：
  - 权限摘要：`50 + 10 × min(不同未解释资源数, 3)`；
  - Web 摘要：跨时单目标 75，快速多目标 55，其他 50；
  - 路由会话偏离 60，旧版 Web 摘要 50。
- 上下文调整：已知自动化全部覆盖本次 404/权限观测时 `-40`；未登记 404 全部带外部来源
  时 `-10`；分数限制在 0–100。
- 默认 `WEB_REVIEW_MIN_RISK=50`。低于阈值的研判不再调用模型，任务标记为
  `below_risk_threshold`，对应事件降级为 `observe` 并继续保留记录。
- 研判详情支持运营反馈：`POST /api/v1/analysis/requests/{analysis_id}/feedback`。
  误报反馈可创建同服务、同信号、同路由的临时例外，并把锚点观测的 automation/referrer
  作为可选进一步限定；不会按 IP 或网段放行。
- 临时例外保存在 `web_exceptions`，反馈保存在 `web_review_feedback`；默认 TTL 为
  `WEB_EXCEPTION_TTL_SECONDS=3600`，接口上限 24 小时。匹配必须覆盖触发窗口内全部观测，
  过期或已撤销的例外不生效。
- 工作台：
  - 研判详情显示风险分、风险因素、运营反馈；
  - 可点击“标记误报并创建例外”；
  - “处置回查”页展示生效例外并可撤销。
- 例外命中后，后续同范围信号只写一条 `observe` 记录，不再形成新的研判任务。

## API 与配置

- 新增配置：`WEB_REVIEW_MIN_RISK`（默认 50，0 可关闭风险门）、`WEB_EXCEPTION_TTL_SECONDS`
  （默认 3600）。
- 新增接口：
  - `POST /api/v1/analysis/requests/{analysis_id}/feedback`
  - `GET /api/v1/web-evidence/exceptions`
  - `POST /api/v1/web-evidence/exceptions/{exception_id}/revoke`
- 数据库迁移：`0019_web_context_risk_exceptions`，已执行升级和降级再升级验证。

## 验证

- 后端全量：**185 passed**。
- 前端：`npm run build` 通过。
- 新增测试覆盖：
  - 上下文字段校验与入库；
  - 外部来源降低风险并触发低风险跳过；
  - 已知自动化跳过 6 次成功控制；
  - 路由基线命中时跳过高频控制；
  - 误报反馈创建带作用域的 TTL 例外；
  - 例外命中后续信号、参照域不匹配不命中；
  - 过期例外不生效、例外列表与撤销 API。
- 100 组隔离 Lab 复测（run `0611519a`，影子模式，`qwen3.5:4b`）：
  - 可观测子集 **24/24 检出、0/48 误标**，`acceptance.meets_target=true`；
  - 全量原始计数仍为 38/40、6/60；
  - 产品研判风险分为 50–80；本次 Lab 没有上报 automation/external 来源，因此没有
    上下文调整项。该复测确认 A+B 改动没有降低现有可观测子集的结果，但不等于已经
    在实际流量上验证了新证据字段。
  - 报告：`docs/evidence/web-waf/web-full-shadow-100-observable-risk-2026-12-15.json`。

## 边界与未完成项

- 当前管理面没有认证/RBAC；误报反馈和例外撤销接口必须留在可信管理网络，不能暴露给
  不可信网络。
- 不做 HTTPS 解密，因此外部来源只能来自明文 HTTP 或目标应用主动上报；本项目不能
  从网络层读取 HTTPS Referer。
- `resource_units` 已采集并进入风险因素，但尚未定义服务级资源预算和消耗基线。
- 当前 28 个同观测正负样本仍不可由现有证据区分；A+B 不会让它们突然可分。
- 路由基线是召回换误报的设计：高基线路由上正常和恶意的高频访问可能同样被放过，
  需要在真实或独立保留集上验证。
- 三组对照实验中的 `fixed_frequency_proposal` 仍是原有的 6 次成功计数回读，未纳入
  新的路由基线，以保持与历史对照数据的可比性；因此该回读不代表新固定控制的全貌。
  新基线、automation 和例外行为由上述定向测试验证。
- 本报告不做生产误报率或生产性能结论。
