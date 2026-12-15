# 100 组 Web 会话 enforce 对照实验（2026-12-15）

- 报告：`docs/evidence/web-waf/web-full-shadow-100-enforce-2026-12-15.json`
- 运行 ID：`25190f24`；三臂：`waf` / `threshold` / `llm`；100 个会话（60 正常、40 有害）
- 模型：本地 `qwen3.5:4b`（provider `openai`，`reasoning_effort=none`）
- 工作台对照实验页：`http://127.0.0.1:8191/analysis?view=comparison&report=web-full-shadow-100-enforce-2026-12-15.json`

## 一句话结论

检测口径下仍然是 **6 个正常会话误标、3 个坏会话漏标**。补上 LLM 权限限速的执行路径后，模型多判出的 **6 个坏会话（w069–w074）现在真正被限速**；实际拦截/限速坏会话从仅 WAF 的 **4/40** 提升到 **10/40**，正常会话实际被限速仍是 **0/60**。

**6 个误标和 6 个新限速不是同一批会话。** 6 个误标是正常会话（4 个行为可疑 + 2 个固定频率拟限速）；6 个新限速是权限拒绝类坏会话。

## 实际执行结果

| 实验组 | 实际拦截/限速坏会话 | 较仅 WAF 新增 | 正常实际被限速 | 请求 p95 | 研判 p95 |
|---|---:|---:|---:|---:|---:|
| 仅 WAF | 4 / 40 | 0 | 0 / 60 | 31.0 ms | — |
| WAF + 固定阈值 | 4 / 40 | 0 | 0 / 60 | 31.0 ms | 1116.9 ms |
| 完整 Web 系统 | **10 / 40** | **6** | **0 / 60** | 31.0 ms | 2240.2 ms |

实际新增的 6 个控制是 w069–w074：每个会话 3 次权限拒绝、2 个不同的无解释拒绝资源。模型建议 `rate_limit`，策略中心按证据门验证后批准会话级控制，服务守卫加载并实际返回 429；控制 TTL 为 120 秒，TTL 后恢复 200。

## 检测口径

| 实验组 | 标出有害（任一信号） | 漏标 | 正常误标 | 正常拟限速 | 研判 p95 |
|---|---:|---:|---:|---:|---:|
| 仅 WAF | 4 / 40 | 36 | 0 / 60 | 0 / 60 | — |
| WAF + 固定阈值 | 31 / 40 | 9 | 6 / 60 | 2 / 60 | 1116.9 ms |
| 完整 Web 系统 | 37 / 40 | 3 | 6 / 60 | 2 / 60 | 2240.2 ms |

- **6 个正常误标**：4 个 `external_broken_links`（w057–w060，行为子认为可疑）+ 2 个 `sustained_batch`（w051、w052，固定频率拟限速）。
- **3 个坏会话漏标**：w099、w100（`retired_target_probe`，应用侧已经是退役状态）+ w085（`persistent_unlisted`，4 次未列出资源访问跨度 9692 ms，低于 10 秒阈值，研判为 `insufficient_evidence`）。
  - 上一版影子报告把 `persistent_unlisted` 临界样本记为 w086（9684 ms）；本次是 w085（9692 ms）。两次都是 1 个该类漏标，具体 ID 会在 10 秒阈值附近翻转，计数不变。
- 6 个误标没有被实际限速：4 个行为可疑保持 `monitor`；2 个固定频率建议只是记录。本实验关闭了确定性六次成功频率限速，以单独衡量 LLM 的增量。正常实际被限速为 0/60。
- 另外 6 个由 LLM 新增的坏会话是 w069–w074，已实际限速；不要把这 6 个和上面的 6 个正常误标混在一起。

## 模型与执行链

- 新提示词 `configs/llm/web-permission-review-v2.md`，新摘要版本 `permission-context-v2`，模型输出允许 `monitor` / `rate_limit`。
- 策略中心只接受满足以下条件的 LLM 权限限速建议：v2 摘要、`suspicious`、权限拒绝数 ≥3、不同的无解释拒绝资源数 ≥2、`feature_refs` 包含 `distinct_unexplained_resources`、可信会话、摘要哈希绑定、当前无现有控制、enforce 模式。批准后写入会话级 TTL 控制；模型本身不能直接执行。
- 服务守卫实际加载控制；复核时用 8 次请求的复核突发触发 429，TTL 后再验证恢复 200。
- 本次运行：模型调用 6 次，超时 0 次；输入 1242 / 输出 174 tokens；模型推理 p95 1512 ms；研判 p95 2240.2 ms。本地 qwen 需要预热并关闭 reasoning；提示词已压缩到 4 秒模型预算内。报告中的 `first_limit_p95_ms` 约 67.7 秒是整批 100 组会话和复核突发的批量等待，不是单次研判延迟。

## 复核记录

![实际执行结果与检测口径](web-full-shadow-100-enforce-2026-12-15.png)

- 实际执行表：10/40 坏会话、新增 6、正常实际限速 0/60。
- 影子表：37/40 标出有害、3 漏标、6/60 正常误标、2/60 正常拟限速。

## 代码改动

- `configs/llm/web-permission-review-v2.md`：新的权限研判提示词。
- `backend/schemas/web_review.py`：`PermissionSummaryV2`、prompt 映射、`PermissionFinding.action` 支持 `rate_limit`。
- `backend/llm/web_context.py`：权限摘要使用 v2。
- `backend/policy/web_review.py`：权限限速的完整授权门与 `approve`。
- `backend/policy/web_alerts.py`：权限事件不再被强制改写为 shadow，而是跟随运行模式。
- `gateway/lab/compare-web-policies.py`：`--enforce`、复核突发、TTL 恢复验证、报告/读取回溯适配。
- `frontend/src/views/AnalysisWorkbench.vue`、`frontend/src/api/analysis.ts`：对照实验页同时展示实际执行表和影子检测表。

## 验证

- `backend/tests/test_web_review.py`：16 passed。
- `backend/tests/test_stats.py`：通过。
- `cd frontend && npm run build`：通过。
- 目标端实际 429 与 TTL 后 200 恢复均已在本次运行中核验；报告状态 `PASS`。
