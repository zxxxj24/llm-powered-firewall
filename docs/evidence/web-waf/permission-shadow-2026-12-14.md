# 应用权限拒绝影子实验

2026-12-14 在隔离 Web Lab 回放，数据库迁移为 `0012_permission_observations`。
回放编号为 `b0ed82ff`，标注清单 SHA-256 为
`80b76be3fa2a3179ef626b987e8f2e8b0d8da8f1651c09e0a4502aaceac18654`。

应用执行授权判断并生成证据。Coraza 入口、应用日志和策略中心按入口请求 ID 核对。
固定查询按可信会话聚合 60 秒窗口。下表的计数来自应用权限检查。

| 场景 | 应用结果 | 不同的无解释拒绝资源 | 固定规则 |
| --- | --- | --- | --- |
| p01 过期分享 | 3 次分享过期拒绝 | 0 | 有业务原因 |
| p02 撤销授权 | 撤销前访问通过，撤销后 3 次拒绝 | 0 | 有业务原因 |
| p03 模拟访问无权资源 | 3 个资源各拒绝一次 | 3 | 疑似异常 |
| p04 访问自有资源 | 200 | 0 | 未触发研判 |
| p05 重试无历史记录的旧链接 | 同一资源拒绝 3 次 | 1 | 证据不足 |
| p06 混合场景 | 撤销前访问通过，随后一次撤销拒绝及两次其他资源拒绝 | 2 | 证据不足 |

| 组别 | 标记的模拟有害会话 | 标记的正常会话 | 研判 p95 |
| --- | --- | --- | --- |
| 仅 WAF | 0 / 2 | 0 / 4 | 不适用 |
| WAF 加固定规则 | 1 / 2 | 0 / 4 | 895.371 毫秒 |

两组各有 15 次经过目标端日志核验的应用拒绝，WAF 中断和新增会话限速均为零。
固定规则组共研判五个会话，策略决定均为 `monitor`。模型组共用该摘要和固定规则，
其中 p05 和 p06 会进入模型研判。当前环境缺少 DeepSeek 凭据，本轮没有真实模型调用。
模拟 API 的后端测试已验证，固定规则能结案的会话在确认后直接完成研判，只有固定规则
无法判定的会话会通过 DeepSeek 客户端发送聚合摘要。
这些是隔离环境的合成数据，测量结果适用于本次回放。

可从仓库根目录复跑前两组。

```bash
python gateway/lab/compare-web-policies.py --dataset permissions --no-cloud --output /tmp/web-permission-final.json
```

配置当前 Shell 的 `WEB_REVIEW_API_KEY` 后可运行 DeepSeek Flash 组。

```bash
python gateway/lab/compare-web-policies.py --dataset permissions --arm llm \
  --model-provider deepseek --model deepseek-flash --output /tmp/web-permission-deepseek.json
```
