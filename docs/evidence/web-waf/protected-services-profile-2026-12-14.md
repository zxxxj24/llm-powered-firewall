# 受保护服务画像验收

2026-12-14 在隔离 Web Lab 执行固定阈值组，数据库迁移为
`0013_protected_service_routes`。测试请求经过 Coraza，校验入口返回的请求 ID、
应用日志和策略中心研判记录。服务为 `web-lab`。

| 路由组 | 近 60 秒应用状态 | 可信会话覆盖 | 完整 WAF 审计 | 研判 |
| --- | --- | --- | --- | --- |
| reports | 503 × 3 | 3 / 3 | 3 / 3 | 三个既往成功会话同时受影响，生成服务故障提示 |
| catalog | 200 × 9 | 8 / 9 | 9 / 9 | 一个可信会话持续偏离路由基线，进入异步研判 |

两条路由的基线 p95 均为每 30 秒 1 次。模拟正常突发的 catalog 会话在两个
30 秒窗口各发送 4 次请求，客户端错误为零。固定阈值仍给出了限速建议，
影子策略记录为 `monitor`，应用回了 200。该研判在入队后约 0.84 秒完成。

| 组别 | 被建议限速的正常会话 | 经目标端验证被限速的正常会话 |
| --- | --- | --- |
| 固定阈值 | 1 / 4 | 0 / 4 |
| DeepSeek | 待实测 | 待实测 |

DeepSeek 缺少运行凭据。本地模拟接口已验证脱敏路由摘要和结构化响应契约。
三条 503 是隔离 Lab 注入的故障，四个正常会话是本次验收标注，
这些数字描述本次影子回放。

另一次既有确定性限速回归验证了真实 429 的采集。目标服务执行并记录限速，
`probe` 画像在 44 个应用请求中显示 34 个 200 和 10 个 429。

启动隔离 Web Lab 后执行。基线样本通过真实 HTTP 请求建立，脚本等待样本进入历史窗口。

```bash
python gateway/lab/test-protected-services.py --provider threshold
```

配置 `WEB_REVIEW_API_KEY` 并以 `WEB_REVIEW_PROVIDER=deepseek` 启动独立 Lab 后，
用 `python gateway/lab/test-protected-services.py --provider deepseek` 复跑相同样例。
