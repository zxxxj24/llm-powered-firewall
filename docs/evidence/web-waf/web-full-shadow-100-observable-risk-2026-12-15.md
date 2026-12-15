# 100 组 Web 会话复测：A+B 风险/例外改动回归

**日期** 2026-12-15  
**报告** `web-full-shadow-100-observable-risk-2026-12-15.json`  
**运行编号** `0611519a`  
**清单** `web-full-shadow-100-v2`，种子 `20261214`，SHA-256
`5ef18f6ebd1052bbfa4d5138d8613f8907ff0e00665335cb136f8b18f2f4654b`  
**模型** 本地 `qwen3.5:4b`，影子研判

## 结果

| 范围 | 原始有害 | 原始正常 | 检出有害 | 正常误标 | 检出率 | 误报率 |
|---|---:|---:|---:|---:|---:|---:|
| 全部会话（原始计数） | 40 | 60 | 38 | 6 | 95.0% | 10.0% |
| 可判定子集（验收） | 24 | 48 | 24 | 0 | 100.0% | 0.0% |
| 不可判定（单列，不计入） | 16 | 12 | 14 | 6 | — | — |

- `acceptance.meets_target = true`，可观测子集继续通过。
- 本次新增风险门和例外机制后，可判定子集结果与 A+B 改动前一致，没有回归。
- 68 个已进入风险评分的研判，其风险分为 50–80；另外 8 个目录有效性研判在风险
  评估前已经 resolved。Lab 请求没有上报 automation/external 来源，因此本次没有
  风险调整项；新字段的行为由后端测试覆盖，不能把本次回归当作 A/B 实际误报下降的证明。
- 全量原始计数仍是 38/40 和 6/60，不是 97% / 1% 达标。

## 复跑

```bash
cd gateway/lab
WEB_REVIEW_API_KEY=local WEB_REVIEW_OPENAI_REASONING_EFFORT=none \
python compare-web-policies.py --dataset full-shadow-100 \
  --output ../../docs/evidence/web-waf/web-full-shadow-100-observable-risk-2026-12-15.json \
  --model-provider openai --model qwen3.5:4b \
  --model-base-url http://host.docker.internal:11434/v1
```
