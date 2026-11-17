# 证据目录索引

本目录存放各阶段验收证据。**它们都是快照，不是"当前状态"。** 引用前先确认迁移版本与测试数量。

| 目录 | 迁移 | 后端测试 | Lab 验收 | 说明 |
|---|---|---|---|---|
| `phase1/` | 0001 | 49 | — | 离线 PCAP / 三引擎离线检测 |
| `phase3/` | **0006** | **88** | **17 PASS + 1 NOTE** | **当前基线**，由 `run-acceptance.sh` 生成 |
| `phase4/` | 0004 | 58 | 副本 | 原生规则与置信度分流 |
| `datafix/` | 0005 | 64 | phase3 副本 | 数据基础修复 |
| `step4/` | — | — | — | 真实模型冒烟 run3 25/25（5 轮）+ 真实端到端 verdict。**非评测，无准确率结论** |

## 规则

1. **当前基线只看 `phase3/summary.txt`。** 其他目录用于追溯历史，不作为现状证据。
2. 证据文件由脚本生成，不手工编辑计数；发现不一致时应重跑而不是改数字。
3. `phase4/acceptance-summary.txt` 与 `datafix/acceptance-summary.txt` 都是
   `phase3/summary.txt` 的副本：前者停留在 0004，后者的 NOTE 行仍指向 `phase3`。
   这是复制痕迹，不是新的验收结果。
4. `backend-tests.txt` 里只有一行圆点、没有 `N passed` 计数，是因为
   `pytest.ini` 的 `addopts = -q` 叠加命令行 `-q` 变成了 `-qq`；计数需按圆点个数读，
   或重跑 `pytest backend/tests`（不加 `-q`）。
5. 当前基线的完整说明见
   `docs/reports/BASELINE_STEP0_ACCEPTANCE_2026-11-17.md`，对应 git tag `baseline-0005`。
