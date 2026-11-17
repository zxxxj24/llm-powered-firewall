# Phase-4 证据目录

> **历史快照，不是当前基线。**
> 本目录记录 2026-11-16 19:22 的 phase-4 实验：迁移 **0004**、**58** 个后端测试。
> 当前验收基线是 `docs/evidence/phase3/summary.txt`（迁移 **0005**、**64** tests、
> 16 PASS + 1 NOTE）。引用本次回归数据前请先确认迁移版本，不要把 58 tests 或
> 0004 当成现状。

本目录记录原生规则置信度分流与高置信度阻断实验。

| 文件 | 内容 |
|---|---|
| `high-confidence-suricata.txt` | 正常 200、SQLi 被丢弃、目标端无 SQLi、EVE action=blocked |
| `zeek-high-block.txt` | Zeek 0.9 策略 active、dataset 命中、curl 失败 |
| `final-routing.txt` | 最终事件分流统计、0 重复 event_id |
| `llm-worker-disabled.txt` | 低置信度队列 1 条；LLM 未配置，worker 未调用 |
| `coraza-status.json` | 正常 200、SQLi 403、XSS 403 |
| `coraza-routing.json` | 真实 Coraza audit 的分类：正常 record、攻击 auto_block |
| `acceptance-summary.txt` | 当时 phase-3 lab 汇总的**副本**；首行仍写 0004，勿当现状引用 |
| `migration-0004.log` | 迁移 0004 |
| `backend-tests.txt` | 当时 58 个后端测试通过（非当前 64） |
| `frontend-build.txt` | `vue-tsc + vite build` 通过 |
| `compose-backend-build.txt` | Compose backend 重建 |
| `compose-health.json` | 新 backend 版本 0.3.0；迁移 head 0004 |
| `compose-analysis-queue.json` | Compose 新 backend 的真实请求与 1 条队列 |
| `compose-event-routes.json` | 新事件 `record/llm_review/auto_block` 字段 |

实验环境：WSL2 netns/veth + Compose Coraza；未修改宿主机物理网卡，未接真实流量。
