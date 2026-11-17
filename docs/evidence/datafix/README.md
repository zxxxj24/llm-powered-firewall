# 数据基础修复证据

> **快照说明（2026-11-16 21:50，迁移 0005、64 tests）。**
> 本目录的 `acceptance-summary.txt` 是 `docs/evidence/phase3/summary.txt` 的副本，
> 因此第 17 行 NOTE 仍指向 `phase3` 目录——这是复制痕迹，不是路径错误。
> 当前基线以 `docs/evidence/phase3/summary.txt` 为准。

| 文件 | 内容 |
|---|---|
| `native-ids-phase3.txt` / `.sql` | 原生标识符字段计数与事件类型计数 |
| `suricata-behavior.txt` | 离线/Compose/lab 的 Flow/DNS/HTTP/TLS 入库结果 |
| `query-api.json` | dst/src port、protocol、原生 ID 查询和未知参数 422 |
| `coraza-fields.txt` | Coraza transaction ID、host、状态、客户端来源 |
| `evidence.json` | `event_id → raw_ref → 原始日志行` 实际证据 |
| `acceptance-summary.txt` | phase3 汇总副本（0005，16 PASS + 1 NOTE） |
| `migration-0005.log` | 0005 迁移日志 |
| `backend-tests.txt` | 64 个后端测试（仅有圆点行，`-qq` 抑制了计数行） |
| `frontend-build.txt` | 前端构建 |
| `compose-backend-build.txt` | Compose backend 重建 |

实验/验收未修改宿主物理网卡；未开发 PCAP 捕获或 LLM。
