# 数据基础修复证据

| 文件 | 内容 |
|---|---|
| `native-ids-phase3.txt` / `.sql` | 原生标识符字段计数与事件类型计数 |
| `suricata-behavior.txt` | 离线/Compose/lab 的 Flow/DNS/HTTP/TLS 入库结果 |
| `query-api.json` | dst/src port、protocol、原生 ID 查询和未知参数 422 |
| `coraza-fields.txt` | Coraza transaction ID、host、状态、客户端来源 |
| `evidence.json` | `event_id → raw_ref → 原始日志行` 实际证据 |
| `acceptance-summary.txt` | 完整 lab 回归 16 PASS + 1 NOTE |
| `migration-0005.log` | 0005 迁移日志 |
| `backend-tests.txt` | 64 个后端测试 |
| `frontend-build.txt` | 前端构建 |
| `compose-backend-build.txt` | Compose backend 重建 |

实验/验收未修改宿主物理网卡；未开发 PCAP 捕获或 LLM。
