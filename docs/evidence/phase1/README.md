# 第一阶段证据目录

本目录只包含**离线检测、离线决策和独立 Coraza HTTP 测试**证据。
没有生成/下载/替换任何 PCAP；没有运行实时执行器；没有修改 Suricata 规则。

## 文件

| 文件 | 内容 |
|---|---|
| `pcap_inventory.json` | 3 个 PCAP 路径（2 个唯一文件）的大小、SHA256、包数、时间、协议、流、标签、缺口 |
| `compose_engines_report.json` | Compose Suricata 7.0.11 / Zeek 6.0.4 的任务、版本、原始目录 |
| `compose_suricata_mixed.json` / `compose_suricata_tls.json` | 两个 PCAP 的 Suricata 任务结果 |
| `compose_zeek_mixed.json` / `compose_zeek_tls.json` | 两个 PCAP 的 Zeek 任务结果 |
| `suricata/mixed/`、`suricata/tls/` | 从 Compose 任务复制的 EVE/fast/stats 原始输出 |
| `suricata_report.json` | 告警、SID、误报、标签匹配、规则覆盖 |
| `suricata_alerts.md` | 14 条告警的可读表格 |
| `suricata_decisions.json` / `.tsv` | 离线 DROP_CANDIDATE / REVIEW 映射 |
| `zeek/mixed/`、`zeek/tls/` | 从 Compose 任务复制的 conn/dns/http/ssl 日志 |
| `zeek_report.json` | 协议解析、连接状态、扫描观察、适配器事件 |
| `offline_detector_config.json` | 离线 Zeek 检测器配置（只读日志目录，无执行器） |
| `policy_generated.txt` / `policy_events.txt` | 离线策略与行为事件 |
| `policy_whitelist_stats.txt` / `policy_whitelist_count.txt` | 白名单阻止策略生成 |
| `policy_revoke.json` | 撤销请求状态；`enforcement_rows=0` |
| `policy_tests.txt` | 现有策略测试 6 passed |
| `coraza_http.json` / `.tsv` | 17 个 Coraza HTTP 请求的结果和规则 ID |
| `coraza_echo_access.log` | echo 上游访问日志；正常请求可见、被拦截请求不可见 |
| `coraza_target_check.json` | 17/17 目标端核对 |
| `unified_events_report.json` | 689 事件入库、0 重复、API 200 |

## 复现命令（摘要）

```bash
# PCAP inventory (read-only)
python scripts/phase1_pcap_inventory.py

# Compose 7.0.11 / 6.0.4 offline tasks
python scripts/phase1_compose_engines.py

# Suricata alerts / decisions
python scripts/phase1_suricata_report.py
python scripts/phase1_decisions.py

# Zeek parse + adapter
python scripts/phase1_zeek_report.py

# Offline policy + whitelist + revoke
bash scripts/phase1_policy_tests.sh
python scripts/phase1_revoke_check.py

# Coraza HTTP + echo target correlation
python scripts/phase1_coraza_http_test.py
python scripts/phase1_coraza_echo_check.py

# Unified events/API
python scripts/phase1_unified_events.py
```

> `phase1_coraza_echo_check.py` 读取 PowerShell 采集的 `coraza_echo_access.log`；
> Python 子进程在当前 Windows 沙箱下不能直接打开 Docker named pipe，因此 Docker
> 日志由 PowerShell 单独采集，脚本本身只做相关性核对。
