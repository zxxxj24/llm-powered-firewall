# 第一阶段报告索引

| 报告 | 内容 |
|---|---|
| [01 现有 PCAP 数据资产盘点](01_PCAP_ASSET_INVENTORY.md) | 文件、SHA256、包数、时间、协议、标签、完整性和数据缺口 |
| [02 Suricata 离线检测](02_SURICATA_OFFLINE_TEST.md) | 7.0.11、现有 10 条规则、14 条告警、误报和覆盖 |
| [03 Zeek 离线分析](03_ZEEK_OFFLINE_TEST.md) | 6.0.4、conn/dns/http/ssl、UID/五元组、适配器 |
| [04 离线防御决策](04_OFFLINE_DEFENSE_DECISION.md) | DROP_CANDIDATE/REVIEW、策略生成、白名单、TTL、撤销 |
| [05 Coraza HTTP 测试](05_CORAZA_HTTP_TEST.md) | 17 个明文 HTTP 请求、403、规则、目标端核对 |
| [06 综合验收](06_PHASE1_COMPREHENSIVE_ACCEPTANCE.md) | 能力分类、最终结论、下一阶段条件 |
| [07 测试报告](07_TEST_REPORT.md) | 15 组测试用例、结果、证据、未验证项 |

**总边界**：本阶段只验收离线检测、离线决策和独立 Coraza HTTP；不接真实流量，不把模拟决策写成实际阻断。

证据目录：[docs/evidence/phase1](../../evidence/phase1/)
