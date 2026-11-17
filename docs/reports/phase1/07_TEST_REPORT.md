# 第一阶段测试报告

> 范围说明（2026-11-17）：项目是纯软件交付；本报告中的物理双网卡/硬件部署
> 属于部署方外部事项，不是本项目开发或验收任务。

**日期**：2026-11-16
**测试对象**：现有离线检测、离线决策、Coraza 独立 HTTP、统一事件接入
**测试结论**：**15 组测试全部通过，0 个测试失败；存在数据缺口和未验收项，不能据此宣称真实网络实时防御完成。**

---

## 1. 测试环境

| 组件 | 版本/环境 |
|---|---|
| Suricata（Compose，测试实际使用） | **7.0.11** |
| Zeek（Compose，测试实际使用） | **6.0.4** |
| Coraza / CRS | **4.25.2 / 4.25.2**，Caddy → echo |
| PostgreSQL | 16 |
| 后端 API | Compose 内运行；测试库 `llm_firewall_test`、离线库 `llm_firewall_phase1` |
| 前端 | Vite 6.4.6，`npm run build` |
| 测试输入 | 仓库现有 `phase2_mixed.pcap`、`phase2_tls.pcap`；未生成/下载/替换 PCAP |
| Suricata 规则 | 现有 `configs/suricata/local.rules` 10 条，未扩充 |
| 实时执行器 | **未启动**；没有实际 DROP |

---

## 2. 测试用例与结果

| ID | 测试 | 方法 | 结果 |
|---|---|---|---|
| T01 | PCAP 资产盘点 | `phase1_pcap_inventory.py` 只读解析 | **PASS**：3 路径 / 2 唯一文件 / 2,804 包 |
| T02 | Suricata 主样本检测 | Compose 7.0.11 离线任务 | **PASS**：14 告警，6/10 规则命中 |
| T03 | Suricata TLS 样本 | Compose 7.0.11 离线任务 | **PASS**：0 告警，仅 TLS 元数据 |
| T04 | Zeek 主样本 | Compose 6.0.4 离线任务 | **PASS**：conn 410 / dns 60 / http 200 |
| T05 | Zeek TLS 样本 | Compose 6.0.4 离线任务 | **PASS**：conn 1 / ssl 1，SNI `phase2.example` |
| T06 | 事件适配器 | `parse_suricata/parse_zeek/parse_coraza` | **PASS**：689 事件，0 解析错误 |
| T07 | 离线 Zeek 策略生成 | 现有 `policy_detector.py --once` | **PASS**：1 条 `pending` 策略，TTL 300 |
| T08 | 白名单 | 同 T07，加入 `198.51.100.23/32` | **PASS**：0 策略生成 |
| T09 | 撤销 | 现有 `request_revoke` | **PASS**：pending → revoke_requested，0 enforcement |
| T10 | Coraza 正常请求 | 5 个明文 HTTP | **PASS**：5/5 HTTP 200 |
| T11 | Coraza 恶意请求 | 12 个 SQLi/XSS/命令注入/路径穿越 | **PASS**：12/12 HTTP 403 |
| T12 | Coraza 目标端核对 | echo 访问日志 | **PASS**：5 正常可见，0 拦截可见（17/17） |
| T13 | 统一事件入库/API | 689 事件 + TestClient | **PASS**：0 重复，API 200 |
| T14 | 后端测试 | `pytest backend/tests -q` | **PASS**：49 passed |
| T15 | 前端构建 | `npm run build` | **PASS**：vue-tsc + vite build 成功 |

> T14 的测试输出为 49 个通过点；`backend/tests` 共 49 个测试。
> T15 只有构建成功，不等于完成了浏览器级 UI 验收。

---

## 3. 关键测试结果

### 3.1 PCAP 数据

- 唯一 PCAP：2 个；唯一数据包 2,804；
- `phase2_mixed.pcap`：200 HTTP、60 DNS、350 TCP 会话、150 SYN 扫描流；
- `phase2_tls.pcap`：6 包、1 个 TLS 1.3 握手，`established:false`；
- 发现一个同 SHA256 副本；
- 两个唯一文件的精确重复包均为 0；
- **路径穿越 0 个独立标签场景；命令注入 0 个标签场景；TLS 只有 1 个会话。**

### 3.2 Suricata 7.0.11

- `phase2_mixed.pcap`：14 条告警；
- 命中规则：9000101（2）、9000102（5）、9000104（1）、9000105（2）、9000106（3）、9000108（1）；
- 未命中：9000103、9000107、9000109、9000110；
- 80 条 benign 标签：0 告警，0 误报；
- 14 条告警中 12 条匹配到恶意标签；2 条是未标注的 SYN 扫描；
- 120 条恶意标签中 109 条没有告警；
- EVE action=`allowed`，**没有实际丢包**。

### 3.3 Zeek 6.0.4

- 主样本：conn 410、dns 60、http 200、无 ssl；
- TLS 样本：conn 1、ssl 1，SNI `phase2.example`；
- 适配器：670 + 2 事件，0 解析错误；
- 扫描观察：一个源对 150 个目的端口探测；
- 日志数量不是攻击数量。

### 3.4 离线策略

- 生成策略：source=`zeek`，action=`block`，state=`pending`，TTL=300，selector 源 IP；
- 白名单：0 条策略；
- 撤销：`revoke_requested`；
- `policy_enforcements`：0 行；
- **没有执行器动作，没有网络封禁。**

### 3.5 Coraza

- 5 个正常请求：200，到达 echo；
- 12 个攻击请求：403，全部未到达 echo；
- 规则命中包含 942xxx、941xxx、9301xx、932xxx、949110；
- 仅明文 HTTP；没有 HTTPS/TLS 终止。

### 3.6 统一事件

- 689 事件：Suricata 14、Zeek 672、Coraza 3；
- 重复 `event_id`：0；
- `raw_data` 缺失：0；
- `/api/v1/events` 200，单事件详情 200；
- 前端构建通过，未做浏览器级展示验收。

---

## 4. 未通过/未验证项

本阶段**没有测试失败项**，但有以下未验证/数据不足项：

| 项目 | 状态 | 原因 |
|---|---|---|
| 5 个 TLS 会话 | 无法验证 | 只有 1 个未完成握手 |
| 路径穿越 3 个场景 | 无法验证 | 0 个独立标签场景 |
| 命令注入 3 个场景 | 无法验证 | 0 个标签场景 |
| 暴力破解检测 | 未验证 | 30 条标签，但无专门规则验证 |
| C2/DNS 异常策略 | 未验证 | 有日志，无对应规则/阈值验证结果 |
| HTTPS 请求体检测 | 未实现 | 无 TLS 解密 |
| 前端实时展示 | PARTIAL | 构建通过，无浏览器验收 |
| 策略不可变审计 | PARTIAL | 有状态/时间戳，无独立变更日志 |
| 真实网络实时阻断 | 未验收 | 本阶段不接真实流量，不运行执行器 |
| 物理双网卡生产部署 | 未实现 | 未执行 |

---

## 5. 证据文件

| 证据 | 路径 |
|---|---|
| PCAP 盘点 | [pcap_inventory.json](../../evidence/phase1/pcap_inventory.json) |
| Compose 任务/版本 | [compose_engines_report.json](../../evidence/phase1/compose_engines_report.json) |
| Suricata 原始 EVE | [suricata/mixed](../../evidence/phase1/suricata/mixed)、[suricata/tls](../../evidence/phase1/suricata/tls) |
| Suricata 汇总 | [suricata_report.json](../../evidence/phase1/suricata_report.json) |
| 告警表 | [suricata_alerts.md](../../evidence/phase1/suricata_alerts.md) |
| 决策映射 | [suricata_decisions.json](../../evidence/phase1/suricata_decisions.json) |
| Zeek 原始日志 | [zeek/mixed](../../evidence/phase1/zeek/mixed)、[zeek/tls](../../evidence/phase1/zeek/tls) |
| Zeek 汇总 | [zeek_report.json](../../evidence/phase1/zeek_report.json) |
| 策略生成 | [policy_generated.txt](../../evidence/phase1/policy_generated.txt) |
| 白名单 | [policy_whitelist_stats.txt](../../evidence/phase1/policy_whitelist_stats.txt) |
| 撤销 | [policy_revoke.json](../../evidence/phase1/policy_revoke.json) |
| Coraza 结果 | [coraza_http.json](../../evidence/phase1/coraza_http.json)、[coraza_target_check.json](../../evidence/phase1/coraza_target_check.json) |
| echo 目标日志 | [coraza_echo_access.log](../../evidence/phase1/coraza_echo_access.log) |
| 统一事件 | [unified_events_report.json](../../evidence/phase1/unified_events_report.json) |
| 后端测试 | [backend-tests.txt](../../evidence/phase1/backend-tests.txt) |
| 前端构建 | [frontend-build.txt](../../evidence/phase1/frontend-build.txt) |

---

## 6. 复现命令

```bash
# 1. PCAP 只读盘点
python scripts/phase1_pcap_inventory.py

# 2. 使用 Compose 7.0.11 / 6.0.4 跑离线任务
python scripts/phase1_compose_engines.py

# 3. Suricata 告警与决策
python scripts/phase1_suricata_report.py
python scripts/phase1_decisions.py

# 4. Zeek 解析与适配器
python scripts/phase1_zeek_report.py

# 5. 离线策略、白名单、撤销
bash scripts/phase1_policy_tests.sh
python scripts/phase1_revoke_check.py

# 6. Coraza 17 个 HTTP 请求与目标端核对
python scripts/phase1_coraza_http_test.py
python scripts/phase1_coraza_echo_check.py

# 7. 统一事件入库/API
python scripts/phase1_unified_events.py

# 8. 后端/前端
pytest backend/tests -q
cd frontend && npm run build
```

---

## 7. 最终判定

**测试报告结论：离线检测、离线决策逻辑、独立 Coraza HTTP 和统一事件接入均已通过现有数据上的验证；没有实际实时阻断验收。**

详细分项报告：

- [01 PCAP 数据资产](01_PCAP_ASSET_INVENTORY.md)
- [02 Suricata 离线检测](02_SURICATA_OFFLINE_TEST.md)
- [03 Zeek 离线分析](03_ZEEK_OFFLINE_TEST.md)
- [04 离线防御决策](04_OFFLINE_DEFENSE_DECISION.md)
- [05 Coraza HTTP](05_CORAZA_HTTP_TEST.md)
- [06 综合验收](06_PHASE1_COMPREHENSIVE_ACCEPTANCE.md)
