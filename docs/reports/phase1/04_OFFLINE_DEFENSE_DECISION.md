# 第一阶段报告 4：离线防御决策验证

**日期**：2026-11-16
**范围**：离线 PASS/DROP 映射、Zeek 策略生成、白名单、TTL、撤销、审计。
**重要边界**：本报告没有启动执行器，没有写 Suricata dataset，没有下发 nftables，也没有丢弃任何真实数据包。

---

## 1. 三层必须分开

| 层 | 本阶段实际内容 | 是否等于“已阻断” |
|---|---|---|
| Suricata 规则动作 | `local.rules` 中 10 条 `alert` 规则；EVE `action=allowed` | 否 |
| 策略中心决策 | 把告警映射为 `DROP_CANDIDATE` / `REVIEW` / `PASS`，或生成 `pending` 策略 | 否 |
| 执行器结果 | **本阶段未运行执行器**；`policy_enforcements` 0 行 | 否 |

因此，本报告中的 `DROP_CANDIDATE` 只是**建议决策**，不能描述成“Suricata 已经丢弃数据包”。

---

## 2. Suricata 防御决策映射

数据来源：[suricata_report.json](../../evidence/phase1/suricata_report.json)、
[suricata_decisions.json](../../evidence/phase1/suricata_decisions.json)、
[suricata_decisions.tsv](../../evidence/phase1/suricata_decisions.tsv)。

### 2.1 映射规则

| 输入 | 现有证据 | 决策 |
|---|---|---|
| 80 条 benign HTTP 标签 | 0 条告警 | **PASS** |
| 9000102 SQLi UNION SELECT | 5 条告警 | **DROP_CANDIDATE** |
| 9000104 SQLi DROP TABLE | 1 条告警 | **DROP_CANDIDATE** |
| 9000105 XSS script tag | 2 条告警 | **DROP_CANDIDATE** |
| 9000106 XSS event handler | 3 条告警 | **DROP_CANDIDATE** |
| 9000108 sensitive `/etc/passwd` | 1 条告警 | **DROP_CANDIDATE** |
| 9000101 TCP SYN scan | 2 条告警 | **REVIEW**（阈值/上下文不足，先不自动封禁） |
| 未匹配规则 | — | **不判定为攻击；进入观察/人工研判** |
| 未标注的 2 条 SYN 告警 | 无 HTTP 标签 | **REVIEW** |

### 2.2 统计

| 决策 | 数量 |
|---|---:|
| DROP_CANDIDATE | **12** |
| REVIEW | **2** |
| PASS（benign 标签） | **80** |
| PASS_WHITELIST | 0（本样本告警源不在白名单） |
| 已执行 DROP | **0** |

### 2.3 证据字段

每条决策保留：

- PCAP：`phase2_mixed.pcap`；
- 时间戳；
- 源/目的 IP、源/目的端口；
- 协议；
- 规则 SID、规则名；
- EVE action（`allowed`，离线）；
- flow_id；
- 建议策略：`action=block`、selector 源 IP、TTL 300 秒、证据引用。

示例：

```json
{
  "rule_sid": "9000102",
  "src_ip": "198.51.100.77",
  "dst_ip": "203.0.113.80",
  "decision": "DROP_CANDIDATE",
  "executed": false,
  "proposed_policy": {"source": "suricata", "action": "block", "ttl_seconds": 300}
}
```

### 2.4 覆盖不足

- 14 条告警中只有 12 条匹配到攻击标签（2 条是未标注的 SYN 扫描）；
- 120 条恶意 HTTP 标签中，**109 条没有对应告警**；
- 路径穿越、命令注入没有独立数据，不能产生基于证据的决策；
- 暴力破解、C2、DNS 异常没有对应 Suricata 规则；
- 因此不能声称“所有攻击都能被决策为 DROP”。

---

## 3. Zeek 动态策略生成

### 3.1 使用现有检测器

使用现有 `gateway/policy_detector/detector.py`，把离线 Zeek `conn.log` 作为输入，数据库隔离为 `llm_firewall_phase1`。这是**实际代码**，不是另写的模拟器。

输入统计：

```text
conn_records=410, dns_records=60, anomalies=1, policies_created=1
```

生成结果：

| 字段 | 值 |
|---|---|
| policy_id | `4de0b6a0-912d-4e78-8748-7992806f0849`（首次生成示例） |
| source | `zeek` |
| action | `block` |
| state | `pending`（没有执行器，未生效） |
| selector | `src_ip=198.51.100.23`，方向 both，协议 any |
| evidence_event_id | `zeek:behavior:be8af66c1b58e79a7ed8d9f7e0023f9d` |
| TTL | 300 秒 |
| 触发原因 | 同一源在窗口内探测 150 个不同目的端口，且状态为 S0/REJ |

对应行为事件：

```text
event_id: zeek:behavior:be8af66c1b58e79a7ed8d9f7e0023f9d
source: zeek
event_type: behavior_anomaly
src_ip: 198.51.100.23
dst_ip: 203.0.113.80
label: attack
severity: 8
```

证据：
[policy_generated.txt](../../evidence/phase1/policy_generated.txt)、
[policy_events.txt](../../evidence/phase1/policy_events.txt)、
[policy_regenerated_stats.txt](../../evidence/phase1/policy_regenerated_stats.txt)。

### 3.2 白名单验证

将 `198.51.100.23/32` 加入 `POLICY_WHITELIST` 后重跑：

```text
anomalies=0, policies_created=0
policy_count=0
```

证据：
[policy_whitelist_stats.txt](../../evidence/phase1/policy_whitelist_stats.txt)、
[policy_whitelist_count.txt](../../evidence/phase1/policy_whitelist_count.txt)。

结论：**白名单能在策略生成前阻止封禁**。

### 3.3 TTL / 撤销

- 生成策略的 `ttl_seconds=300`；
- 因为未运行执行器，没有实际到期删除动作；TTL 只是策略字段；
- 调用现有 `request_revoke` 后，策略从 `pending` 变为 `revoke_requested`；
- `policy_enforcements` 仍为 0 行，说明没有实际执行/撤销网络动作。

撤销证据：
[policy_revoke.json](../../evidence/phase1/policy_revoke.json)

```text
state_before: pending
state_after: revoke_requested
enforcement_rows: 0
```

**不能把 `revoke_requested` 描述为“已撤销网络封禁”**；它只是策略中心的撤销请求。

---

## 4. 策略中心实现检查

| 检查项 | 实现情况 | 证据/结论 |
|---|---|---|
| 统一策略格式 | 有 `PolicyCreate`/`PolicyRead`/`PolicySelector` | **已实现** |
| 策略 ID | UUID 主键 | **已实现** |
| 来源引擎 | `source` 字段（zeek/suricata/api） | **已实现** |
| 检测证据 | `evidence_event_id` + 事件表 | **已实现** |
| 处置动作 | `action`（alert/block/allow） | **已实现** |
| 作用范围 | `selector`（v1 仅源 IP） | **已实现，范围有限** |
| 有效期 | `ttl_seconds`（30–86400） | **已实现** |
| 白名单 | 服务层 `is_whitelisted` + 创建校验 | **已实现** |
| 撤销 | `request_revoke`/API | **已实现** |
| 审计策略变化 | 策略行有 created/updated/revoked 时间，enforcement 表有执行记录；**没有独立不可变变更日志** | **PARTIAL** |

策略 API/服务测试：

```text
6 passed（test_policy.py）
```

覆盖创建、列表、撤销、白名单、端口范围拒绝、目的 IP 范围拒绝、TTL 校验。

证据：[policy_tests.txt](../../evidence/phase1/policy_tests.txt)。

### 4.1 已实现但未在本阶段执行的部分

- `policy_enforcements` 表存在，但本阶段没有执行器写入；
- 策略状态 `active/expired` 的运行时转换没有在本阶段触发；
- 策略变更审计没有独立 append-only 表，只有当前行状态和时间戳。

---

## 5. 结论

1. Suricata 离线告警可以映射为 12 个 `DROP_CANDIDATE` 和 2 个 `REVIEW`；
2. 80 条正常标签映射为 PASS，本样本 0 误报；
3. 现有 Zeek 检测器能从离线 `conn.log` 生成 1 条带证据、TTL、源 IP 的 `pending` 封禁策略；
4. 白名单能阻止该策略生成；
5. 撤销请求能把 `pending` 改为 `revoke_requested`，但没有实际执行器动作；
6. **没有发生任何真实 DROP**；不能把本报告写成实时阻断验收。

### 待补

- 独立、不可变的策略变更审计；
- 更多攻击类型的规则/数据；
- 执行器在线时的 TTL/撤销真实效果；
- 路径穿越、命令注入的独立样本。
