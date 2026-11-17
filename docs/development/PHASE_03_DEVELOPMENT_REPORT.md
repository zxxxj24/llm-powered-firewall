# 第三步开发与验收报告：双网卡透明串接、双向实时检测与联动阻断

**项目**：LLM-Intelligent-Firewall
**阶段**：第三步
**日期**：2026-11-16

> 后续变更：第四阶段已增加事件置信度/分流、`analysis_requests` 低置信度队列和
> 可选 LLM worker；见 [原生规则与置信度分流验收报告](../reports/phase4/PHASE4_NATIVE_RULES_ACCEPTANCE.md)。
> 本报告仍是第三步的实时 lab 记录，不能替代第四阶段验收。
>
> **范围修订（2026-11-17）**：项目是纯软件交付；本报告中的物理双网卡、硬件
> bypass/HA 不在项目范围，由部署方负责；lab 结果不等于物理生产部署。

**结论**：在隔离 Linux 网络命名空间实验中，已经建立**可工作的 L2 透明桥接 +
Suricata AF_PACKET IPS 双向同步阻断 + Zeek 实时分析 + 策略联动动态阻断 + 实时事件入库**
闭环；原有离线检测保留。

**第一版范围**：目标是**把 Suricata/Zeek 做成可实时防御的形态**，并在隔离实验
中跑通；第一版**不接入生产真实流量、不修改宿主机物理网卡**。真实流量接入、
物理双网卡上线、Nginx TLS + 真实 Coraza 上游、HTTPS 解密、HA/bypass、认证/RBAC、
LLM 研判均在后续阶段。

> 证据目录：[docs/evidence/phase3/](../evidence/phase3/)。
> 部署手册：[gateway/README.md](../../gateway/README.md)。
> 样本仍是第二阶段的合成/夹具数据，不是真实采集流量；第三步没有生成、下载或替换 PCAP。

---

## 1. 当前架构审查结果

### 1.1 审查方法

以当前工作区实际代码/配置为准，检查了：

```text
docker-compose.yml
backend/detection/{service,clients,adapters}.py
backend/realtime/{collector,records,tailer,spool}.py
backend/policy/service.py
backend/models/{security_event,detection_task,policy}.py
backend/migrations/versions/0001..0003
backend/api/v1/endpoints/{detection,events,policies}.py
engines/common/runner.py
gateway/{suricata,zeek,policy_executor,policy_detector,network,lab}
frontend/src/{views,api,router,layouts}
docs/architecture/*.md
docs/development/*.md
```

### 1.2 实施前结论复核

| 旧结论 | 复核结果 | 证据 |
|---|---|---|
| Suricata 使用 `-r` 离线 PCAP | 实施前正确；第三步新增在线路径，`-r` 保留 | `engines/common/runner.py`；`gateway/suricata/suricata-ips.yaml` |
| Zeek 使用 `-r` 离线 PCAP | 实施前正确；第三步新增 `-i zeek0` 实时路径 | `gateway/zeek/realtime.zeek`；`07-zeek-live.txt` |
| Coraza 是 Caddy→echo 测试反代 | 正确；第三步没有改成生产链路 | `docker-compose.yml` 的 `BACKEND=echo:80` |
| Compose 默认 bridge，无网关能力 | 正确；第三步没有把 Compose 当数据面 | `docker-compose.yml`；`gateway/lab/lab.sh` |
| 没有真正的网关路由/NAT/nftables/NFQUEUE/AF_PACKET | 实施前正确；第三步新增 AF_PACKET IPS L2 数据面 | `gateway/`、`04-afpacket.txt` |
| 没有完整实时事件链路 | 实施前正确；第三步新增 tail/spool/幂等入库 | `backend/realtime/`、`08-events-db.txt` |

### 1.3 功能状态分类（第三步后）

**已实现且正确**

- 离线三引擎任务、原始日志、适配器、事件/任务 API/前端；
- 双向 L2 转发、Suricata AF_PACKET IPS PASS/DROP；
- Zeek 实时 conn/dns/http/ssl；
- 实时事件采集、幂等 ID、spool、PostgreSQL；
- 策略模型/API/执行审计、TTL/白名单/撤销；
- Zeek 行为异常 → 策略 → Suricata dataset → 内联 DROP；
- 管理口与业务桥接隔离（实验）；
- 原有离线 PCAP 兼容。

**已实现但不完整**

- 物理双网卡上线、驱动/MTU/offload/交换机串联位置；
- Coraza 生产 Web 链路（仍是测试反代）；
- 真实 Zeek TAP/SPAN（实验用 `tc mirred`）；
- 生产级监控、日志轮转、spool 容量、规则版本化；
- 策略范围（仅源 IP；端口/协议范围明确拒绝）；
- 已建立连接的处理（dataset 丢弃后续包，连接会停滞；未做 conntrack 主动清理）。

**已实现但设计错误（已纠正）**

- 早期文档建议 NFQUEUE；第三步按用户目标改为 AF_PACKET IPS，并明确不能混配 L3 NAT；
- 早期假设 nftables set 可以阻断 Zeek 封禁；实验证明对 AF_PACKET 转发帧无效，
  改为 Suricata dataset；
- Zeek “仅旁路、不参与响应”的旧表述已纠正为“实时分析 + 策略联动动态阻断”；
- Coraza 测试反代不能表述为生产 Web 防护，已统一边界。

**尚未实现**

- 真实物理双网卡生产部署；
- L3 路由/NAT/DNAT 网关；
- Nginx TLS + 真实内部上游；
- HTTPS 解密/中间人；
- HA/VRRP/硬件 bypass；
- 认证/RBAC/审计；
- LLM 研判/自动阻断；
- 完整生产规则库/准确率评估。

---

## 2. 双网卡透明串接实际实现

### 2.1 部署模式

选择**纯二层透明桥接**：

```text
p3cli 10.10.1.2/24 ─ p3sw(br-lan) ─ lan0 [p3gw] wan0 ─ p3wan ─ p3inet 203.0.113.10/24
                                                       │
                                                   mgmt0 192.0.2.2/24
                                                       │
                                               veth-mgmt-host 192.0.2.1/24
```

- `wan0`/`lan0` 无 IP；`ip_forward=0`；没有 NAT；
- `mgmt0` 独立，不接入桥接；
- p3wan 只作为“上游路由器/Internet”测试侧，提供 NAT/DNAT 到内网测试服务；
- p3sw 是 LAN 交换机模拟；同一交换机内部 p3cli→p3lan 不经过网关（保护边界）。

### 2.2 生产脚本

- `gateway/network/preflight.sh`：只读识别网卡、MAC、链路、MTU、offload、路由；
- `gateway/network/setup-transparent.sh`：显式 `--apply`，只做 up/MTU/offload，
  不添加 IP、不建 bridge、不写 NAT；保存变更前状态；
- `gateway/network/rollback.md`：带外回滚步骤；
- `gateway/systemd/phase3-suricata.service` 等 unit 模板。

**状态**：实验 PASS；物理主机 **NOT_IMPLEMENTED**（未获授权/未在真实网卡执行）。

---

## 3. WAN/LAN 双向转发验证

证据：`01-topology.txt`、`05-baseline.txt`、`05-wan0-capture.txt`、`05-lan0-capture.txt`。

| 方向 | 测试 | 结果 |
|---|---|---|
| 内网 → 外网 | p3cli `curl http://203.0.113.10/` | **200** |
| 外网 → 内网 | p3inet `curl http://203.0.113.1/`（DNAT 到 10.10.1.10:80） | **200** |
| 同一交换机内 | p3cli → p3lan | 200，但不经过网关（已记录边界） |
| 网关停机 | 停止 Suricata 后 p3cli → 外网 | 失败（fail-closed） |

抓包/计数器：

- `05-wan0-capture.txt` / `05-lan0-capture.txt` 显示双向 SYN/HTTP 包；
- `tc -s filter` 显示镜像包计数；
- 目标端 `inet-http.log` / `lan-http.log` 有真实请求；
- 路由表显示 p3cli/p3lan 默认经 10.10.1.1，p3wan 负责 NAT/DNAT。

**状态**：PASS（隔离实验）；物理双网卡 **PARTIAL/NOT_EXECUTED**。

---

## 4. Suricata AF_PACKET IPS 与阻断验证

### 4.1 实现

- `gateway/suricata/suricata-ips.yaml`：
  - `wan0`/`lan0` 双向 `copy-mode: ips` + `copy-iface`；
  - 不同 `cluster-id`、相同 `threads`、`defrag: no`、`buffer-size: 64535`；
  - `runmode: autofp`，`stream.inline: yes`，`stream.midstream: no`；
  - `rule-files: local.rules + phase3-enforcement.rules`。
- `gateway/suricata/inline-test.rules`：仅实验加载的 PASS/DROP 规则；
- `gateway/suricata/phase3-enforcement.rules`：两条 dataset `drop ip` 原语；
- `gateway/policy_executor/suricata.py`：`suricatasc dataset-add/remove`。

### 4.2 实际启动证据

`04-afpacket.txt`：

```text
af-packet: wan0: AF_PACKET IPS mode activated wan0->lan0
af-packet: lan0: AF_PACKET IPS mode activated lan0->wan0
threads: Threads created -> RX: 2 W: 1 ...
```

Suricata 版本：实验 **7.0.17**；仓库生产镜像仍固定 `jasonish/suricata:7.0.11`。

### 4.3 PASS / DROP

`06-suricata-actions.txt`：

| 用例 | 客户端 | 目标端 | 结论 |
|---|---|---|---|
| 正常 `/` | 200 | 收到 | PASS |
| `/phase3-pass-test` | 200 | 收到 | 显式 PASS |
| `/phase3-drop-test` | 失败 | **无记录** | 真实 DROP |
| 出站 SQLi `/ ?id=1 UNION SELECT` | 200 | 收到 | 告警但放行 |
| 入站 SQLi（DNAT） | 200 | 收到 | 告警但放行 |

EVE：

- `PHASE3 INLINE DROP TEST http uri`，`action=blocked`；
- `PHASE2 SQLi UNION SELECT`，`in_iface=lan0` 和 `in_iface=wan0` 各至少一条；
- `ips.blocked` / `ips.accepted` 计数可对应。

### 4.4 关键版本问题

实验发现 Suricata **7.0.3** 在 AF_PACKET IPS + `stream.inline: yes` 下会丢弃部分
较大的 TCP 响应（`stream_error`），表现为 404/大页面请求失败。升级到 **7.0.17**
后同一配置通过。生产 7.0.11 必须在目标镜像上复跑 lab，或升级到已验证补丁版本；
不能把 7.0.17 的实验结论直接当成 7.0.11 已验证。

### 4.5 故障行为

`14-suricata-failure.txt`：停止 Suricata 后转发失败（**fail-closed**）；重启后恢复。
当前未实现 hardware bypass/HA；这是明确的安全取舍。

**状态**：PASS（实验）；生产镜像/物理网卡 **PARTIAL**。

---

## 5. Zeek 实时分析与动态阻断联动

### 5.1 实时输入

- `tc mirred` 把 `wan0`/`lan0` ingress 镜像到 `zeek0`；
- `zeek -i zeek0` 实时输出 JSON conn/dns/http/ssl；
- `07-zeek-live.txt`：四个日志均有内容，`tc` 镜像计数 >0；
- Zeek 不在转发链，不返回 verdict。

### 5.2 行为检测

`gateway/policy_detector/detector.py`：

- 10 秒窗口、同一源 IP 唯一目的端口 ≥20、仅扫描状态（S0/REJ/RSTO/RSTR）；
- 生成 `behavior_anomaly` 结构化事件；
- 通过策略中心创建 `source=zeek`、带 TTL/原因/证据的封禁策略；
- 白名单、去重键、cooldown、TTL/撤销；
- 单条普通 DNS/连接不会触发封禁。

### 5.3 动态阻断

`09-dynamic-block.txt` / `10-ttl-expiry.txt`：

```text
端口扫描 → Zeek conn.log → detector 阈值命中
  → behavior_anomaly 事件
  → policies(source=zeek, action=block, ttl=30)
  → executor: dataset-add phase3_blocked ip 10.10.1.2
  → Suricata drop ip + dataset:isset
  → 客户端 curl 失败；EVE 出现 "PHASE3 dynamic blocked source" action=blocked
  → 30 秒后 dataset 移除；curl 恢复 200；policy=expired
```

### 5.4 为什么不是 nftables

实验明确证明：

- `netdev` ingress nftables 计数器增加，但客户端仍收到 200；
- `netdev` egress 对 AF_PACKET 发送帧计数为 0；
- 透明桥实际执行点必须是 Suricata 本身。

因此使用 Suricata dataset 执行内联 DROP；`gateway/policy_executor/nftables.py`
仅保留为主机栈/管理面可选执行器，**不用于宣称透明桥阻断**。这是对原设计的
证据化纠正，不是无理由更换技术。

数据集的持久化取舍：

- 规则不使用 `state`，避免过期 IP 在 Suricata 重启后被重新加载；
- 执行器启动/重启时 `dataset-clear`，再从 DB 的 active 策略重建；
  DB 不可用时用本地 `policy-active.json`；
- systemd 用 `PartOf=phase3-suricata.service` 让执行器随 Suricata 重启；
  实验脚本在重启后调用 `executor.py --reconcile`。

**状态**：PASS（实验）；生产 Zeek TAP/SPAN、更多行为模型 **PARTIAL/NOT_IMPLEMENTED**。

---

## 6. Coraza 原有能力兼容性

- 没有修改 Coraza 容器/CRS 规则；
- `backend/detection/adapters.py` 的 Coraza 解析仍保留规则 ID/消息/严重度/
  `is_interrupted`/`outcome` 语义；
- `test_coraza_adapter_preserves_rules_and_outcomes` 通过（`16-coraza.txt`）；
- 实时 `coraza_event` 使用同一 builder，保留 `action=block`/`verdict=rejected`。

**限制**：

- 当前 Compose 中 Coraza 仍是 `Caddy → echo` 测试反代；
- 没有 Nginx TLS、真实上游、证书、HTTPS 解密；
- 因此不能宣称生产 Web 请求已受 Coraza 保护。**状态：PARTIAL**。

---

## 7. 实时事件接入

### 7.1 实现

- `backend/realtime/collector.py`：tail EVE/Zeek/Coraza；
- 事件 ID = `sha256(source|file|offset|raw_line)`，重复消费幂等；
- offset 状态原子保存；轮转/截断重置；
- 写库失败 → `data/spool` JSONL；恢复重放；
- 新字段：`collector/ingest_time/ingress_interface/traffic_direction/action/verdict/
  flow_id/raw_ref/policy_id`；
- 原始记录仍在 `raw_data.record`，`raw_ref` 指向文件行。

### 7.2 验证

`08-events-db.txt`：

- Suricata/Zeek 事件均入库；
- `traffic_direction` 同时有 `lan_to_wan` / `wan_to_lan`；
- `ingress_interface` 有 `lan0`/`wan0`/`zeek0`；
- `action=observe`（遥测）、`alert/accepted`、`block/dropped` 可区分。

`12-db-outage.txt`：

- PostgreSQL 停止时转发继续（`db_down_curl=404`，目标端可达）；
- 采集器 spool 文件增加；
- PostgreSQL 恢复后事件补写，spool 清空；
- 转发继续 200。

**状态**：PASS（实验）。

---

## 8. 开发文档冲突修正

| 文档 | 修改点 |
|---|---|
| `README.md` | 改为第三步状态；明确已实现/未实现；新增 gateway、策略 API、实时事件、49 测试 |
| `docs/architecture/GATEWAY_ARCHITECTURE_AUDIT.md` | 新增“第三步实施后复核”；纠正 NFQUEUE 建议；更新 Zeek/事件/策略/阻断现状 |
| `docs/architecture/INTELLIGENT_FIREWALL_GATEWAY_DESIGN.md` | v2：L2 透明桥接、AF_PACKET IPS、dataset 执行、Zeek 联动、Coraza 边界、双向路径 |
| `docs/development/GATEWAY_IMPLEMENTATION_ROADMAP.md` | 第三步状态表；NFQUEUE→AF_PACKET；已完成/待做 |
| `docs/development/GATEWAY_ARCHITECTURE_FIX_REPORT.md` | FIX-04..09：NFQUEUE、nftables、Zeek、Coraza、data README、阶段状态 |
| `docs/development/PHASE_02_DEVELOPMENT_REPORT.md` | 历史横幅；Zeek 表述修正；指向第三步报告 |
| `data/README.md` | 修正“无样本”旧说明；记录样本来源/spool 约定 |
| `engines/README.md` | 明确离线 runner 与在线 gateway 两个部署面 |
| `backend/tests/README.md` | 49 测试；第三步覆盖说明 |

保留：第二阶段离线 `-r`、原始日志、适配器、SecurityEvent/API、Caddy→echo 测试链路。

---

## 9. 新增/修改代码、配置、迁移

```text
backend/realtime/{__init__,records,tailer,spool,collector}.py
backend/policy/{__init__,service}.py
backend/models/policy.py
backend/models/security_event.py        # 实时字段
backend/schemas/{event,policy}.py
backend/api/v1/endpoints/policies.py
backend/api/v1/router.py
backend/migrations/versions/0003_realtime_gateway.py
backend/tests/{test_realtime,test_policy}.py

gateway/network/{preflight.sh,setup-transparent.sh,rollback.md}
gateway/suricata/{suricata-ips.yaml,phase3-enforcement.rules,inline-test.rules}
gateway/zeek/realtime.zeek
gateway/event_collector/config.json
gateway/policy_detector/{detector.py,config.json}
gateway/policy_executor/{executor.py,suricata.py,nftables.py,config.json}
gateway/systemd/phase3-*.service
gateway/lab/*.sh
gateway/README.md
frontend/src/api/policies.ts
frontend/src/views/PoliciesView.vue
frontend/src/router/index.ts
frontend/src/layouts/AppLayout.vue
```

---

## 10. 测试结果与未通过项

### 10.1 后端

```text
pytest backend/tests -q
49 passed
```

新增覆盖：实时事件 ID/字段/方向、spool、策略 API/白名单/TTL/端口范围拒绝。

### 10.2 前端

```text
npm run build
vue-tsc --noEmit + vite build 成功
```

已生成 `PoliciesView` 页面；类型检查通过。

### 10.3 第三步隔离验收

最终 `summary.txt`：**16 项 PASS + 1 条 NOTE，0 FAIL**（隔离实验室）。
以下“PASS”均限定在该实验环境，不等于物理生产部署。

| 项目 | 状态 | 证据 |
|---|---|---|
| 数据库迁移到 0003 | PASS | `02-migration.log` |
| Suricata AF_PACKET IPS 双接口 | PASS | `04-afpacket.txt` |
| 双向流量经过网关 | PASS | `05-baseline.txt` |
| Suricata PASS | PASS | `06-suricata-actions.txt` |
| Suricata DROP（目标端无记录） | PASS | `06-suricata-actions.txt` |
| Suricata 双向检测事件 | PASS | `06-suricata-actions.txt` |
| Zeek 实时 conn/dns/ssl/http | PASS | `07-zeek-live.txt` |
| 实时事件入库 | PASS | `08-events-db.txt` |
| Zeek 动态阻断 | PASS | `09-dynamic-block.txt` |
| TTL 自动过期 | PASS | `10-ttl-expiry.txt` |
| 策略 API/白名单/撤销 | PASS | `11-api-policy.txt` |
| DB 故障隔离 + spool 补写 | PASS | `12-db-outage.txt` |
| Zeek 故障隔离 | PASS | `13-zeek-failure.txt` |
| Suricata fail-closed/重启 | PASS（最终运行） | `14-suricata-failure.txt` |
| 离线 PCAP 兼容 | PASS | `15-offline.txt` |
| Coraza 适配器/同步语义 | PASS（仅适配器） | `16-coraza.txt` |
| 物理双网卡生产部署 | NOT_IMPLEMENTED | 未执行 |
| Nginx TLS + 真实 Coraza 上游 | NOT_IMPLEMENTED | 仍为 Caddy→echo |
| HA/bypass | NOT_IMPLEMENTED | Suricata fail-closed |
| 认证/RBAC/LLM | NOT_IMPLEMENTED | 未实现 |

> 最终验收统一使用 `/var/run/phase3-lab/suricata.pid`；`14` 应显示
> `suricata_down_curl=FAIL`、`suricata_up_curl=200`。不能把“容器/进程还在”
> 当成 fail-closed 证据。

### 10.4 离线兼容细节

`15-offline.txt`：

```text
suricata_rc=0, alerts=14, raw=1007
zeek_rc=0, conn=410, dns=60, http=200
offline_suricata=PASS
offline_zeek=PASS
```

`ssl.log` 对 `phase2_mixed.pcap` 缺失是预期的（该样本没有 TLS）；第二阶段
TLS 夹具仍保留在 `data/test_samples/phase2_tls.pcap`。

---

## 11. 当前仍未实现的功能

1. 真实物理双网卡部署与生产网络变更；
2. L3 路由/NAT/DNAT 网关（与 L2 不混配）；
3. Nginx TLS + Coraza 连接器 + 真实内部上游；
4. HTTPS 解密/TLS 中间人；
5. HA/VRRP/硬件 bypass；
6. 认证/RBAC/审计/速率限制；
7. 端口/协议范围策略、策略冲突检测、审批流；
8. Zeek 更多行为模型与生产 TAP/SPAN；
9. 生产级监控/告警/日志轮转/spool 容量；
10. LLM 研判/自动策略；
11. 生产规则库/准确率/误报率评估；
12. 真实采集流量验收（本次只有实验室受控 HTTP/DNS/TLS 流量）。

---

## 12. 下一阶段建议

1. **先在真实 Linux 双网卡主机做维护窗口部署**：
   `preflight.sh` → 记录状态 → `setup-transparent.sh --apply` → 带外验证 →
   `suricata -T` → 小流量 PASS → 单条 DROP → 再渐进启用规则；
2. **用生产镜像 7.0.11 复跑 lab**，确认 7.0.3 的 inline 大包问题不在 7.0.11 出现；
   若仍出现，升级到已验证的 7.0.x 补丁版本；
3. **补生产 Web 链路**：Nginx TLS + Coraza 连接器 + 真实上游，验证 403 时上游无记录；
4. **补可观测性**：Suricata `ips.accepted/blocked`、dataset 大小、spool、Zeek capture loss、
   策略执行失败、管理口健康；
5. **补 HA/bypass**：至少硬件 bypass 或双机 VRRP；Suricata fail-closed 必须有明确运维预案；
6. **补认证/RBAC/审计**，再考虑公网管理面；
7. **最后接 LLM 异步研判**，且只作为建议，不直接控制数据面。

---

## 13. 最终判断

- **当前是否已经实现内网与外网双向防护？**
  - 在隔离 Linux 实验中：**是**。LAN→WAN 和 WAN→LAN 都经过 Suricata AF_PACKET IPS，
    双向 PASS/DROP 已验证。
  - 在真实物理双网卡生产环境：**否，尚未部署**。
- **两个方向的流量是否都经过实际检测路径？**
  - 是（实验）。EVE `in_iface=lan0/wan0`、Zeek conn/http、目标端日志、抓包均可对应。
- **Suricata 是否真正具备实时同步阻断能力？**
  - 是（实验）。专用 DROP 规则使目标端无请求记录，EVE `action=blocked`；
    `stream.inline: no` 时同一规则不丢弃，证明不是“只告警”。
- **Zeek 是否真正能够实时分析并触发动态阻断？**
  - 是（实验）。行为阈值 → `behavior_anomaly` → 策略 → `dataset-add` →
    Suricata 内联 DROP → 目标端不可达 → TTL 恢复。
  - 注意：Zeek 本身不返回 verdict；阻断由策略中心/执行器完成。
- **Coraza 是否继续具备 HTTP 请求同步阻断能力？**
  - 适配器/审计语义回归通过；**生产 Nginx TLS + 真实上游未实现**，
    不能宣称生产 Web 请求已受保护。
- **是否保留原有离线检测？**
  - 是。`engines/common/runner.py` 的 `-r` 路径保留；离线验收 14 alerts /
    670 Zeek events 通过。
- **还有哪些能力不能宣称已经实现？**
  - 真实物理双网卡部署、L3 NAT/路由、Nginx TLS + 真实 Coraza 上游、
    HTTPS 解密、HA/bypass、认证/RBAC、LLM 研判、生产级监控/规则库/准确率。
