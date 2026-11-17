# 独立安全网关实施路线图（第三步后修订）

**项目**：LLM-Intelligent-Firewall
**日期**：2026-11-16
**前置审查**：[GATEWAY_ARCHITECTURE_AUDIT.md](../architecture/GATEWAY_ARCHITECTURE_AUDIT.md)
**第三步报告**：[PHASE_03_DEVELOPMENT_REPORT.md](PHASE_03_DEVELOPMENT_REPORT.md)

> **2026-11-17 范围修订**：本项目是**纯软件**项目；物理双网卡、交换机/TAP、
> 驱动/固件、硬件 bypass/HA 不在项目交付和验收范围，由部署方负责。下文中标记
> “物理/生产硬件”的条目是外部部署事项，不是本项目的开发任务。
>
> 本路线图记录“已完成/未完成/下一步”。第三步选择 **L2 透明桥接 + Suricata
> AF_PACKET IPS**；不把 NFQUEUE/L3 NAT 作为本阶段数据面。未完成项必须明确标记，
> 不能因为“看起来完整”而提前创建假实现。

---

## 0. 范围与环境（部分完成）

**已确认**

- 数据面：纯 L2 透明桥接，WAN/LAN 无 IP，管理口独立；
- Suricata：AF_PACKET IPS 双接口配对，`stream.inline: yes`；
- Zeek：实时镜像分析，不进入转发链；
- 动态阻断：Suricata dataset（透明桥）+ 可选 nftables（主机栈）；
- 实验环境：WSL2/Linux netns + veth，隔离于宿主机网卡。

**不在项目范围（部署方外部事项）**

- 真实物理双网卡主机、驱动/固件/MTU/offload/链路聚合、交换机/TAP 串联位置；
- 带外管理/BMC、维护窗口、硬件回滚演练；
- 生产证书、DNS、内部上游。

**软件验收**

- 在 veth/netns 软件环境中输出 WAN/LAN/MGMT 角色、链路、MTU；
- 软件 lab 上线/回滚不依赖物理硬件；
- 物理主机验证不作为项目验收条件。

---

## 1. 网关网络基线（软件实验完成；物理不在范围）

**已完成（实验）**

- 双网口无 IP，`ip_forward=0`；
- 管理口独立；
- Suricata 停机时转发中断（fail-closed），恢复后继续；
- 目标端/抓包/计数器证明双向流量经过网关；
- 同一交换机内部流量不经过网关（已记录为保护边界）。

**外部部署事项（非项目范围）**

- 如部署方需要在真实主机执行 `gateway/network/preflight.sh`、
  `setup-transparent.sh --apply`，由部署方授权和操作；
- NIC offload/MTU/链路状态、带外回滚、hardware bypass/HA 均不属于软件交付；
- 本项目不把物理网卡验证作为验收门槛。

---

## 2. Suricata AF_PACKET IPS（实验完成）

**已完成**

- `gateway/suricata/suricata-ips.yaml`：双接口 `copy-mode: ips`、
  不同 cluster-id、`defrag: no`、`stream.inline: yes`；
- `suricata -T` 配置校验；
- `wan0->lan0` / `lan0->wan0` 激活；
- PASS 正常流量到达目标；
- DROP 测试规则目标端无请求，EVE `action=blocked`；
- 原有 `local.rules` 保留，未扩充检测规则；
- 离线 `-r` 路径保留。

**关键发现**

- Suricata 7.0.3 在 AF_PACKET IPS + inline 下会丢弃部分较大 TCP 响应
  （`stream_error`）；7.0.17 复测通过；
- 仓库生产镜像仍固定 `jasonish/suricata:7.0.11`，上线前必须用该镜像复跑
  lab，或升级到已验证补丁版本；
- Suricata 退出是 fail-closed。

**软件待做**

- 生产镜像版本 7.0.11 在软件 lab 复测；
- 规则库版本化、`suricata-update`、回滚；
- 软件日志/轮转/容量。

**不在范围**

- 物理 NIC offload/MTU/队列验证；
- hardware bypass/HA。

---

## 3. Zeek 实时分析（实验完成）

**已完成**

- `tc mirred` 镜像到 `zeek0`；
- `zeek -i zeek0` 实时输出 conn/dns/http/ssl JSON；
- 只有 ingress 镜像，避免重复；
- Zeek 退出不影响 Suricata 转发。

**软件待做**

- capture loss/dropped 监控与告警；
- 日志轮转/磁盘配额；
- 更多行为模型（DNS 隧道、长连接、C2 心跳）与阈值评审。

**不在范围**

- 物理交换机 SPAN/硬件 TAP；软件实验使用 `tc mirred`/veth。

---

## 4. 动态策略与执行器（实验完成）

**已完成**

- `policies` / `policy_enforcements` 模型与迁移；
- 策略 API、白名单、TTL、撤销、执行结果；
- Zeek 行为阈值 → `behavior_anomaly` 事件 → 策略；
- 执行器通过 `suricatasc dataset-add/remove` 产生内联 DROP；
- TTL 过期/撤销后流量恢复；
- 执行器本地状态 + DB 双重 TTL 记账；
- 证明 nftables 不能阻断 AF_PACKET 转发帧，因此不用它宣称透明桥阻断。

**待做**

- 端口/协议范围执行（当前明确拒绝，避免过度封禁）；
- 冲突检测、优先级、审批/RBAC；
- 执行器高可用/多实例幂等；
- 策略中心故障时 last-known-good 的自动恢复；
- 主机栈 nftables 执行器的独立启用/验证（当前仅保留代码）。

---

## 5. 实时事件管道（实验完成）

**已完成**

- tail Suricata/Zeek/Coraza 日志；
- 幂等 event_id、offset 状态、轮转/截断处理；
- 本地 spool、DB 恢复补写；
- 新事件字段（collector/ingest/interface/direction/action/verdict/flow/raw_ref）；
- 事件采集器/DB 异常不影响转发。

**待做**

- 生产级 spool 容量/轮转/告警；
- 事件量控制/采样；
- 消费者组/消息总线（当前不引入 Redis/Kafka）；
- 前端实时流/近实时刷新；
- 事件保留/归档策略。

---

## 6. Coraza / 生产 Web（未完成）

**现状**

- `Caddy → echo` 测试反代；
- 后端主动发 HTTP 测试请求；
- 无 Nginx TLS、无真实上游、无证书；
- Coraza 适配器/同步拒绝语义回归通过。

**下一步**

- Nginx + Coraza 连接器 + 真实内部上游；
- TLS 证书/SNI/轮换；
- 403 时上游 access log 无记录；
- 请求体/超时/HTTP2/WebSocket；
- 明确与 Suricata 的职责边界，避免同请求双阻断。

---

## 7. LLM 异步研判与决策闭环（未完成）

- 事件/会话候选筛选；
- 异步队列、超时、重试、幂等；
- 结构化输出 schema（风险/`llm_confidence`/证据/建议动作）；
- 必须区分 `event_confidence` 与 `llm_confidence`，不得混用；
- 动态策略状态机：`proposed → pending → validated → approved → active → expired/revoked`；
  executor 只消费 `approved`，`pending` 不可执行；
- LLM 不可用返回 unknown；
- 不阻塞转发，不直接调用数据面；
- **LLM verdict → 策略中心 → 动态执行器** 的最小闭环（下一阶段）。

---

## 8. 可靠性/安全加固（部分完成）

**已完成**

- DB/Zeek/采集器故障隔离；
- Suricata fail-closed 行为明确；
- 策略 TTL/白名单/撤销；
- 原始日志/证据保留。

**软件待做**

- 监控指标（转发、IPS drop、dataset 大小、spool、Zeek loss）；
- 认证/RBAC/审计；
- 最小权限/容器或 systemd 加固；
- 软件压测和故障演练；
- 配置回滚/版本化。

**不在范围**

- 物理 HA/VRRP/bypass、硬件设备级冗余。

---

## 依赖关系

```text
0 软件范围/环境（完成）
  ↓
1 L2 软件转发基线（lab 完成）
  ↓
2 Suricata AF_PACKET IPS（lab 完成；7.0.11 软件复测待做）
  ↓
3 Zeek 实时分析（lab 完成；物理 TAP 不在范围）
  ↓
4 策略/执行器（动态策略完成；范围/审批待做）
  ↓
5 实时事件（完成；运维/容量待做）
  ↓
6 生产 Web / HTTPS（不在当前软件基线）
  ↓
7 LLM verdict→策略→执行闭环（下一阶段）
  ↓
8 LLM Agent/评测/安全加固（后续）
```

物理双网卡、交换机/TAP、硬件 bypass/HA 是部署方外部事项，不进入该软件开发依赖图。

---

## 现在不应该做的事

- 不要把 Docker Compose 当作透明网关数据面；
- 不要用 nftables 计数器单独宣称 AF_PACKET 转发已被阻断；
- 不要给 Zeek 加“自己丢包”的接口；
- 不要让 LLM 直接调用 Suricata/nftables；
- 不要把物理网卡/硬件部署当作本项目开发任务或验收门槛；
- 不要自行生成/下载/替换 PCAP；
- 不要把“策略下发成功”写成“目标端已阻断”。
