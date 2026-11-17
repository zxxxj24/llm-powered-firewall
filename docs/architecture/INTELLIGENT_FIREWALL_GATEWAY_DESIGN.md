# 智能防火墙独立安全网关目标架构设计 v2

**项目**：LLM-Intelligent-Firewall
**版本**：目标架构 v2（第三步实施后修订）
**日期**：2026-11-16

> 本文区分“目标”和“已实现”。当前实际状态、证据与未实现项见
> [PHASE_03_DEVELOPMENT_REPORT.md](../development/PHASE_03_DEVELOPMENT_REPORT.md)。
> 第一步/第二步的离线能力仍然保留，不能被本文的在线设计替代。

---

## 1. 产品定位与 v1 范围

目标是可独立部署的双向安全网关，而不是只保护某一个 Nginx 站点的 WAF：

1. **内网 → 外网**：内网主机访问互联网的流量经过网关；
2. **外网 → 内网**：外部访问已发布内网服务的流量经过网关；
3. 网关自身管理流量走独立管理通道，不进入业务阻断链路。

本阶段明确选择 **纯二层透明桥接** 作为数据面：

- `wan0` / `lan0` 是桥接端口，不配 IP；
- Suricata AF_PACKET IPS 在两个端口之间复制/丢弃帧；
- 网关不做路由，不做 NAT，不使用 `ip_forward`；
- 管理与业务分离，`mgmt0` 不接入桥接。

**不采用** L3 路由/NAT 网关 + NFQUEUE 作为本阶段数据面。两者不能混配：
AF_PACKET IPS 是 L2 语义，NFQUEUE 依赖内核 forward 链；把两者写在一起会造成
“看起来有 NAT、实际转发不走 netfilter”的错误架构。L3 模式留待下一阶段。

---

## 2. 目标拓扑

```text
                       管理网 / 运维审计
                             │
                         mgmt0（独立 IP）
                             │
   上游路由器 / WAN ── wan0 ─┤
                             │   Suricata AF_PACKET IPS
                             │   wan0 <-> lan0
   内网交换 / LAN ──── lan0 ─┤
                             │
                             ├── tc mirror / SPAN / TAP → zeek0 → Zeek
                             ├── 事件采集器 → PostgreSQL
                             ├── 策略中心 → 执行器 → Suricata dataset
                             └── 管理 API / 前端（mgmt0）
```

关键边界：

- 只有**经过网关**的流量才受保护；同一交换机内部、不跨网关的主机通信不受保护；
- 网关自身管理流量与转发业务流量必须分开；
- 管理接口不能成为 WAN/LAN 桥接端口；
- 不能把旁路镜像当成阻断路径；阻断必须在内联转发点完成。

---

## 3. 双向转发路径

### 3.1 内网 → 外网

```text
LAN 主机 → LAN 交换 → lan0
  → Suricata AF_PACKET IPS 检测
      ├─ PASS/alert → 复制到 wan0 → 上游路由器 → Internet
      └─ DROP       → 不复制，目标/上游收不到
```

### 3.2 外网 → 内网

```text
Internet → 上游路由器 → wan0
  → Suricata AF_PACKET IPS 检测
      ├─ PASS/alert → 复制到 lan0 → LAN 交换 → 内网服务
      └─ DROP       → 不复制，内网服务收不到
```

两个方向都必须进入同一条 AF_PACKET IPS 检测链；不是“只检测入站”或“只检测出站”。

### 3.3 为什么不是 nftables forward

Suricata 在 AF_PACKET 层接走帧并直接发往对端接口，帧不经过 Linux 路由/forward
链。实验已经证明：

- `netdev` ingress 的 nftables 计数器会增加，但客户端仍收到 HTTP 200；
- `netdev` egress 对 AF_PACKET 发送的帧不计数；
- 因此 nftables 不能作为透明桥的阻断证据。

透明桥的实际执行点是 **Suricata 自身**：`phase3-enforcement.rules` 用
`drop ip` + dataset 产生内联 verdict。nftables 只保留给主机栈/管理面可选使用。

---

## 4. Suricata：内联 IPS 同步阻断

### 4.1 运行方式

```yaml
runmode: autofp
stream:
  inline: yes
  checksum-validation: yes
  midstream: no
af-packet:
  - interface: wan0
    threads: 1
    cluster-id: 98
    cluster-type: cluster_flow
    defrag: no
    copy-mode: ips
    copy-iface: lan0
    buffer-size: 64535
  - interface: lan0
    threads: 1
    cluster-id: 97
    cluster-type: cluster_flow
    defrag: no
    copy-mode: ips
    copy-iface: wan0
    buffer-size: 64535
```

要点：

- 两个接口的 `threads` 相同，`cluster-id` 不同；
- `defrag: no`，避免内核重组出超过对端 MTU 的帧；
- `stream.inline: yes` 是 DROP 生效的必要条件；
- `stream.inline: no` 时 DROP 规则不会真正丢包（实验中目标端仍收到请求）；
- 规则集保留第二阶段 `local.rules`；`phase3-enforcement.rules` 只增加两条
  dataset 执行原语；测试 PASS/DROP 规则只用于实验；
- Suricata 是转发单点：退出即 fail-closed，必须由 systemd 重启或 HA/bypass
  方案兜底；当前未实现硬件 bypass。

### 4.2 动态封禁

```text
Zeek 异常 → 策略中心（TTL/白名单/证据）
          → 执行器 suricatasc dataset-add phase3_blocked ip <IP>
          → Suricata drop ip + dataset:isset → 后续帧内联 DROP
```

- 数据集条目本身没有内核 TTL；执行器用数据库 `expires_at` + 本地
  `policy-active.json` 双重记账，到期/撤销时删除；
- 不允许单条 Zeek 日志直接封禁；必须有阈值、白名单、TTL、去重键和撤销；
- 策略下发成功不等于目标端已被阻断，验收必须观察目标端。

---

## 5. Zeek：实时分析 + 策略联动动态阻断

Zeek **不是 IPS**，不返回数据包 verdict，也不在转发链上：

```text
wan0/lan0 → tc mirred / SPAN / TAP → zeek0
  → conn/dns/http/ssl JSON
  → 事件采集器（遥测）
  → 行为检测器（滑动窗口）
  → behavior_anomaly 结构化事件
  → 策略中心
  → 执行器 → Suricata dataset / 可选 nftables（主机栈）
```

约束：

- 只镜像 ingress，避免重复帧；
- 行为检测只看连接状态、唯一目的端口、DNS 失败/长查询等阈值；
- 单条普通 DNS/连接不会触发封禁；
- Zeek 退出不影响 Suricata 转发；
- 已有连接：数据集按源/目的 IP 丢弃后续所有包，已建立连接会因丢包而停滞，
  不依赖 conntrack 状态；不需要“只对新连接生效”的假设。

---

## 6. Coraza：HTTP 请求层同步阻断

Coraza 的职责是 **HTTP 请求层同步阻断**，不是网络层 IPS：

```text
外部用户 → Web 入口（Nginx TLS 或现有测试反代）
  → Coraza/CRS 检查请求头/URI/body
      ├─ 403：请求不访问上游
      └─ 放行：proxy_pass 到真实上游
```

当前仓库实际状态：

- `docker-compose.yml` 中 Coraza 仍是 `Caddy → echo` 测试反代；
- 后端通过 HTTP 主动发请求验证 CRS 403；
- 没有 Nginx TLS 终止、证书、真实业务上游；
- 没有 HTTPS 解密/中间人；
- 因此 Coraza 的同步拒绝能力只在测试反代路径中被证明，不能宣称生产 Web
  请求已受保护。

本阶段只要求“原有 Coraza 能力未被破坏”；生产 Web 链路是下一阶段。

---

## 7. 统一实时事件

```text
Suricata EVE JSON ─┐
Zeek conn/dns/tls/http ─┼→ 实时采集器（offset/spool）
Coraza audit.log ──┘        → 统一 SecurityEvent
                             → PostgreSQL（异步、幂等）
```

事件新增：

- `collector`：`realtime` / `offline` / `policy-executor` / `policy-detector`；
- `ingest_time`、`ingress_interface`、`traffic_direction`；
- `action`：`alert/allow/block/reject/observe`；
- `verdict`：`accepted/dropped/rejected/unknown`；
- `flow_id`、`raw_ref`、`policy_id`。

原则：

- 原始日志和 `raw_data.record` 保留；
- 事件 ID 由来源/文件/偏移/原始行哈希生成，重复消费幂等；
- 数据库不可用时写本地 spool，恢复后重放；
- 采集器/数据库不在转发路径上，不能阻塞 Suricata；
- `action/verdict` 只描述引擎/策略的判定，不替代目标端证据。

---

## 8. 策略中心与执行器

### 8.1 模型

- `policies`：来源、动作、选择器、TTL、原因、证据事件、去重键、状态；
- `policy_enforcements`：执行器、目标、状态、结果、失败原因、时间。

状态：`pending → active → expired/revoked`；失败为 `failed`；撤销请求为
`revoke_requested`。

### 8.2 安全约束

- 封禁必须有原因、TTL（30–86400 秒）、白名单校验；
- v1 只接受源 IP 范围；端口/协议范围明确拒绝，避免过度封禁；
- 策略/执行器异常不能阻断转发；
- 执行器退出时已生效的 dataset 条目继续存在；重启后清理过期条目；
- 策略中心故障时 last-known-good 数据集继续生效；
- 不允许“策略下发成功 = 已阻断”。

---

## 9. 故障与降级

| 故障 | 数据面 | 控制面 |
|---|---|---|
| PostgreSQL 不可用 | Suricata 继续转发；事件 spool | 策略 API 不可用；恢复后补写 |
| 事件采集器退出 | 转发继续；事件延迟 | 重启后按 offset/spool 恢复 |
| Zeek 退出 | 转发继续；行为检测暂停 | 告警 |
| 策略执行器退出 | 已生效 dataset 条目继续；新策略不执行 | 重启后清理过期条目 |
| Suricata 退出 | **fail-closed，转发中断** | systemd 重启；HA/bypass 未实现 |
| 管理网故障 | 数据面不受影响 | 失去远程管理，必须带外 |
| 规则/配置错误 | 可能误杀或链路中断 | 先 `suricata -T`、先测试 PASS/DROP |

---

## 10. 验收基线

1. 双网卡角色明确，WAN/LAN 无 IP，管理接口独立；
2. 内网→外网、外网→内网双向可达，且网关停机/旁路时不可达；
3. AF_PACKET IPS 日志明确 `wan0->lan0` 和 `lan0->wan0`；
4. PASS 流量到达目标；DROP 流量目标端日志无记录；
5. EVE 双向告警；`ips.accepted/blocked` 可对应；
6. Zeek 实时 conn/dns/http/ssl；Zeek 停止不影响转发；
7. Zeek 异常 → 策略 → 执行 → 目标端不可达 → TTL 恢复；
8. 实时事件进入 PostgreSQL，重复消费不重复入库；
9. DB 停机 spool，恢复补写；DB/采集器不影响转发；
10. 原有离线 PCAP 检测仍可运行；
11. Coraza 适配器和同步拒绝语义回归；
12. 只使用用户提供/明确标记的测试流量，不生成/替换 PCAP。

---

## 11. 技术选择

| 层 | 选择 | 原因 |
|---|---|---|
| 数据面 | 纯 L2 透明桥接 | 与 AF_PACKET IPS 的转发语义一致；不改路由/NAT |
| 内联 IPS | Suricata AF_PACKET IPS | 同步 verdict；双接口 `copy-iface` |
| 动态封禁执行 | Suricata dataset | nftables 无法阻断 AF_PACKET 已接管的帧 |
| 旁路分析 | Zeek + tc/SPAN/TAP | 不阻塞转发，保留协议上下文 |
| 行为→策略 | 滑动窗口 + 阈值/白名单/TTL | 避免单条日志误封 |
| Web WAF | 现有 Coraza 测试反代 | 本阶段保留；生产 Nginx TLS 未实现 |
| 事件 | 本地 tail + spool + PostgreSQL | 不引入新基础设施；故障可恢复 |
| 策略 API | FastAPI + PostgreSQL | 复用现有控制面 |

---

## 12. 明确不做/未实现

- 本项目是纯软件交付：不设计/实施真实物理双网卡、交换机/TAP、硬件 bypass/HA；
  物理接入由部署方负责；
- 不做 L3 路由/NAT/DNAT 网关；
- 不做 TLS 解密、HTTPS 正向代理、中间人；
- 不做 Nginx TLS + 真实上游的生产 Web 链路；
- 不做 HA/VRRP/硬件 bypass；
- 不做 LLM 自动阻断；
- 不做认证/RBAC；
- 不扩充 Suricata 检测规则库；
- 不生成/下载/替换 PCAP。
