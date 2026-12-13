# 现有项目安全网关架构审查

**项目**：LLM-Intelligent-Firewall
**审查日期**：2026-11-16
**审查对象**：当前工作区实际代码、Docker Compose、引擎配置、数据库迁移、API、前端和测试
**实施前审查结论（历史）**：当时项目**不是**可串联部署的实时安全网关；它是一个已经能
离线运行三个检测引擎、保存原始日志、标准化事件并提供管理 API/前端的**检测与管理平面
原型**。当时网关数据面、在线 IPS、生产 Web 防护、统一实时事件、LLM 研判、策略决策和
动态执行均尚未实现。**第三步实施后的实际状态以 §0 为准。**

> 本次是架构审查、文档纠错和规划；没有把尚未实现的能力写成已完成，也没有为了“看起来完整”
> 创建空模块、占位接口或虚假阻断逻辑。

---

## 0. 第三步实施后复核（2026-11-16）

本节是第三步实施后的状态复核；§1–§6 保留为**实施前**的审查原文，作为决策证据。
两者冲突时，以本节和 [PHASE_03_DEVELOPMENT_REPORT.md](../development/PHASE_03_DEVELOPMENT_REPORT.md)
为准。

### 0.1 当前实际状态

| 能力 | 实施前判断 | 第三步实际状态 | 证据 |
|---|---|---|---|
| 双网卡透明串接 | 未实现 | **已实现（隔离 Linux netns/veth；物理主机未部署）** | `gateway/lab/`、`docs/evidence/phase3/01-topology.txt` |
| 双向转发 | 未实现 | **已实现并验证** LAN→WAN、WAN→LAN | `docs/evidence/phase3/05-baseline.txt` |
| Suricata 在线 IPS | 未实现 | **AF_PACKET IPS 双接口配对，PASS/DROP 已验证** | `06-suricata-actions.txt`、`04-afpacket.txt` |
| Suricata DROP 真实丢弃 | 未实现 | **已实现**；目标端无请求记录 | `06-suricata-actions.txt` |
| Zeek 实时分析 | 未实现 | **已实现** conn/dns/http/ssl 实时日志 | `07-zeek-live.txt` |
| Zeek 动态阻断 | 未实现 | **已实现**：行为阈值 → 策略 → Suricata dataset → 实际断网/TTL 恢复 | `09-dynamic-block.txt`、`10-ttl-expiry.txt` |
| 实时事件接入 | 未实现 | **已实现**：EVE/Zeek/Coraza → 幂等事件 → PostgreSQL + spool | `08-events-db.txt`、`12-db-outage.txt` |
| 策略中心/执行审计 | 未实现 | **已实现**：`policies`、`policy_enforcements`、TTL、白名单、撤销 | `11-api-policy.txt` |
| Coraza 原有能力 | 测试反代 | **保持**；适配器/同步拒绝语义回归通过；生产 Nginx TLS 仍未实现 | `16-coraza.txt` |
| 离线 PCAP | 已实现 | **保留**；第三步未删除 `-r` 路径 | `15-offline.txt` |
| L3 NAT/路由网关 | 未实现 | **仍未实现**；第三步明确选择 L2，不与 NFQUEUE 混用 | 设计 v2 |
| 物理双网卡部署 | 未实现 | **不在项目范围**；由部署方负责，软件只提供脚本/lab veth | `gateway/network/` |
| Nginx TLS + 真实上游 | 未实现 | **仍未实现** | 设计 v2 §6 |
| HA/bypass | 未实现 | **不在项目范围**（硬件层由部署方负责）；软件 fail-closed | `14-suricata-failure.txt` |

### 0.2 对实施前 NFQUEUE 建议的纠正

§4.2 曾建议“第一版 NFQUEUE，AF_PACKET Inline 作为后续优化”。第三步按用户明确的
AF_PACKET IPS 双接口配对目标实施，并在实验中确认：

- AF_PACKET IPS 是 L2 转发，不能用 L3 NAT/NFQUEUE 配置混配；
- nftables 的 `netdev` ingress/egress 不能阻断已经由 AF_PACKET IPS 接管的转发帧
  （计数器增加但目标仍收到包；egress 计数为 0）；
- 因此透明桥的实际动态执行点改为 **Suricata dataset + `drop ip`**；
  nftables 只保留为主机栈/管理面的可选执行器。

这不是“悄悄改用 NFQUEUE”，而是保留 AF_PACKET IPS 数据面、纠正动态阻断执行
机制，并有计数器 + 目标端日志证据。详见
[GATEWAY_ARCHITECTURE_FIX_REPORT.md](../development/GATEWAY_ARCHITECTURE_FIX_REPORT.md)。

---

## 1. 审查方法与证据

审查不依赖开发报告的单方面结论，实际检查了：

```text
docker-compose.yml
backend/detection/{service,clients,adapters,samples}.py
backend/api/v1/endpoints/{detection,events}.py
backend/models/{security_event,detection_task}.py
backend/migrations/versions/{0001_security_events,0002_detection_tasks}.py
engines/common/runner.py
engines/{suricata,zeek}/Dockerfile
configs/suricata/local.rules
configs/zeek/json.zeek
frontend/nginx.conf
frontend/src/views/{Engines,Tasks,Events,Dashboard}View.vue
backend/tests/
README.md / DEVELOPMENT_REPORT.md / PHASE_02_DEVELOPMENT_REPORT.md
```

同时确认了：

- 引擎实际启动命令；
- 容器网络、端口、挂载和权限；
- 数据库表和迁移；
- 前端路由和 API Client；
- 测试实际覆盖范围；
- 样本来源和答案键（见 `PHASE_02_SAMPLE_PROVENANCE.md`）。

---

## 2. 当前实际架构

```text
                    管理/展示平面（当前真实存在的部分）

  Vue3 前端 :8080 ──Nginx /api 反向代理──> FastAPI :8000 ──> PostgreSQL :5433
                                                   │
                                                   ├── POST /detection/tasks
                                                   ├── 读取 data/raw/<engine>/<task_id>
                                                   ├── 解析 EVE / Zeek JSON / Coraza audit
                                                   └── 写入 security_events / detection_tasks
                                                   │
                    离线任务调用（HTTP，内部）      │
        ┌──────────────────────────────────────────┼─────────────────────────┐
        ▼                                          ▼                         ▼
  Suricata runner                         Zeek runner                  Coraza (Caddy)
  suricata -r <pcap>                      zeek -r <pcap>               Caddy → echo:80
  /data/test_samples/*.pcap               /data/test_samples/*.pcap    backend 发 HTTP 测试请求
  → EVE JSON                              → conn/dns/ssl/http JSON     → 403/200 + audit.log
```

这不是网关数据面：

- 没有任何网卡进入容器或主机转发路径；
- 没有 nftables 转发/NAT/策略；
- Suricata/Zeek 的命令是 `-r`（离线读取 PCAP），不是 `-i`/NFQUEUE；
- Coraza 的上游是 `echo` 容器，不是实际内网 Web 服务；
- 前端 Nginx 只服务静态页面和 `/api` 管理接口，不参与被保护业务流量；
- 没有策略、动作、执行结果或响应模块。

---

## 3. 现有功能分类

### 3.1 已实现且正确（相对于当前阶段目标）

| 功能 | 证据 | 结论 |
|---|---|---|
| FastAPI/PostgreSQL/迁移/统一异常/健康检查 | `backend/main.py`、`backend/api/v1/endpoints/`、`0001`/`0002` 迁移；35 个测试 | 正确 |
| 离线检测任务管理 | `DetectionTask` 模型、`/api/v1/detection/tasks`、`backend/detection/service.py` | 对“离线任务”目标正确 |
| 原始日志保存 | `data/raw/{suricata,zeek,coraza}/<task_id>/`；`runner.py` 固定输出 | 正确 |
| Suricata 离线 EVE 检测 | `engines/common/runner.py` 的 `suricata -r ... -S ...`；实际 EVE/fast.log | 对离线 IDS 正确 |
| Zeek 离线协议解析 | `runner.py` 的 `zeek -r ...`；`configs/zeek/json.zeek`；conn/dns/ssl/http | 对离线解析正确 |
| Zeek 不作为 IPS | Adapter 将 Zeek 事件统一标为 `unknown`，无阻断接口 | 设计正确，应保留 |
| 统一事件适配 | `backend/detection/adapters.py`；`raw_data` 保留原始记录和行号 | 对离线结果正确 |
| 前端只展示真实 API 数据 | `DashboardView/EventsView/EnginesView/TasksView`，无 mock | 正确 |

### 3.2 已实现但不完整

| 功能 | 实际状态 | 缺口 |
|---|---|---|
| Coraza WAF | `Caddy → echo` 测试反代，真实 CRS 能 403；后端主动发 HTTP | 未接 Nginx、TLS、真实上游；不在生产请求路径 |
| 统一事件中心 | 任务完成后批量解析并写库 | 不是实时流；无事件总线、无消费者、无动作/处置字段 |
| 检测任务执行 | FastAPI `BackgroundTasks` + 线程 | 无持久队列、无重试/超时清扫；进程重启会留下 pending/running |
| 原始日志/任务追溯 | 文件 + `raw_output_path` + `detection_task_id` | 无流式日志、无证据链关联 ID |
| Redis/事件流 | 无 | 无实时告警通道 |
| 引擎健康状态 | Suricata/Zeek 文件存在检查；Coraza 仅 TCP | 未验证规则实际加载/CRS 生效 |
| 前端管理面 | 可看任务/事件/日志 | 无策略、无阻断按钮、无实时流 |

### 3.3 已实现但设计错误（相对于“串联网关”目标）

| 问题 | 证据 | 判断 |
|---|---|---|
| 把 Docker Compose 当前拓扑当作网关 | `docker-compose.yml`：默认 bridge、仅 8000/8080/5433 端口、无 `network_mode: host`、无 `NET_ADMIN`、无 `sysctls` | 作为**串联网关**是错误设计；作为离线实验环境可保留 |
| 把 Coraza 的 Caddy→echo 测试链路当作生产 Web 防护 | `docker-compose.yml` 的 `coraza` 服务 `BACKEND=echo:80`；`backend/detection/clients.py` 主动发请求 | 测试链路正确，生产链路错误/缺失；不能宣称 Nginx + 真实业务防护 |
| 把“任务执行成功/有 alert”当成“已经阻断” | 事件没有 action/verdict/execution 字段；引擎命令是 `-r` | 当前没有任何数据包被阻断；阻断结论不成立 |
| 把后台线程任务当成可靠检测通道 | `service.py` `BackgroundTasks` + `_HTTP_SPECS` 进程内字典 | 不可作为网关实时检测/策略通道；仅适合离线任务 |

> 说明：第 1、2 条是“**若按网关目标解读则错误**”，当前文档已经明确它们是离线/测试部署；
> 第 3、4 条是能力边界，不应被包装成已实现。详见
> `GATEWAY_ARCHITECTURE_FIX_REPORT.md`。

### 3.4 尚未实现

| 能力 | 当前证据 | 状态 |
|---|---|---|
| Linux 网关双网卡接入/路由/NAT/conntrack | 无网卡配置、无 nftables 规则、无 host network | 未实现 |
| nftables 基础访问控制/动态封禁 | 仓库无 nftables 配置或执行器 | 未实现 |
| Suricata 在线 IPS | 只有 `suricata -r`；无 `-i`/NFQUEUE/AF_PACKET inline | 未实现 |
| Suricata `drop`/`reject` 实际生效 | `local.rules` 全部 `alert`；无 inline verdict | 未实现 |
| 成熟规则库 | `configs/suricata/local.rules` 只有 10 条 PHASE2 测试规则 | 未实现（本阶段明确不扩充） |
| Zeek 实时流量分析 | 只有 `zeek -r`；无 tap/接口采集 | 未实现 |
| Nginx + Coraza 生产链路 | 当前是 Caddy→echo；`frontend/nginx.conf` 只有 UI/API | 未实现 |
| TLS 终止/证书管理 | 无证书、无 443 服务、无 Nginx TLS 配置 | 未实现 |
| 实时事件总线 | 无队列/流/消费者 | 未实现 |
| LLM 研判 | `analysis_requests` 队列、`backend/llm/client.py`、`worker.py` 已存在；默认 `LLM_ENABLED=false`，未配置模型 | 队列/接口已实现；实际 LLM 调用未验证 |
| 策略决策/动态下发 | 无 Policy/Action/Execution 模型或 API | 未实现 |
| 阻断执行器 | 无 nftables/Suricata/Coraza 执行器 | 未实现 |
| 认证/RBAC/审计 | API 无鉴权 | 未实现 |
| 高可用/故障切换 | 无 HA、无 keepalived/VRRP、无 bypass | 未实现 |

---

## 4. 针对重点问题的结论

### 4.1 现有 Docker Compose 是否适合承载串联网关？

**不适合。**

证据：

- `docker-compose.yml` 中所有服务在默认 bridge 网络；
- 只有 db/backend/frontend 暴露宿主端口；Suricata/Zeek 没有网卡、没有 `network_mode: host`；
- 没有 `cap_add: NET_ADMIN`、`NET_RAW`、`sysctls`；
- 引擎 runner 从 `/data/test_samples` 读 PCAP，而不是从接口收包；
- Compose 没有路由、NAT、转发链或 nftables 配置。

可以保留 Compose 作为管理面/实验环境，但不能把它当数据面。真正的网关需要宿主网络命名空间、
双网卡、ip_forward、nftables 和特权/独立主机进程；这些都没有。

### 4.2 Suricata 应采用 NFQUEUE 还是 AF_PACKET IPS？

> **实施前建议（已取代）**：本节原文建议“第一版 NFQUEUE，AF_PACKET Inline 作为后续
> 优化”。第三步按用户明确的 AF_PACKET IPS 双接口配对目标实施，因此不采用 NFQUEUE。

当前选择：**纯二层透明桥接 + Suricata AF_PACKET IPS**。

依据：

- AF_PACKET IPS 直接承担 L2 转发：`copy-mode: ips` + `copy-iface`，DROP 帧不复制；
- 双接口分别检测两个方向，不需要内核路由/NAT/conntrack；
- 两个接口 `threads` 相同、`cluster-id` 不同、`defrag: no`；
- `stream.inline: yes` 是 DROP 生效必要条件；
- 代价是 Suricata 成为转发单点，退出即 fail-closed；当前未实现 HA/bypass。

为什么不在本阶段改用 NFQUEUE：

- NFQUEUE 依赖 Linux forward 链，属于 L3 路由/NAT 模式；与 L2 透明桥接不能混配；
- 本阶段目标是“双网卡透明串接”，不是 L3 NAT 网关；
- 若未来做 L3 模式，需要重新设计路由/NAT/conntrack/队列，不应悄悄替换本阶段方案。

当前实际证据：`04-afpacket.txt` 显示 `wan0->lan0` 和 `lan0->wan0` 均激活；
`06-suricata-actions.txt` 显示 PASS 目标可达、DROP 目标端无记录。

### 4.3 网卡、转发与动态阻断如何衔接？

当前实现的链路是：

```text
WAN → wan0 → Suricata AF_PACKET IPS → lan0 → LAN
LAN → lan0 → Suricata AF_PACKET IPS → wan0 → WAN
                         │
                         ├─ PASS/alert：复制到对端
                         └─ DROP：不复制
动态阻断：策略中心 → 执行器 → Suricata dataset → drop ip
```

关键点：

- WAN/LAN 不配 IP，`ip_forward=0`，不做 NAT；
- 管理走独立 `mgmt0`，不接入桥接；
- nftables `netdev` ingress/egress 不能阻断 AF_PACKET 已接管的帧；
- 透明桥的动态执行点是 Suricata dataset，不是 nftables；
- Suricata 异常退出为 fail-closed，必须明确并监控。

### 4.4 Nginx + Coraza 如何衔接？

目标：

```text
外部用户 :443 → 网关 Nginx（TLS 终止）→ Coraza/CRS → 内部 Web 上游
```

当前实际：

```text
backend CorazaClient → coraza:8080（Caddy + CRS）→ echo:80
frontend Nginx → 仅静态页面 + /api → backend
```

所以：

- **当前没有 Nginx + Coraza 的生产请求链路**；
- 当前 Coraza 的上游是 `echo`，不是业务服务；
- 当前没有 TLS 终止、证书、SNI 或 443 监听；
- 当前 Coraza 的同步拒绝只在测试入口有效，不能证明生产 Web 路径已受保护。

第一版应选择受支持的 Coraza Nginx 连接器，验证请求在后端收到前返回 403；当前 Caddy 测试容器
只能保留为回归测试，不应作为生产部署方案。

### 4.5 如何避免 HTTP 流量被网络层和 Web 层重复处理？

必须明确职责：

- **Suricata IPS**：负责 L3/L4 和网络签名；对已由 WAF 代理的 HTTP 流量可只告警或跳过，
  避免同一请求被两边同时阻断；
- **Coraza**：负责 HTTP 语义/CRS，作为 Web 请求的唯一同步阻断点；
- **Zeek**：实时分析 + 策略联动动态阻断；它不返回数据包 verdict，封禁由
  策略中心/执行器落到 Suricata dataset（或主机栈 nftables）；
- 使用 `flow_id`/`request_id`/`session_id` 关联；同一请求的事件去重；
- 策略层必须规定优先级，例如“Web 端口命中 WAF 时以 WAF 决策为准，Suricata 仅记录”。

当前事件字段已有 `flow_id`/`policy_id`；跨层去重/优先级仍是下一阶段。

### 4.6 Zeek 如何获取实时流量而不成为阻塞点？

- 在网关交换机端口镜像或 `tc mirred`/tap 上抓包；
- `zeek -i <tap>` 持续运行；
- 独立 CPU/内存，不与转发进程共享关键资源；
- 监控 capture loss / dropped packets；
- 输出 JSON 事件到本地 spool/消息总线，异步送达事件中心；
- **绝不把 Zeek 放进 inline 路径，也不让 Zeek 返回数据包 verdict**；
- 但 Zeek 可以通过策略中心触发**后续流量**的动态封禁；这不是“Zeek 自己丢包”。

第三步已实现 `zeek -i zeek0` 实时镜像分析、行为阈值、策略联动和 TTL/撤销；
详见 [PHASE_03_DEVELOPMENT_REPORT.md](../development/PHASE_03_DEVELOPMENT_REPORT.md)。

### 4.7 各引擎如何实时传递事件？

第三步已实现：

- Suricata EVE / Zeek JSON / Coraza audit 的 tail；
- 事件 ID 由来源/文件/偏移/原始行哈希生成，重复消费幂等；
- 本地 JSONL spool 防丢；
- 采集器独立进程，异步写 PostgreSQL；
- 数据库不可用时 spool，恢复后补写（已验证）。

当前没有引入 Redis/Kafka；v1 用文件 offset + spool，减少基础设施依赖。
详见 `backend/realtime/`、`08-events-db.txt`、`12-db-outage.txt`。

### 4.8 PostgreSQL 或 LLM 故障如何不影响转发？

第三步已验证：

- PostgreSQL 停机时转发继续，事件 spool，恢复后补写；
- 事件采集器独立于 Suricata；
- LLM 仍未接入，不存在 LLM 依赖；
- 策略中心不可用时，已生效的 Suricata dataset 条目继续生效；
- Suricata 退出是 fail-closed，HA/bypass 仍未实现。

### 4.9 动态策略下发、自动过期和撤销？

第三步已实现：

- `Policy` / `PolicyEnforcement` 模型与 API；
- TTL、白名单、撤销、失败原因、证据事件 ID；
- 执行器 `suricata-dataset`：`dataset-add/remove`，立即生效；
- 执行器本地 `policy-active.json` + DB `expires_at` 双重 TTL 记账；
- 单条普通日志不触发封禁；阈值、去重键、cooldown 均有配置。

仍未实现：审批/RBAC、端口/协议范围执行、跨策略冲突检测、HA。

### 4.10 如何验证包/请求确实在到达目标前被阻断？

第三步验收已经：

- 在转发路径放受控 HTTP 目标；
- 用目标端访问日志证明 DROP 请求未到达；
- 用 Suricata EVE `action=blocked`、`ips.blocked` 计数和客户端失败对照；
- 证明 nftables 计数器增加但目标仍可达，因此不能拿 nftables 当阻断证据；
- 用 Zeek 异常 → 策略 → dataset → 目标不可达 → TTL 恢复做闭环。

Coraza 的 403 仍只在测试反代路径验证；生产 Nginx TLS + 上游未实现。

---

## 5. 实施前差距（历史基线）

> 本表是第三步开始前的差距记录，保留用于对照。第三步完成项以 §0 为准。

| 层 | 实施前 | 目标 | 第三步结果 |
|---|---|---|---|
| 流量接入 | 无 | 双网卡透明桥接 | 已实现（实验）/物理待部署 |
| L3/L4 检测 | 离线 PCAP | 在线 AF_PACKET IPS | 已实现 |
| 同步阻断 | 无 | Suricata verdict | 已实现（PASS/DROP） |
| Web 防护 | Caddy→echo 测试 | Nginx TLS→Coraza→真实上游 | 未实现（保持测试） |
| 行为分析 | 离线 Zeek | 实时 tap + 行为事件 | 已实现 |
| 事件中心 | 任务批处理 | 实时采集/幂等入库 | 已实现（文件 spool） |
| 策略 | 无 | Policy/执行器/TTL | 已实现（dataset） |
| LLM | 占位 | 异步研判 | 队列/client/worker 已实现；模型未配置，实际研判未验证 |
| 可靠性 | 单机 Compose | bypass/HA/监控 | Suricata fail-closed；HA 未实现 |
| 安全 | 无鉴权 | 认证/RBAC/审计 | 未实现 |

---

## 6. 最终判断（第三步后）

- 当前项目已经具备**可工作的 L2 透明桥接、双向 AF_PACKET IPS、Zeek 实时分析、
  策略联动动态阻断、实时事件入库**的实验闭环；
- 项目是**纯软件**交付：物理双网卡、交换机/TAP、硬件 bypass/HA 不在项目范围，
  由部署方负责；软件 lab 已验证，不等于物理生产部署；
- 当前 Docker Compose 仍然只是离线检测/管理平面，不是数据面；
- 当前 Coraza 只能证明“测试反代中同步 403”，不能证明生产 Web 请求已被保护；
- 当前 Suricata/Zeek 已证明在线流量与 DROP，不再只是离线 PCAP；
- 下一阶段应优先做**LLM verdict → 策略中心 → 动态执行器**的软件闭环、可观测性
  与 LLM 安全边界；物理部署/硬件 HA 不属于本项目开发任务。

相关文档：

- [当前完整技术设计](VERIFIED_FIREWALL_SYSTEM_DESIGN.md)
- [错误修正记录](../development/GATEWAY_ARCHITECTURE_FIX_REPORT.md)
- [当前实施计划](../development/VERIFIED_FIREWALL_IMPLEMENTATION_PLAN.md)
