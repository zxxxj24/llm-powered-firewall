# LLM-Intelligent-Firewall

**规则先行、LLM 补位、阻断前必须验证**的纯软件实时威胁检测与阻断系统。软件可在 Linux/VM/容器/WSL/netns 中运行。物理网卡、交换机/TAP、硬件 bypass/HA 属于部署方范围。

首发使用 Coraza/CRS 在自建 Web 入口同步拦截。待处置告警异步研判，后端用固定 PostgreSQL 查询生成脱敏摘要，LLM 建议关闭、观测、限速或发起挑战。Zeek 提供可选的旁路上下文。整 IP 封禁作为已核验直接源的人工网络应急能力。研判中的请求沿用已生效规则。详见[完整技术方案](docs/architecture/VERIFIED_FIREWALL_SYSTEM_DESIGN.md)。

当前仓库包含两条交付线：

- **第一阶段离线验收**：PCAP 资产盘点、Suricata/Zeek 离线检测、离线防御决策、
  Coraza 独立 HTTP 测试；**不接真实流量**。报告见
  [docs/reports/phase1/](docs/reports/phase1/)。
- **第三步隔离实验**：双网卡透明串接、双向实时检测与联动阻断的 lab 实现；
  见本 README 后续章节和 [gateway/README.md](gateway/README.md)。

第一阶段的结论只覆盖离线数据和独立测试链路，不能当作生产实时防御验收。

## 1. 当前状态（重要）

已经实现并在隔离 Linux 网络命名空间实验中验证：

- **纯二层透明桥接**：`wan0` / `lan0` 无 IP，由 Suricata AF_PACKET IPS 双向转发；
- **Suricata 7.0.x AF_PACKET IPS 双接口配对**：`copy-mode: ips`、`copy-iface`、
  `stream.inline: yes`，PASS/DROP 均经过真实目标端验证；
- **Zeek 实时镜像分析**：conn/dns/http/ssl JSON 日志，独立镜像接口，不进入转发链；
- **Zeek 行为异常 → 策略中心 → Suricata 动态数据集 → 内联 DROP** 的闭环；
- **实时事件采集**：Suricata EVE、Zeek、Coraza 日志 → 幂等事件 → PostgreSQL，
  本地 spool 防丢；
- **策略/执行审计**：TTL、白名单、撤销、执行结果、失败原因；
- **原生规则置信度分流**：原生 DROP/CRS 按已授权规则执行。中间置信度事件进入
  `analysis_requests` 队列，普通遥测只记录；
- **单事件 LLM 研判与源 IP 阻断**：真实模型已在隔离网关走通策略授权、dataset 应用、目标端验证和撤销恢复。默认部署关闭 LLM。见[实验记录](docs/evidence/step4/real-closure-20261117-204031.txt)；
- **可选的部署辅助脚本**（接口预检/回滚）与 systemd 模板；这些不是硬件交付或验收项；
- **原有离线 PCAP 检测仍保留**，三个引擎适配器和原始日志机制未被破坏。

尚未实现/不能宣称：

- **物理双网卡、交换机/TAP、硬件 bypass/HA 不在本项目范围**；软件在 WSL2 netns/veth 中验证，物理接入由部署方负责；
- 没有 L3 路由/NAT/DNAT 网关模式；本阶段选择 L2 透明桥接，未混合两种模式；
- 没有 Nginx TLS + Coraza 生产 Web 链路；现有 Coraza 仍是 `Caddy → echo` 测试反代；
- 没有 HTTPS 解密/TLS 中间人；
- 没有软件 HA/硬件 bypass；Suricata 退出时是 **fail-closed**，转发会中断；
- 没有认证/RBAC/多租户；
- 固定 SQL 上下文组装、摘要专用模型输入、HTTP 限速和人机验证及秒级响应验收仍待实现。
- nftables 不能阻断 AF_PACKET IPS 已接管的转发帧，因此动态阻断使用
  **Suricata dataset**；nftables 只保留为主机栈/管理面的可选执行器。详见
  [gateway/README.md](gateway/README.md) 和
  [PHASE_03_DEVELOPMENT_REPORT.md](docs/development/PHASE_03_DEVELOPMENT_REPORT.md)。

> **第一版范围（软件）**：先把 Suricata/Zeek 做成**可实时防御的软件形态**，并在隔离
> netns/veth 中跑通；第一版**不接入生产真实流量、不修改宿主机物理网卡**。
> 物理网络接入由部署方负责，不作为本项目的开发/验收任务。

> 第二阶段离线能力没有删除：`engines/common/runner.py` 仍是 `suricata -r` /
> `zeek -r`；`docker-compose.yml` 仍是离线检测 + 管理平面，不是串联网关。
> 不要把“容器启动/有告警/有日志”当成“已经完成阻断”。

## 2. 两个平面

```text
管理/展示平面（Compose，第二阶段能力保留）
  Vue3 → Nginx /api → FastAPI → PostgreSQL
                         ├── 离线检测任务（-r PCAP / Coraza HTTP 测试）
                         ├── SecurityEvent / 策略 / 执行审计 API
                         └── 实时事件采集器（独立进程）

数据平面（gateway/，第三步新增）
  WAN ── wan0 ─┐
               ├── Suricata AF_PACKET IPS（同步 PASS/DROP）
  LAN ── lan0 ─┘
        │
        └── tc mirror → zeek0 → Zeek 实时分析
                              → 行为检测器 → 策略中心
                              → Suricata dataset 执行器 → 内联 DROP

  独立 mgmt0：API/SSH/监控，不接入业务桥接
```

## 3. 目录

```text
backend/
├── api/v1/endpoints/        # health / ready / stats / events / detection / policies
├── core/                    # 配置、日志、异常、中间件
├── detection/               # 离线引擎客户端、适配器、任务编排
├── realtime/                # 实时 tail、幂等事件、spool、采集器
├── policy/                  # 策略中心服务、白名单、TTL
├── models/                  # SecurityEvent / DetectionTask / Policy / PolicyEnforcement
├── migrations/              # 迁移到 0006_decision_contract
└── tests/                   # 64 个 PostgreSQL 测试 + 真实引擎日志夹具

gateway/                     # 第三步主机级数据面
├── README.md
├── network/                 # preflight / 透明桥接 / 回滚
├── suricata/                # AF_PACKET IPS overlay、执行原语、测试规则
├── zeek/                    # 实时 JSON 脚本
├── event_collector/         # 采集器配置
├── policy_detector/         # Zeek 行为检测器
├── policy_executor/         # Suricata dataset 执行器 + 可选 nftables
├── systemd/                 # 生产 unit 模板
└── lab/                     # 隔离 netns 实验与验收脚本

engines/                     # 第二阶段离线 runner / 固定镜像
frontend/                    # 总览、事件、引擎、任务、响应策略
configs/                     # Suricata/Zeek/Coraza 规则与配置
docs/                        # 架构审查、目标设计、路线图、第三阶段报告与证据
```

## 4. 快速开始

### 4.1 离线检测 + 管理平面（原有 Compose）

```bash
cp .env.example .env
# 修改 POSTGRES_PASSWORD
docker compose up --build -d
```

前端 `http://localhost:8080`，API `http://localhost:8000`，PostgreSQL
`localhost:5433`。该 Compose 不承载透明网关数据面，详见
[第二阶段报告](docs/development/PHASE_02_DEVELOPMENT_REPORT.md)。

### 4.2 第三步隔离实验（Linux/WSL2）

需要 root、`iproute2`、`nftables`、Suricata、Zeek、PostgreSQL。实验只创建
`p3gw/p3cli/p3lan/p3wan/p3inet/p3sw` 命名空间，不修改宿主机网卡。

```bash
sudo bash gateway/lab/lab.sh up
sudo bash gateway/lab/run-acceptance.sh
sudo bash gateway/lab/lab.sh down
```

验收证据写入 `docs/evidence/phase3/`。生产部署、接口角色、systemd、回滚和
故障策略见 [gateway/README.md](gateway/README.md)。

## 5. API

统一前缀 `/api/v1`。

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/health` | 存活状态 |
| GET | `/ready` | 数据库连接检查 |
| GET | `/stats/overview` | 真实数据库统计 |
| GET | `/events` | 事件分页/筛选（含实时来源、方向、动作） |
| GET | `/events/{event_id}` | 事件详情 |
| GET | `/events/{event_id}/evidence` | 原始日志行证据；文件缺失时 `available=false` |
| POST | `/detection/tasks` | 离线 PCAP 或 Coraza HTTP 测试任务 |
| GET | `/detection/tasks` | 任务列表 |
| GET | `/detection/tasks/{task_id}` | 任务详情 |
| GET | `/detection/tasks/{task_id}/logs` | 原始日志分页读取 |
| GET | `/detection/engines` | 三个引擎健康状态 |
| GET | `/detection/samples` | 受控 PCAP 样本 |
| POST | `/policies` | 创建策略（源 IP、TTL、原因、白名单校验） |
| GET | `/policies` | 策略列表 |
| GET | `/policies/{policy_id}` | 策略详情 |
| POST | `/policies/{policy_id}/revoke` | 请求撤销 |
| GET | `/policies/{policy_id}/enforcements` | 执行记录 |
| GET | `/analysis/requests` | 低置信度 LLM 队列 |
| GET | `/analysis/requests/{analysis_id}` | 单条 LLM 分析请求 |

策略创建只接受源 IP 范围；目的 IP/端口/协议范围在 v1 明确返回
`policy_scope_not_supported`，避免“写入了更宽的规则却宣称精确阻断”。

`GET /events` 支持时间、source、event_type、src/dst IP、src/dst port、
protocol、`suricata_flow_id`、`zeek_uid`、`coraza_transaction_id`、
severity/label、collector、decision_route、analysis_status 等过滤；
未声明参数返回 422 `unsupported_query_parameter`，不再静默忽略。

## 6. 数据库

新增迁移：

- `0001_security_events`：事件表；
- `0002_detection_tasks`：离线任务 + 事件外键；
- `0003_realtime_gateway`：实时事件来源字段、`policies`、`policy_enforcements`；
- `0004_confidence_routing`：事件置信度/分流/分析状态、`analysis_requests` 低置信度 LLM 队列；
- `0005_native_identifiers`：`suricata_flow_id`、`zeek_uid`、`coraza_transaction_id`
  独立字段及查询索引；历史行按 source 回填；
- `0006_decision_contract`：独立的事件/模型置信度字段和动态策略审批状态。

`security_events` 新增字段：`collector`、`ingest_time`、`ingress_interface`、
`traffic_direction`、`action`、`verdict`、`flow_id`（legacy）、
`suricata_flow_id`、`zeek_uid`、`coraza_transaction_id`、`raw_ref`、`policy_id`。
原始记录仍在 `raw_data.record`，并保留 `raw_ref`（文件#行号）。

`policies` 记录判断、TTL、原因、证据事件、去重键；`policy_enforcements`
记录执行器、目标、状态、结果、失败原因。**策略/执行成功不等于目标端已被阻断**，
验收必须独立观察目标端。

## 7. 测试与证据

```bash
# 后端：PostgreSQL 测试库，64 tests
export TEST_DATABASE_URL=postgresql+psycopg://firewall:<password>@localhost:5433/llm_firewall_test
python -m pytest backend/tests -q

# 前端
cd frontend
npm run build
```

第三步隔离验收覆盖：

- 双向转发、PASS、DROP、目标端日志；
- Suricata AF_PACKET IPS 启动与 EVE 事件；
- Zeek conn/dns/ssl/http 实时日志；
- Zeek 异常 → 策略 → 执行 → 实际断网 → TTL 恢复；
- API 白名单/撤销；
- PostgreSQL 停机时 spool 与恢复补写；
- Zeek 退出不影响 Suricata；
- Suricata fail-closed 与重启恢复；
- 离线 PCAP 仍可运行。

详细结果与失败项见 [PHASE_03_DEVELOPMENT_REPORT.md](docs/development/PHASE_03_DEVELOPMENT_REPORT.md)
和 [docs/evidence/phase3/](docs/evidence/phase3/)。

## 8. 已知边界

| 项目 | 当前处理 |
|---|---|
| 物理双网卡 | 仅提供脚本与实验室 veth 验证；未在真实主机执行 |
| L3 NAT/路由 | 未实现；AF_PACKET IPS 选择 L2 透明桥接，不与 NFQUEUE/NAT 混用 |
| nftables 动态阻断 | 不能阻断 AF_PACKET 转发帧；实际内联执行点是 Suricata dataset |
| Suricata 版本 | 实验用 7.0.17；生产镜像仍 7.0.11，部署前需复跑 lab 或升级补丁 |
| Coraza 生产链路 | 仍是 Caddy→echo 测试反代；Nginx TLS + 真实上游未实现 |
| HTTPS 解密 | 未实现；Zeek/Coraza 只看到各自可见的元数据/明文请求 |
| HA/bypass | 未实现；Suricata 退出为 fail-closed |
| 认证/RBAC | 未实现，API 不应直接暴露公网 |
| LLM 研判 | 隔离网关已验证单事件模型闭环。固定 SQL 聚合与阻断前独立证据验证为下一步 |

## 9. 主文档

- [完整技术设计与验收方案](docs/architecture/VERIFIED_FIREWALL_SYSTEM_DESIGN.md)
- [实施工作包与合并验收清单](docs/development/VERIFIED_FIREWALL_IMPLEMENTATION_PLAN.md)
- [创赛评审及技术选型调研](docs/reports/INNOVATION_COMPETITION_TECH_DECISION_2026-12-02.md)

### 部署手册与阶段归档

- [项目全局记忆/不变量](AGENTS.md)
- [第一阶段离线验收报告](docs/reports/phase1/06_PHASE1_COMPREHENSIVE_ACCEPTANCE.md)
- [原生规则与置信度分流验收报告](docs/reports/phase4/PHASE4_NATIVE_RULES_ACCEPTANCE.md)
- [DSH 智能研判前数据基础审计报告](docs/reports/DSH_DATA_FOUNDATION_AUDIT.md)
- [DSH 数据基础修复验收报告](docs/reports/DATA_FOUNDATION_FIX_REPORT.md)
- [第三步开发与验收报告](docs/development/PHASE_03_DEVELOPMENT_REPORT.md)
- [网关部署手册](gateway/README.md)
- [架构审查（含第三步实施后复核）](docs/architecture/GATEWAY_ARCHITECTURE_AUDIT.md)
- [架构修正记录](docs/development/GATEWAY_ARCHITECTURE_FIX_REPORT.md)
- [第二阶段报告](docs/development/PHASE_02_DEVELOPMENT_REPORT.md)
- [样本来源核查](docs/development/PHASE_02_SAMPLE_PROVENANCE.md)
- [第一阶段记录](DEVELOPMENT_REPORT.md)、[第一阶段验收](PHASE1_ACCEPTANCE_REPORT.md)
