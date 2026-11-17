# 网关架构审查后的错误修正记录

**日期**：2026-11-16
**范围**：§1–§5 是第三步开始前的文档/状态修正记录；§6 是第三步实施后的追加修正
（NFQUEUE 决策、nftables 限制、Zeek 联动、Coraza 边界等）。
**关联审查**：[GATEWAY_ARCHITECTURE_AUDIT.md](../architecture/GATEWAY_ARCHITECTURE_AUDIT.md)
**第三步报告**：[PHASE_03_DEVELOPMENT_REPORT.md](PHASE_03_DEVELOPMENT_REPORT.md)

---

## 1. 发现并已修正的问题

### FIX-01：文档没有明确“当前离线部署不是串联网关”

**问题原因**

README 和第二阶段报告描述了“多源检测引擎”和 Docker Compose 服务，但没有在显著位置说明：

- Suricata/Zeek 使用 `-r` 离线 PCAP；
- Coraza 是 `Caddy → echo` 测试反代；
- 前端 Nginx 只代理 UI/API；
- 没有网卡转发、NFQUEUE、nftables、TLS 或实际阻断。

读者容易把“容器运行 + alert 产生”误解为“已经具备网关/IPS/阻断”。

**修改文件**

- `README.md`
- `docs/development/PHASE_02_DEVELOPMENT_REPORT.md`

**修改前后**

- 修改前：只说明第二阶段包含多源检测，详细信息里才出现离线命令；
- 修改后：在文档顶部增加“部署边界（重要）”：

  > 当前 Compose 是离线检测 + 管理平面，不是串联网关；Suricata/Zeek 通过 `-r`
  > 读取 PCAP；Coraza 是 `Caddy → echo` 的测试反代；没有在线转发、
  > NFQUEUE/AF_PACKET IPS、nftables 动态策略、自动阻断或 LLM 研判。

**验证**

- 文档检查：README 顶部、第二阶段报告顶部均可直接看到该声明；
- 与实际代码 `engines/common/runner.py`、`docker-compose.yml` 一致。

---

### FIX-02：Coraza 健康状态错误地声称“规则已加载”

**问题原因**

`backend/detection/service.py` 的 `engine_statuses()` 只做了 TCP 端口连通性检查，却返回：

```python
status="up",
rules_loaded=True,
detail=None
```

TCP 能连上并不等于 Caddy/Coraza 已正确加载 CRS 规则；旧前端还把 `rules_loaded=True`
显示为“已加载”。这是一个状态过度声明。

**修改文件**

- `backend/detection/service.py`
- `frontend/src/views/EnginesView.vue`

**修改前后**

```diff
- rules_loaded=True,
- detail=None,
+ rules_loaded=None,
+ detail="TCP port reachable; CRS rule loading is not verified",
```

前端：

```diff
- {{ engine.rules_loaded ? '已加载' : '未加载' }}
+ {{ engine.rules_loaded === true ? '已加载'
+    : engine.rules_loaded === false ? '未加载' : '未验证' }}
```

**实际测试结果**

后端针对性检查（用 fake engine health + fake socket，不依赖数据库）：

```text
suricata up test True None
zeek up test True None
coraza up 4.25.2 None TCP port reachable; CRS rule loading is not verified
coraza status assertion: PASS
```

前端构建：

```text
npm run build → 成功（vue-tsc --noEmit + Vite）
```

后端语法：

```text
python -m compileall -q backend → exit=0
```

未重新运行完整 35 个 pytest：本次只改了状态展示/健康字段，未改数据库、检测执行或适配器；
完整测试依赖 PostgreSQL 测试库，本次审查环境 Docker daemon 未运行。该限制记录在 §4。

---

### FIX-03：把 Coraza 测试反代说成生产 Web 防护的风险

**问题原因**

当前实际链路是：

```text
backend CorazaClient → coraza:8080（Caddy + CRS）→ echo:80
```

不是：

```text
外部用户 → Nginx TLS → Coraza → 真实内部 Web
```

虽然旧报告已经写了 Caddy→echo，但没有在架构层面明确“这不是生产 Nginx/业务链路”，
容易被误读为 Web 防护已完成。

**修改文件**

- `README.md`
- `docs/development/PHASE_02_DEVELOPMENT_REPORT.md`
- 新增架构审查和目标设计文档

**修改内容**

- 明确当前 Coraza 仅为测试反代；
- 明确前端 Nginx 只代理 UI/API，不参与业务请求；
- 明确需要 Nginx TLS + Coraza 连接器 + 真实上游，当前尚未实现。

**验证**

与实际 `docker-compose.yml`（`BACKEND=echo:80`）、`backend/detection/clients.py`、
`frontend/nginx.conf` 一致。

---

## 2. 已确认但本次未修复的问题

这些问题不是“改一行代码”可以安全解决的，必须按目标架构分阶段实施，未创建空模块或假实现。

| 问题 | 原因 | 处理 |
|---|---|---|
| Suricata 只有离线 `-r` | Runner 和镜像只支持 PCAP；无 NFQUEUE/AF_PACKET | 写入路线图，未实现 |
| Zeek 只有离线 `-r` | 只有 PCAP runner；无实时 tap | 写入路线图 |
| 当前 Compose 不能作为网关 | 默认 bridge、无 host 网络/NET_ADMIN/ip_forward | 需要新部署拓扑，不在本次实现 |
| 没有 nftables/策略执行 | 无相关代码/模型 | 需要新模块和迁移 |
| `DetectionTask` 使用 BackgroundTasks | 无持久队列、无重试/恢复 | 记录为不完整，不能作为数据面 |
| HTTP 任务使用进程内 `_HTTP_SPECS` | 进程重启后 pending 任务无法恢复 | 记录为不完整 |
| `SecurityEvent` 没有 action/verdict/flow_id/request_id | 当前仅离线检测结果 | 目标设计提出增量字段，暂不迁移 |
| 没有 LLM/策略/响应 | 只有占位 `__init__.py` | 不开发，等待确认 |
| 没有认证/RBAC | API 无鉴权 | 公网部署前必须补 |

---

## 3. 未修改但需要保留的正确设计

- Zeek 不作为同步阻断引擎；现有 `unknown` 语义正确；
- Suricata 的 alert 与执行动作必须分开；当前没有阻断，不应伪造；
- 原始日志保留在文件、数据库保存引用和解析结果的方向正确；
- `raw_data` 保留原始记录和记录位置的方向正确；
- PostgreSQL/Alembic 增量迁移方向正确；
- 前端只展示真实 API 数据，不注入 mock 的方向正确；
- 引擎版本固定、无 Docker socket、无 shell 字符串拼接的方向正确。

---

## 4. 实际验证汇总

| 验证 | 结果 |
|---|---|
| 后端语法 `compileall` | PASS |
| Coraza 状态 truthfulness targeted check | PASS |
| 前端 `npm run build` | PASS |
| 完整 35 个 pytest | 本次未重跑；现有测试覆盖离线平台/适配器，不覆盖网关/IPsec/在线 IPS；且 Docker daemon 未运行 |
| 真实网关/IPS/NFQUEUE 测试 | 没有；当前没有实现 |

> 不能把“PASS 的离线测试”当作“在线网关已经可用”。本次修改不改变这个结论。

---

## 5. 结论

本次直接修正了两个可安全纠正的问题：

1. 文档没有明确离线/测试部署边界；
2. Coraza 健康状态把 TCP 可达错误显示为“规则已加载”。

其余能力属于尚未实现，不能靠修改文案或增加空接口解决；按
[GATEWAY_IMPLEMENTATION_ROADMAP.md](GATEWAY_IMPLEMENTATION_ROADMAP.md) 分阶段实施。

---

## 6. 第三步实施后的追加修正（2026-11-16）

### FIX-04：NFQUEUE 建议被 AF_PACKET IPS 决策取代

**问题**

实施前审查 §4.2 建议“第一版 NFQUEUE，AF_PACKET Inline 作为后续优化”，与第三步
用户明确的 AF_PACKET IPS 双接口配对目标冲突。

**修正**

- 目标设计 v2、路线图、审查复核均改为 **L2 透明桥接 + AF_PACKET IPS**；
- 明确 AF_PACKET IPS 是 L2 转发，不能与 L3 NAT/NFQUEUE 混配；
- 保留历史建议的说明，但标记为“已被第三步决策取代”。

**证据**

`gateway/suricata/suricata-ips.yaml`、`docs/evidence/phase3/04-afpacket.txt`。

### FIX-05：nftables 不能阻断 AF_PACKET IPS 转发帧

**问题**

原设计假设“nftables set 下发即可阻断 Zeek 动态封禁”。实验证明：

- `netdev` ingress 计数器增加，但客户端仍收到 HTTP 200；
- `netdev` egress 对 AF_PACKET 发送帧计数为 0；
- AF_PACKET IPS 在 nftables 之前取走并转发帧。

**修正**

- 透明桥的实际执行点改为 **Suricata dataset + `drop ip`**；
- 新增 `gateway/suricata/phase3-enforcement.rules`、
  `gateway/policy_executor/suricata.py`；
- nftables 执行器保留为主机栈/管理面可选，不再宣称透明桥阻断；
- 最终文档明确“策略下发成功 ≠ 目标端已阻断”。

**验证**

`docs/evidence/phase3/09-dynamic-block.txt`、`10-ttl-expiry.txt`。

### FIX-06：Zeek “仅旁路、不参与响应”表述过期

**问题**

第二阶段文档和审查把 Zeek 描述为只记录、不阻断。第三步要求“实时分析 + 策略联动
动态阻断”，但 Zeek 仍不能返回数据包 verdict。

**修正**

- 统一表述为“Zeek 实时分析 + 策略联动动态阻断”；
- 明确阻断由策略中心/执行器落到 Suricata dataset，不是 Zeek 自己丢包；
- 保留 Zeek 日志的 `unknown` 语义；行为异常是新的事件类型，不篡改协议遥测。

### FIX-07：Coraza “生产 Web 防护”表述边界

**问题**

现有 Coraza 仍是 `Caddy → echo` 测试反代，没有 Nginx TLS/真实上游/HTTPS 解密。

**修正**

- 文档统一表述为“Coraza 保留 HTTP 请求层同步阻断能力；生产 Nginx TLS + 真实上游未实现”；
- 不把测试反代 403 写成生产 Web 请求已受保护；
- 不把 HTTPS 明文检测写成已实现。

### FIX-08：`data/README.md` 与样本现状不一致

**问题**

`data/README.md` 仍写“本目录不包含任何测试样本、PCAP”，但
`data/test_samples/` 实际存在第二阶段合成/夹具样本。

**修正**

- 更新为：样本存在且为合成/夹具，不是真实采集流量；
- 保留 `PHASE_02_SAMPLE_PROVENANCE.md` 的来源结论；
- 明确第三步没有生成/下载/替换任何 PCAP。

### FIX-09：README/阶段报告的“当前阶段”状态

**问题**

README 仍以第二阶段为当前阶段，未说明第三步已实现的内容和边界。

**修正**

- README 顶部改为第三步状态，列出已实现/未实现；
- 第二阶段报告加历史横幅，保留离线能力说明；
- 审查文档加“第三步实施后复核”，避免旧结论与当前实现冲突；
- 目标设计 v2 统一双方向、AF_PACKET IPS、Zeek 联动、Coraza 边界。

---

## 7. 第三步后仍不能宣称的能力

- 真实物理双网卡生产部署；
- L3 NAT/路由网关；
- HA/硬件 bypass；
- Nginx TLS + 真实 Coraza 上游；
- HTTPS 解密；
- 认证/RBAC；
- LLM 研判/自动阻断；
- 全量规则库/生产级检测准确率。

