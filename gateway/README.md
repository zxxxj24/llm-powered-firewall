# Phase-3 透明安全网关（gateway/）

本目录是**软件数据面参考实现/部署包**，与仓库原有的 `docker-compose.yml`
离线检测/管理平面分开：

- `docker-compose.yml` 仍然是离线 PCAP、Coraza 测试反代和管理 API 的实验环境；
- `gateway/` 才承载双网卡透明串接、Suricata AF_PACKET IPS、Zeek 实时分析、
  实时事件采集和动态阻断。

> **第一版目标（纯软件）**：先把 Suricata/Zeek 做成可实时防御的软件形态，跑通隔离实验闭环；
> **不接入生产真实流量，不修改宿主机物理网卡**。
>
> 当前验证环境是 WSL2/Linux 网络命名空间隔离实验，使用 `wan0`/`lan0` 两个 veth。
> **物理双网卡、交换机/TAP、硬件 bypass/HA 不属于本项目交付范围**，由部署方负责。
> 本目录的 `network/` 脚本是可选部署辅助工具，不是硬件开发或验收项；任何宿主机
> 网卡、路由或桥接修改都必须先获得授权，并在带外管理可用的环境中进行。

---

## 1. 部署模式：只选一种

### Web 首发 WAF 隔离验收

从仓库根目录执行以下命令。独立 Compose 项目使用现有 Coraza/CRS 镜像和规则配置，
由 Caddy 在 `127.0.0.1:8180` 接收 HTTP，FastAPI 业务服务通过专用 Unix 套接字接收入口转发。
端口冲突时可用 `WEB_WAF_PORT` 指定其他本地端口。

```bash
docker compose -f gateway/lab/compose.web-waf.yml up --build --detach --wait
python gateway/lab/test-web-waf.py
docker compose -f gateway/lab/compose.web-waf.yml down
```

脚本用相同的客户端请求 ID 发送两次请求，核对 Caddy 返回两个不同的入口 UUID，
并打印 HTTP 响应、Caddy 入口状态和 FastAPI 到达次数。
正常请求必须返回 `200` 且业务端收到一次。带静态扫描器标识的请求必须返回 `403`，
Coraza 审计事务应标记中断并能关联 CRS `913100`，业务端收到零次。
此 Lab 只运行 WAF 和目标服务。管理面 Compose 默认使用 `FIREWALL_MODE=shadow`，
关闭旧 verdict 写入和旧 Worker，历史研判仍可读。若另起 Zeek 行为进程，
传入相同的 `FIREWALL_MODE=shadow`，数据库故障时也只记录观察。
历史二层 Lab 可用 `FIREWALL_MODE=legacy` 复跑旧联动回归。

### Web 会话限速隔离验收

从仓库根目录运行下列命令。限速 Lab 复用同一个 WAF 入口端口，并通过内部网络接入
策略中心、PostgreSQL 和 Redis。运行前先停止占用该端口的 WAF 基线 Lab，或为本次实验
设置不同的 `WEB_WAF_PORT`。

```bash
docker compose -f gateway/lab/compose.web-waf.yml -f gateway/lab/compose.web-rate-limit.yml up --build --detach --wait
python gateway/lab/test-web-rate-limit.py
python gateway/lab/test-web-waf.py --with-rate-limit
docker compose -f gateway/lab/compose.web-waf.yml -f gateway/lab/compose.web-rate-limit.yml down --volumes
```

测试脚本通过同一个 WAF 入口向测试应用领取两枚签名 Cookie，分别保存在 A 和 B 的
CookieJar。应用在处理请求后上报服务端生成的观测证据。策略中心通过服务身份确认
证据范围。固定规则要求同一服务、可信会话和路由组在 10 秒内出现 6 条不同的成功请求，首末请求至少相隔 5 秒。
应用在业务处理器前用 Redis 执行每秒 2 个令牌、突发容量 4 的令牌桶。

限速 Lab 显式启用 `soft_actions`，策略 TTL 默认 12 秒以缩短验收。脚本通过策略中心
容器内的运维命令撤销第一轮策略，第二轮等策略自然到期。每轮用入口日志、目标端处理
日志和请求 ID 核验 A 的 `429`、B 的 `200`，以及 A 恢复后的五次突发访问。
`/lab/session` 用于隔离环境签发模拟会话。测试应用重启后需重新领取 Cookie。

### Web 异步研判隔离验收

研判 Lab 在会话限速 Lab 上增加独立 Worker。默认 `WEB_REVIEW_MODE=shadow` 与
`WEB_REVIEW_PROVIDER=stub`。策略中心按服务和可信会话入队，固定 PostgreSQL 查询
计算最近 60 秒内的访问数、`404` 次数和不同缺失路径数。独立采集进程把 Coraza
JSON 审计中的规则 ID、事务中断状态、入口 UUID 和原生事务 ID 写入
`web_waf_transactions`。Caddy 在执行 Coraza 前覆盖客户端的 `X-Request-ID`，
应用在专用 Unix 套接字上接收这个入口 UUID。聚合按服务和入口 UUID 关联业务观测，
Worker 在异步队列中给采集 750 毫秒的到达时间，再冻结摘要。摘要区分已确认命中、
已确认无命中和尚无完整证据。模型只读计数与规则 ID。没有可信会话归属的 WAF
拒绝保留为服务级告警。原始审计卷留在隔离实验中，采集器只读，实验结束可随 Lab 清理。

Lab 应用在 `/lab/directory` 生成目录，并用已认证会话、入口 UUID、目录版本、
返回时间和链接的服务端 HMAC 键记录发出的链接。固定 SQL 只关联同一服务、
同一会话在冻结窗口内早于 `404` 发出的链接。摘要只包含已发布链接与来源未知的计数。
如果所有 `404` 都关联同一版目录，固定规则记录服务级坏链告警并结束研判，
会话继续观察。其余 `context-v3` 重复 `404` 样例继续观察并保留模型建议，
单凭这类告警无法授权限速。

从仓库根目录执行。测试桩会建议限速，以验证策略中心在缺少独立证据时保持现有转发。

```bash
export WEB_REVIEW_MODE=enforce WEB_REVIEW_STUB_DELAY=2.5
export COMPOSE_FILE=gateway/lab/compose.web-waf.yml:gateway/lab/compose.web-rate-limit.yml:gateway/lab/compose.web-review.yml
docker compose up --build --detach --wait
python gateway/lab/test-web-review.py stub
WEB_REVIEW_STUB_DELAY=6 docker compose up --detach --no-deps review-worker
python gateway/lab/test-web-review.py timeout
python gateway/lab/test-web-waf.py --with-review
docker compose down --volumes
```

在 Windows PowerShell 下，可用三个显式 `-f` 参数代替 `COMPOSE_FILE`，
并用 `$env:WEB_REVIEW_MODE`、`$env:WEB_REVIEW_STUB_DELAY` 设置环境变量。
接入真实模型时使用 `WEB_REVIEW_MODE=shadow`、`WEB_REVIEW_PROVIDER=deepseek`，
通过本机 `WEB_REVIEW_API_KEY` 提供凭据。OpenAI 兼容配置可选
`WEB_REVIEW_PROVIDER=openai`、`WEB_REVIEW_MODEL` 和 `WEB_REVIEW_BASE_URL`。

通过管理面 `GET /api/v1/analysis/requests/{analysis_id}` 查询摘要、建议、验证结果、
控制状态及首条实际限速请求 ID。告警通过 `event_id` 关联。只有收到业务入口对
实际 `429` 的报告，研判详情才显示 `actual_action=rate_limit`。

Web 研判新增上下文证据：应用可通过受信观测接口上报 `automation_kind`
（健康检查/监控/集成测试）、`referrer_kind`（外部/内部/无）和 `resource_units`。
固定成功频率控制会排除已知自动化，并在最近 14 分钟有至少 3 个历史会话、且当前
6 次成功没有超过该路由的 10 秒 p95 时，不创建限速控制。权限拒绝不会被自动化字段
自动放行。

Worker 在启动时以及距离上次模型调用超过 `WEB_REVIEW_WARMUP_INTERVAL_SECONDS`
（默认 240 秒）时，会先发送一个极小请求预热模型，再领取研判任务。预热有独立的
`WEB_REVIEW_WARMUP_TIMEOUT_SECONDS` 预算（默认 30 秒），不受单个研判 4 秒超时
限制；`WEB_REVIEW_WARMUP_KEEP_ALIVE` 可传给兼容 Ollama 的 OpenAI 接口（如
`60m`，默认空则不发送）。设置 `WEB_REVIEW_WARMUP_ENABLED=false` 可关闭预热。
预热成功后 worker 才写入 `WEB_REVIEW_READY_FILE`；Lab 的 `review-worker`
健康检查等待该标记，避免模型加载期间形成带短截止时间的研判任务。

每个研判按摘要和上下文计算独立的风险分（0–100）；低于 `WEB_REVIEW_MIN_RISK`
（默认 50）的告警降级为 `observe`，只保留记录，不再调用模型。运营人员可在研判
详情标记误报；`POST /api/v1/analysis/requests/{analysis_id}/feedback` 会创建
`repeated_not_found` / `repeated_permission_denial` 等同信号、同路由、可带
automation/referrer 限定的临时例外，TTL 默认 `WEB_EXCEPTION_TTL_SECONDS`
（3600 秒，接口上限 24 小时）。后续匹配信号不再形成研判告警；
`GET /api/v1/web-evidence/exceptions` 可查看生效例外，
`POST /api/v1/web-evidence/exceptions/{id}/revoke` 可提前撤销。工作台“处置回查”
页展示并管理这些例外。管理面目前没有认证/RBAC，例外接口不得直接暴露给不可信网络。

### 三组对照实验与研判工作台

从仓库根目录执行，`WEB_REVIEW_API_KEY` 由本机安全配置提供。也可用
`--key-stdin` 直接从本机凭据文件传入。

```bash
python gateway/lab/compare-web-policies.py --output docs/evidence/web-waf/web-comparison.json
```

只复测 `h02` 和 `b03` 的 WAF 证据与摘要时，可运行影子模式的固定阈值组，
该模式无需真实模型凭据。

```bash
python gateway/lab/compare-web-policies.py --case h02 --case b03 --evidence-only --output /tmp/web-waf-pair.json
```

默认使用固定种子生成 100 条隔离实验会话，含 60 条正常和 40 条模拟有害会话。三组依次为仅 Coraza、
Coraza 加固定规则和完整 Web 系统。三组回放同一份清单，固定频率只回算拟限速，研判仅记录影子结果。
报告单独记录标记、漏标、误标和实际响应。需要复现旧的 10 条 [清单](lab/web-evaluation-sessions.json) 时指定 `--dataset original`。

清单 `web-full-shadow-100-v2` 保留每条会话的原始 `label`，另用 `decidability` 标记同观测正负
样本对（外部坏链/快速探测、连续正常批次/持续滥用、退役书签/退役目标探测）。对照报告的
`shadow_findings.decidable` 只对这一可判定子集计算检出率和误报率，`shadow_findings.undecidable`
保留这些会话的原始标签与产品输出；顶层 `acceptance` 记录 97% / 1% 目标是否通过。产品在运行时
不读取清单标签，也不按 case 编号分支。

加 `--enforce` 时，完整 Web 系统的模型权限限速会经策略中心复核后真正执行：复核阶段发 8 次请求突发，
确认目标返回 `429`；控制 TTL 后再验证恢复 `200`。固定频率限速仍保持关闭，以单独衡量模型增量。
本地 `qwen3.5:4b` 需先预热并设置 `WEB_REVIEW_OPENAI_REASONING_EFFORT=none`，避免首次加载超过 4 秒预算。

`--dataset full-shadow-100-ab` 是 A+B 版三组对照。目标应用为外部坏链会话上报外部 Referer、为正常连续
批次上报已知自动化、为预算滥用会话上报资源消耗；正常退役书签与短时退役枚举也有可区分的时间证据。
第三组直接使用当前完整产品（WAF + 固定规则 + LLM + 风险门 + 窄例外能力 + 资源预算覆盖 +
退役资源短时枚举检测），其固定频率回读跳过已知自动化、排除自动化 peer 并应用路由基线；固定阈值
基线组关闭 A+B 风险门。该版本重新判定全部 100 条会话，不再保留不可判定样本。会话累计
`resource_units` 达到 `WEB_SESSION_RESOURCE_BUDGET`（默认 0 关闭；Lab 设为 100）时，固定频率
控制不会被高路由基线压掉；至少 4 次退役 404、至少 3 个不同退役资源且跨度不超过 2 秒时标记为
退役资源短时枚举。

```bash
WEB_REVIEW_API_KEY=local WEB_REVIEW_OPENAI_REASONING_EFFORT=none \
python gateway/lab/compare-web-policies.py --dataset full-shadow-100-ab \
  --model-provider openai --model qwen3.5:4b \
  --model-base-url http://host.docker.internal:11434/v1 \
  --output /tmp/web-full-shadow-100-ab.json
```

业务归因使用 [目录标注清单](lab/web-directory-sessions.json)。四个场景包含实际点击
目录链接、模拟资源枚举、旧收藏夹和自动化浏览目录。可用 `--no-cloud` 只运行前两组。

```bash
python gateway/lab/compare-web-policies.py --dataset directory --no-cloud --output /tmp/web-directory-comparison.json
```

也可用本机 Ollama 的 OpenAI 兼容接口运行模型组。以下命令使用 Docker Desktop
访问宿主机上已安装的 `qwen3.5:4b`。

```bash
WEB_REVIEW_API_KEY=local WEB_REVIEW_OPENAI_REASONING_EFFORT=none \
python gateway/lab/compare-web-policies.py --dataset directory \
  --model-provider openai --model qwen3.5:4b \
  --model-base-url http://host.docker.internal:11434/v1 \
  --output /tmp/web-directory-three-arm.json
```

### 应用权限拒绝影子实验

隔离应用为签名会话创建测试授权。旧分享使用已经过期的授权，授权撤销用例先验证访问通过，
再撤销当前会话自己的授权并重试。用户只能访问自己的测试资源，应用对归属不匹配的测试资源
返回 `403`。未记录应用权限校验结果的 `403` 不计入权限摘要。达到三次拒绝后，固定 SQL
聚合最近 60 秒的拒绝次数、不同资源数、过期、撤销和通过次数。模型只接收这些计数。

固定组把三个及以上不同资源的无解释拒绝标为疑似异常。模型组沿用明确的固定规则结论，
只将剩余的模糊会话送给模型，记录 `suspicious`、`explained` 或 `inconclusive`。
默认影子模式下两个研判组都保持 `monitor`，应用仍按自身权限执行 403。加 `--enforce` 时，
摘要 v2 的 `suspicious` 建议（至少三次拒绝、至少两个不同的无解释拒绝资源）可由策略中心复核后
批准为会话级限速，模型不能直接执行，也不会对共享出口做整 IP 封禁。实验独立核对 WAF 拒绝、
应用拒绝、疑似异常标记和新增处置。

```bash
python gateway/lab/compare-web-policies.py --dataset permissions --no-cloud --output /tmp/web-permission-comparison.json
# 在当前 shell 配好 WEB_REVIEW_API_KEY 后执行 DeepSeek 组
python gateway/lab/compare-web-policies.py --dataset permissions --arm llm --model-provider deepseek --model deepseek-flash --output /tmp/web-permission-deepseek.json

# 100 组完整会话：LLM 权限限速 enforce 复核（本地模型先预热）
WEB_REVIEW_API_KEY=local WEB_REVIEW_OPENAI_REASONING_EFFORT=none \
python gateway/lab/compare-web-policies.py --dataset full-shadow-100 --enforce \
  --model-provider openai --model qwen3.5:4b \
  --model-base-url http://host.docker.internal:11434/v1 \
  --output /tmp/web-full-shadow-100-enforce.json
```

### 对照指标与工作台

单条会话出现经核验的 WAF `403` 或会话 `429` 即计为已处置。
脚本逐一核对入口状态、目标处理日志、WAF 事务中断和恢复请求。
正常会话的 `429` 与 WAF `403` 分别统计。
请求 p95 来自客户端实测；研判 p95 从告警入队计到研判结论；
首次限速 p95 从告警入队计到第一条实际 `429`，含本次实验的探针间隔。
模型费用按服务商返回的 token 用量与 2026-12-03 的公开 DeepSeek Flash 美元价格估算。
缺少计价所需用量时保留已知部分并标记总额缺失。
[公开价格](https://api-docs.deepseek.com/quick_start/pricing)

正常前端的「研判工作台」展示已归档的实验结果。要在隔离 Lab 同时查看实时研判，
使用以下 Bash 命令。前端只绑定 `127.0.0.1:8185`。

```bash
export WEB_REVIEW_MODE=enforce WEB_REVIEW_STUB_DELAY=2.5
export COMPOSE_FILE=gateway/lab/compose.web-waf.yml:gateway/lab/compose.web-rate-limit.yml:gateway/lab/compose.web-review.yml:gateway/lab/compose.web-workbench.yml
docker compose up --build --detach --wait
python gateway/lab/test-web-review.py stub
# 打开 http://127.0.0.1:8185/analysis
docker compose down --volumes
```

### 受保护服务画像

工作台的「受保护服务」显示配置服务的路由组、近 60 秒应用响应分布、可信会话覆盖
和完整 WAF 审计覆盖。覆盖以应用收到并上报的请求为分母。没有到达应用的 WAF 拒绝
仍可在服务级事件中查看。路由组由应用从固定路由映射给出。

三个及以上有历史成功观测的可信会话在同一路由同时出现 5xx 时，工作台提示
「排查服务故障」。正常历史取当前窗口之前 14 分钟，按会话的 30 秒成功请求数计算
p95。至少三个历史会话时才应用基线。若单个可信会话在当前两个半窗口中各达到
`max(4, 2 × p95)`，并且该路由当前没有跨会话故障，则进入异步研判。
路由研判处于影子模式，记录模型或固定阈值的建议，既有应用控制按原策略执行。

固定规则用同样两个半窗口的阈值给出限速建议。验收按标注会话分别统计正常会话
收到限速建议的数量和有目标端证据的实际限速数量。超过统计上限时页面显示覆盖不完整，
扫描器暂停基于截断样本产生新告警或研判。

```bash
export WEB_REVIEW_MODE=shadow WEB_REVIEW_PROVIDER=threshold SERVICE_DETERMINISTIC_LIMITS=false
export COMPOSE_FILE=gateway/lab/compose.web-waf.yml:gateway/lab/compose.web-rate-limit.yml:gateway/lab/compose.web-review.yml
docker compose up --build --detach --wait
python gateway/lab/test-protected-services.py --provider threshold
docker compose down --volumes
```

DeepSeek 组在配置 `WEB_REVIEW_API_KEY` 后，将 `WEB_REVIEW_PROVIDER` 设为 `deepseek`，
使用全新的隔离 Compose 项目复跑 `test-protected-services.py --provider deepseek`。

### 处置回查与答辩案例

工作台的「处置回查」列出会话控制和 Coraza 原生拒绝。研判时间线的「冻结摘要」
可打开字段来源。引用以可信入口请求 ID 关联应用观测、Caddy 回执、Coraza 审计和目录发布，
模型调用仍只使用脱敏摘要。验证状态由入口与业务侧证据共同决定。

以下命令创建可复用的本地答辩案例。验收脚本核对 A 限速、同路由的 B 正常访问、
A 在撤销和到期后的访问恢复，并将 B 的请求绑定到对应的控制。

```bash
export COMPOSE_PROJECT_NAME=web-chain-accept WEB_WAF_PORT=8190 WEB_WORKBENCH_PORT=8191
export WEB_REVIEW_MODE=shadow WEB_REVIEW_PROVIDER=stub WEB_REVIEW_STUB_DELAY=2.5 WEB_LAB_CONTROL_TTL_SECONDS=16
export COMPOSE_FILE=gateway/lab/compose.web-waf.yml:gateway/lab/compose.web-rate-limit.yml:gateway/lab/compose.web-review.yml:gateway/lab/compose.web-workbench.yml
docker compose up --build --detach --wait
python gateway/lab/test-web-waf.py --with-review
python gateway/lab/test-web-rate-limit.py
python gateway/lab/test-web-review.py stub
```

在 `http://127.0.0.1:8191/analysis?view=controls` 选择撤销案例。
需要指定已有对照请求时，可在策略中心使用
`python -m backend.policy.service_controls verify-peer CONTROL_ID PEER_REQUEST_ID`。
结束演示可用 `docker compose down`，保留项目数据库卷便于下次继续回查。

### 1.1 已实现并验证：纯二层透明桥接

```text
                 上游路由器 / WAN 侧
                         │
                    wan0（无 IP）
              ┌──────────┴──────────┐
              │  Suricata AF_PACKET  │
              │  IPS: wan0 <-> lan0  │
              └──────────┬──────────┘
                    lan0（无 IP）
                         │
                   LAN 交换 / 内网
```

- 网关在 WAN/LAN 之间做 **L2 透明转发**，不配置 IP、不做路由、不做 NAT；
- 转发由 Suricata 的 AF_PACKET IPS 完成：从 `wan0` 收到的帧复制到 `lan0`，
  反之亦然；DROP 规则的帧不会被复制；
- 管理面使用独立的 `mgmt0`，不能与 `wan0`/`lan0` 混用；
- 同一交换机内部、不经过网关的主机间通信不受保护；软件部署时由部署方保证串联位置。

### 1.2 不在当前范围：三层路由/NAT 网关

AF_PACKET IPS 的转发是 L2 语义。若需要网关自身做路由/NAT/DNAT，应使用
NFQUEUE 或 Linux bridge + netfilter 的另一套数据面；本仓库**没有**把两套模式
混在一起，也没有把 L3 NAT 配置写进本目录。L3 模式不属于当前软件基线，
需要单独设计。

---

## 2. 接口角色与安全检查

| 角色 | 示例 | 要求 |
|---|---|---|
| WAN | `wan0` | 上游/外部侧，必须 up；不配 IP；MTU 与 LAN 一致 |
| LAN | `lan0` | 内网侧，必须 up；不配 IP；MTU 与 LAN 一致 |
| MGMT | `mgmt0` | 独立管理地址；只允许管理网访问 API/SSH |

> 以下接口脚本仅用于**部署方**在通用 Linux 主机上的可选操作，不是本项目核心
> 软件功能或验收项。实验环境使用 veth/netns，不需要修改物理网卡。

先运行只读预检：

```bash
sudo bash gateway/network/preflight.sh --wan wan0 --lan lan0 --mgmt mgmt0
```

它只读取驱动、MAC、链路、MTU、offload 和路由，不修改任何配置。确认输出后，
再在维护窗口执行：

```bash
sudo bash gateway/network/setup-transparent.sh \
  --wan wan0 --lan lan0 --mgmt mgmt0 --apply
```

脚本会：

- 拒绝 WAN/LAN 是同一接口；
- 拒绝把已有默认路由/管理地址的接口直接当作 WAN/LAN（需要显式 `--force`）；
- 只把 WAN/LAN 置 up、设置 MTU、关闭 GRO/GSO/TSO 等会改变帧长的 offload；
- 明确保持 `ip_forward=0`（L2 模式不需要内核转发）；
- 不写 `nftables` 转发/NAT 规则。

回滚见 `gateway/network/rollback.md`。**没有带外管理时不要远程执行。**

---

## 3. Suricata AF_PACKET IPS

### 3.1 配置

`gateway/suricata/suricata-ips.yaml` 是发行版 `/etc/suricata/suricata.yaml`
的覆盖层，关键点：

- 两个 `af-packet` 接口分别 `copy-mode: ips`、`copy-iface` 指向对端；
- 两个接口使用**不同**的 `cluster-id`（文档要求，避免冲突）；
- `threads` 相同；`defrag: no`（IPS 不能在 kernel 里重组出超过对端 MTU 的帧）；
- `buffer-size: 64535`；
- `stream.inline: yes`，`checksum-validation: yes`，`midstream: no`；
- `runmode: autofp`，实验环境用 `detect-thread-ratio: 0.1` 固定一个检测线程；
- `rule-files` 包含原有 `local.rules` 和 `phase3-enforcement.rules`；
- 测试 DROP/PASS 规则只放在 `inline-test.rules`，**不进入生产 rule-files**。

安装：

```bash
sudo apt install suricata nftables ethtool
sudo install -m 0644 configs/suricata/local.rules /etc/suricata/rules/local.rules
sudo install -m 0644 gateway/suricata/phase3-enforcement.rules /etc/suricata/rules/
sudo install -m 0644 gateway/suricata/suricata-ips.yaml /etc/suricata/phase3-ips.yaml
sudo mkdir -p /var/lib/suricata/data
sudo suricata -T -c /etc/suricata/phase3-ips.yaml
```

> 实验发现 Suricata **7.0.3** 在 AF_PACKET IPS + inline 模式下会丢弃部分
> 较大的 TCP 响应（`stream_error`）。7.0.17 复测通过。生产镜像仍固定
> `jasonish/suricata:7.0.11`，部署前应使用该镜像重复本仓库的
> `gateway/lab/` 验收，或升级到已验证的 7.0.x 补丁版本。

### 3.2 动态阻断为什么用 Suricata 数据集，而不是只用 nftables

实验证据（`docs/evidence/phase3/`）：

- 在 `netdev` ingress 的 nftables 集合中加入 `10.10.1.2` 后，计数器增加，
  但客户端仍收到 HTTP 200；AF_PACKET IPS 的帧在 nftables 之前已经被
  Suricata 取走并转发；
- 在 `netdev` egress 加规则，计数器为 0；AF_PACKET 的发送路径没有经过该 hook；
- 因此“nftables 已下发”不能证明透明桥流量被阻断。若继续用它宣称阻断，属于
  虚假成功。

本项目采用 **Suricata dataset** 作为透明桥的实际执行点：

```text
policy-executor --suricatasc--> phase3_blocked dataset
                              --> phase3-enforcement.rules 的 drop ip
                              --> AF_PACKET IPS 返回 DROP verdict
```

- `phase3-enforcement.rules` 只有两条执行原语（源/目的 IP 命中数据集即 drop），
  不扩充检测规则库；
- 执行器通过 unix socket `dataset-add` / `dataset-remove`，立即生效；
- 数据集**无内核 TTL**，也没有使用 Suricata 的 `state` 持久化：避免过期条目在
  Suricata 重启后“复活”；
- 执行器用 `policy-active.json` 和数据库 `expires_at` 双重记账，到期/撤销时删除；
- 执行器启动时会清空并重建数据集：从 DB 的 active 策略重新添加；DB 不可用时用
  本地 `policy-active.json`；Suricata 重启应同时重启执行器（systemd `PartOf`），
  或手工执行 `executor.py --reconcile`；
- nftables 仍保留在 `gateway/policy_executor/nftables.py` 作为**主机栈/管理面**
  的可选执行器，不用于声明透明桥阻断。

### 3.3 测试规则

`gateway/suricata/inline-test.rules` 只用于实验：

- `pass http ... /phase3-pass-test`：请求必须到达目标；
- `drop http ... /phase3-drop-test`：目标日志必须没有该请求；
- `drop tcp ... PHASE3_DROP_MARKER`：用于载荷级 DROP 验证。

生产不要加载该文件；使用 `suricata -s` 在实验运行中附加。

---

## 4. Zeek 实时分析

Zeek 不在转发链上，也不返回 verdict。它从镜像接口读取副本：

- 生产：交换机 SPAN、硬件 TAP，或 `tc mirred` 到独立镜像口；
- 实验：`tc filter ... ingress matchall action mirred egress mirror dev zeek0`；
- 只镜像 ingress，避免同一帧被镜像两次；
- `gateway/zeek/realtime.zeek` 输出 JSON conn/dns/http/ssl，并设置
  `Site::local_nets`。

行为检测器 `gateway/policy_detector/detector.py`：

- 滑动窗口统计同一源 IP 的 unique destination ports（默认 10 秒 20 个）；
- 只统计 `S0/REJ/RSTO/RSTR` 等扫描状态；
- 命中阈值后生成 `behavior_anomaly` 结构化事件；
- 通过策略中心创建带 TTL、原因、证据事件 ID 的封禁策略；
- 单条普通 DNS/连接记录不会触发封禁；
- 白名单、去重键、TTL、撤销均由策略中心/执行器执行。

Zeek 停止只会让行为检测失效，不影响 Suricata 内联转发。

---

## 5. 实时事件采集

`backend/realtime/collector.py`：

- tail Suricata `eve.json`、Zeek `conn/dns/ssl/http.log`、Coraza `audit.log`；
- 逐行解析，保留原始记录和 `raw_ref`（文件#行号）；
- 事件 ID 由 `source|file|offset|raw_line` 的 SHA-256 生成，重复消费幂等；
- 写库失败时落到 `spool_dir` 的 JSONL 文件，恢复后重放；
- 采集器是独立进程，不参与转发；PostgreSQL/采集器异常不会让 Suricata 停止；
- 实时事件新增 `collector/ingest_time/ingress_interface/traffic_direction/action/verdict/raw_ref`，
  以及 `suricata_flow_id`、`zeek_uid`、`coraza_transaction_id` 三个原生标识符；
  `flow_id` 仅保留为历史兼容字段；
- Suricata 采集器生产配置 `ingest_flow: true`，把 flow/dns/http/tls 作为普通
  telemetry 入库；fileinfo/stats 仍只保留在原始 EVE 文件。

数据库迁移 `0003_realtime_gateway` 新增策略/执行审计表；`0004_confidence_routing`
新增事件置信度/分流字段和低置信度 `analysis_requests` LLM 队列。

---

## 6. 部署与 systemd

`gateway/systemd/` 提供：

- `phase3-suricata.service`
- `phase3-zeek.service`
- `phase3-event-collector.service`
- `phase3-policy-detector.service`
- `phase3-policy-executor.service`

把仓库部署到 `/opt/llm-powered-firewall`，Python 虚拟环境放到
`/opt/phase3-venv`，环境变量放 `/etc/phase3/gateway.env`，然后：

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now phase3-suricata phase3-zeek
sudo systemctl enable --now phase3-event-collector phase3-policy-executor phase3-policy-detector
```

`suricata.service`（发行版自带）如果也在运行，必须先停用，避免两个 Suricata
争抢接口。

---

## 7. 故障行为

| 故障 | 当前行为 | 说明 |
|---|---|---|
| Suricata 退出 | **fail-closed**，转发中断 | AF_PACKET IPS 是转发点；systemd `Restart=always` 尝试恢复；未实现硬件 bypass/HA |
| Zeek 退出 | 转发继续，行为检测暂停 | 已验证 |
| 事件采集器退出 | 转发继续，事件延迟 | 重启后按 offset/spool 恢复 |
| PostgreSQL 退出 | 转发继续，事件 spool；策略 API 不可用 | 已验证；恢复后补写 |
| 策略执行器退出 | 已生效数据集条目继续；新策略不执行 | 重启后清理过期条目；执行器异常不阻断转发 |
| 管理网故障 | 不影响数据面 | 但会失去远程管理能力，必须带外 |

---

## 8. 隔离实验

```bash
sudo bash gateway/lab/lab.sh up
sudo bash gateway/lab/run-acceptance.sh
sudo bash gateway/lab/lab.sh down
```

`run-acceptance.sh` 会重置**实验数据库** `llm_firewall_phase3`、实验日志和
实验 netns；不会动开发库或宿主机网络。证据写到 `docs/evidence/phase3/`。

### 端口约定

| 组件 | 端口 | 说明 |
|---|---|---|
| Compose backend | `8000` | `docker-compose.yml` 发布到宿主机 |
| Compose frontend | `8080` | 同上 |
| 引擎 HTTP 适配器 | `8090` | suricata / zeek 容器内部 |
| **Lab 控制面 API** | **`8100`** | `LAB_API_PORT`，仅监听 `127.0.0.1` |
| systemd 部署单元 | `8000` | 只在独立 VM/主机部署时使用 |

Lab 的 API **绝不能**用 `8000`。Windows 上 Compose backend 占着 `8000` 并转发进
WSL，Lab 的 `uvicorn` 会以 `EADDRINUSE` 退出，而验收脚本会静默命中 Compose 容器
（现象：白名单封禁返回 `201` 而不是 `409`）。`start-control.sh` 现在会在端口被占
时直接拒绝启动。需要改端口时用环境变量 `LAB_API_PORT`，不要改脚本里的默认值。

---

## 9. 文件索引

```text
gateway/
├── README.md
├── network/              # preflight / 透明桥接 / 回滚
├── suricata/             # AF_PACKET IPS overlay、执行原语、测试规则
├── zeek/                 # 实时 JSON 脚本
├── event_collector/      # 采集器生产配置
├── policy_detector/      # Zeek 行为检测器配置
├── policy_executor/      # Suricata dataset 执行器 + 可选 nftables
├── systemd/              # 生产 unit 模板
└── lab/                  # 隔离 netns 实验、验收脚本、证据生成
```
