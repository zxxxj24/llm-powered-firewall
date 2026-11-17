# 第一阶段报告 3：Zeek 离线协议与行为分析

**日期**：2026-11-16
**引擎**：Compose 中的 **Zeek 6.0.4**
**脚本**：`configs/zeek/json.zeek`
**输入**：`phase2_mixed.pcap`、`phase2_tls.pcap`
**原始日志**：[zeek/mixed](../../evidence/phase1/zeek/mixed)、[zeek/tls](../../evidence/phase1/zeek/tls)
**汇总**：[zeek_report.json](../../evidence/phase1/zeek_report.json)

---

## 1. 执行方式

通过现有 Compose Zeek 服务运行离线 PCAP：

| 输入 | 任务 ID | 版本 | 状态 | 解析事件 | 告警 |
|---|---|---|---:|---:|---:|
| `phase2_mixed.pcap` | `f4f6cea4-55a3-48f7-aebc-ca56ca9f67b3` | 6.0.4 | succeeded | 670 | 0 |
| `phase2_tls.pcap` | `0db0b526-ad3e-4196-a38b-41f52bcfa464` | 6.0.4 | succeeded | 2 | 0 |

Zeek 是协议/行为分析引擎，**不返回数据包 verdict**；`alert_count=0` 是预期，不能把 Zeek 日志数量当作攻击数量。

---

## 2. `phase2_mixed.pcap`

| 项目 | 结果 |
|---|---|
| conn.log 记录 | **410** |
| 唯一 UID | **410**（无重复 UID） |
| dns.log 记录 | **60** |
| http.log 记录 | **200** |
| ssl.log | 不存在（该 PCAP 无 TLS） |
| 连接协议 | 全部 TCP |
| 服务识别 | http 200、dns 60、null 150 |
| 连接状态 | SF 260、REJ 148、RSTO 2 |
| 方向标记 | `local_orig=true` 410、`local_resp=true` 410 |

### 2.1 连接记录

conn.log 可正确提取：

- `uid`、`ts`、`id.orig_h`、`id.orig_p`、`id.resp_h`、`id.resp_p`；
- `proto`、`service`、`duration`、`orig_bytes`、`resp_bytes`；
- `conn_state`、`local_orig`、`local_resp`、`history`、包数/字节数。

示例：

```json
{"uid":"CKZTS11qcfZdNI61Mf","id.orig_h":"10.20.30.10","id.orig_p":51369,
 "id.resp_h":"203.0.113.80","id.resp_p":80,"proto":"tcp","service":"http",
 "duration":0.0367,"orig_bytes":374,"resp_bytes":282,"conn_state":"SF"}
```

### 2.2 DNS 记录

- 60 条 DNS 事务；
- 30 条 NOERROR、30 条 NXDOMAIN；
- qtype：A 39、AAAA 1、TXT 20；
- 可提取 query、qtype、rcode、answers、TTL；
- 30 条 NXDOMAIN 与 DGA 标签对应，20 条 TXT 与 DNS 隧道标签对应。

示例：

```json
{"query":"shop.example.com","qtype_name":"A","rcode_name":"NOERROR",
 "answers":["203.0.113.80"]}
```

### 2.3 HTTP 记录

- 200 条请求；
- 方法：GET 121、POST 75、HEAD 4；
- Host：`shop.example.com` 156、`cdn-sync.example.net` 25、`api.example.com` 10、`static.example.com` 8、`admin.example.com` 1；
- 状态码分布：200 120、201 13、302 6、304 3、401 28、403 13、404 12、429 2、500 3；
- 可提取 method、host、uri、status_code、user_agent、请求/响应体长度。

示例：

```json
{"method":"GET","host":"shop.example.com","uri":"/healthz","status_code":200}
```

> 200 条 HTTP 日志既包含正常请求，也包含恶意请求；**200 是协议事务数，不是攻击数**。

### 2.4 行为观察

- conn.log 中存在一个明显的扫描源：
  - `198.51.100.23`；
  - 对 **150 个不同目的端口**发起 `S0/REJ` 连接；
  - 对应合成数据的 SYN 扫描场景。
- HTTP 日志中可观察到 SQLi/XSS 特征 URI（例如 `UNION SELECT`、`<script>`、`onerror`），但 Zeek 本身只记录，不判定攻击。
- DNS 日志包含 DGA/NXDOMAIN 与长 TXT 查询，可作为后续行为检测输入；当前阈值策略未在本数据上单独生成 DNS 封禁策略。

---

## 3. `phase2_tls.pcap`

| 项目 | 结果 |
|---|---|
| conn.log | 1 |
| ssl.log | 1 |
| SNI | `phase2.example` |
| 版本 | TLSv13 |
| cipher | `TLS_AES_256_GCM_SHA384` |
| curve | x25519 |
| `established` | **false**（握手未完成） |
| 应用数据 | 无 |
| HTTP/DNS | 0 |

原始记录：

```json
{"id.orig_h":"10.20.30.40","id.orig_p":40123,
 "id.resp_h":"203.0.113.50","id.resp_p":443,
 "version":"TLSv13","cipher":"TLS_AES_256_GCM_SHA384",
 "server_name":"phase2.example","established":false}
```

结论：Zeek 能提取 TLS 握手元数据和 SNI，但**不能看到加密后的 HTTP 请求体**；本阶段没有 TLS 解密能力。

---

## 4. 事件适配器结果

使用现有 `backend/detection/adapters.py::parse_zeek`：

| 输入 | 事件 | conn | dns | http | ssl | 解析错误 |
|---|---:|---:|---:|---:|---:|---:|
| mixed | 670 | 410 | 60 | 200 | 0 | 0 |
| tls | 2 | 1 | 0 | 0 | 1 | 0 |

事件类型映射：

- conn → `network_connection`；
- dns → `dns_query`；
- http → `http_request`；
- ssl → `tls_session`；
- 所有事件的 `source=zeek`，`collector` 在离线路径为 `offline`；
- 原始记录保存在 `raw_data.record`，可追溯 UID/五元组/时间。

Zeek 事件在本阶段全部为 `label=unknown`，因为 Zeek 日志本身不带攻击标签；攻击判定必须依赖规则/策略/人工标注，不能把 `conn.log` 数量当成攻击数量。

---

## 5. 局限与缺口

1. 只有 1 个 TLS 会话，且握手未完成；不能验证完整 TLS 会话或加密内容检测。
2. 没有 HTTPS 解密；只能做 SNI/证书/连接元数据。
3. 路径穿越、命令注入没有独立标签场景；不能从 Zeek 日志单独验证这两类行为。
4. 暴力破解有 30 条标签，HTTP 状态中有 401/429/302，但当前没有专门的 Zeek 暴力破解脚本/策略验证。
5. DNS DGA/隧道有日志，但当前策略检测阈值没有在该数据上生成独立封禁策略。
6. Zeek 日志数量（410/60/200）不是攻击数量，报告不据此计算准确率。

---

## 6. 结论

- Zeek 离线协议解析正常：conn/dns/http/ssl 字段、UID、五元组、时间、字节数均可提取；
- 事件适配器可将 670 + 2 条日志映射为统一事件；
- 扫描行为可从 conn.log 识别；
- TLS 只能做元数据；
- 没有足够数据验证路径穿越/命令注入/完整 TLS/HTTPS 内容检测。
