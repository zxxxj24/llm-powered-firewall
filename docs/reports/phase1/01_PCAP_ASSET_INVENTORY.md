# 第一阶段报告 1：现有 PCAP 数据资产盘点

**日期**：2026-11-16
**范围**：仓库内现有 PCAP 的只读盘点；未生成、下载、转换、替换或删除任何 PCAP。
**证据**：[pcap_inventory.json](../../evidence/phase1/pcap_inventory.json)

---

## 1. 文件清单

仓库内共有 3 个 PCAP 路径，但只有 **2 个唯一文件**：

| 路径 | 大小（字节） | SHA256 | 数据包 | 时间范围（Asia/Shanghai） | 说明 |
|---|---:|---|---:|---|---|
| `data/test_samples/phase2_mixed.pcap` | 616,694 | `2f1e3b47d3fe42ff7b5a656fb404730a78eba17e409abbea2201a1f0e2ccd856` | 2,798 | 2026-11-15 09:00:02.245 – 10:12:00.212 | 合成 HTTP/DNS/扫描主样本 |
| `data/test_samples/phase2_tls.pcap` | 2,272 | `ba9fa48f5f783cc8ad810764ed97232a6948ad0120e91dd61733613fe30ed734` | 6 | 2026-11-15 17:52:04.873 – 17:52:04.878 | 合成 TLS 握手片段 |
| `.staging_dataset/pcap/http_mixed_200.pcap` | 616,694 | `2f1e3b47d3fe42ff7b5a656fb404730a78eba17e409abbea2201a1f0e2ccd856` | 2,798 | 同 `phase2_mixed.pcap` | 同一文件的副本，不是独立场景 |

**去重后的实际数据量**：

- 2 个唯一 PCAP；
- **2,804 个唯一数据包**（2,798 + 6）；
- 唯一文件总大小 **618,966 字节**；
- 如果把副本也算入存储，共 5,602 个数据包、1,235,660 字节；**报告中不把副本重复计入场景数**。

外部目录 `D:\Code_WorkSpace\llm-powered-firewall_data\pcap\http_mixed_200.pcap` 也存在，大小和 SHA256 与 `phase2_mixed.pcap` 相同；它是外部副本，不计入仓库内独立文件，也未修改。

---

## 2. 逐文件详情

### 2.1 `phase2_mixed.pcap`

| 项目 | 结果 |
|---|---|
| 文件大小 | 616,694 字节 |
| SHA256 | `2f1e3b47d3fe42ff7b5a656fb404730a78eba17e409abbea2201a1f0e2ccd856` |
| 数据包 | 2,798 |
| 时间范围 | 2026-11-15 09:00:02.245 – 10:12:00.212（+08:00） |
| 链路/网络 | IPv4 2,798 |
| 传输层 | TCP 2,678；UDP 120；DNS 120 |
| TCP 流 | 700 个单向流 / **350 个双向会话** |
| UDP 流 | 120 个单向流 |
| HTTP | **200 个请求 / 200 个响应**；GET 121、POST 75、HEAD 4 |
| HTTP Host | `shop.example.com` 156、`cdn-sync.example.net` 25、`api.example.com` 10、`static.example.com` 8、`admin.example.com` 1 |
| DNS | 60 个查询 / 60 个响应 |
| TLS | 0（无 TLS 记录） |
| 精确重复数据包 | 0 |
| 读取错误/截断 | 0 |

**标签覆盖**（来自 `.staging_dataset`，是合成数据标签，不是真实用户流量）：

| 层级 | 场景 | 数量 | 标签/攻击类型 |
|---|---|---:|---|
| HTTP | benign | 80 | 正常 |
| HTTP | port_scan | 20 | 扫描（另有 150 个 SYN 扫描流） |
| HTTP | brute_force | 30 | 弱口令/撞库 |
| HTTP | sql_injection | 25 | SQL 注入 |
| HTTP | xss | 20 | XSS |
| HTTP | abnormal_outbound | 25 | C2/外传 |
| DNS | benign_dns | 5 | 正常 |
| DNS | dns_dga | 30 | C2 |
| DNS | dns_tunneling | 20 | 外传 |
| DNS | c2_resolution | 5 | C2 |

攻击证据示例：

- SQLi：`HTTP-0109`，`/product?id=1%20UNION%20SELECT%20load_file(%27/etc/passwd%27)--`；
- XSS：`/profile?name=<img src=x onerror=alert(1)>`；
- 扫描：`198.51.100.23` 对 150 个目的端口发起 SYN 探测，并有 `/admin`、`/.env` 等 Web 路径探测；
- DNS：`2v3ssxweasxwpummdl.xyz`（DGA/NXDOMAIN）、长随机标签 TXT（隧道）；
- C2：`cdn-sync.example.net` 周期心跳。

### 2.2 `phase2_tls.pcap`

| 项目 | 结果 |
|---|---|
| 文件大小 | 2,272 字节 |
| SHA256 | `ba9fa48f5f783cc8ad810764ed97232a6948ad0120e91dd61733613fe30ed734` |
| 数据包 | 6 |
| 时间范围 | 2026-11-15 17:52:04.873 – 17:52:04.878（+08:00，仅约 5 ms） |
| 网络/传输 | IPv4 6；TCP 6 |
| TCP 会话 | **1 个双向会话** |
| TLS | ClientHello 1、ServerHello 1；TLS 1.3；SNI `phase2.example`；cipher `TLS_AES_256_GCM_SHA384` |
| HTTP/DNS | 0 / 0 |
| 应用数据 | 无；Zeek 记录 `established:false`，握手未完成 |
| 精确重复数据包 | 0 |
| 标签 | 无标签；不能据此判定任何攻击 |

### 2.3 `.staging_dataset/pcap/http_mixed_200.pcap`

与 `phase2_mixed.pcap` 字节级相同（同 SHA256、同大小、同时间范围、同 2,798 包）。它是**副本**，不能把其 200 个 HTTP 事务再次计入独立场景。

---

## 3. 与建议覆盖目标的对比

| 建议类别 | 现有数据 | 结论 |
|---|---|---|
| 正常 TCP 通信 ≥5 会话 | 80 个正常 HTTP 会话（另有正常 DNS） | **满足** |
| 正常 HTTP ≥5 会话 | 80 | **满足** |
| DNS 正常 ≥5 会话 | 5 个 `benign_dns` 标签 | **刚好满足** |
| TLS ≥5 会话 | 1 个短握手会话 | **不足** |
| 端口扫描 ≥3 场景 | 20 个 HTTP 扫描 + 150 个 SYN 流；主要来自一个扫描源 | **数量满足，但独立场景有限** |
| SQL 注入 ≥3 场景 | 25 个标签 | **满足** |
| XSS ≥3 场景 | 20 个标签 | **满足** |
| 路径穿越 ≥3 场景 | **0 个独立标签场景**；只有 1 个 SQLi URI 含 `/etc/passwd` | **不足** |
| 命令注入 ≥3 场景 | **0 个标签场景** | **不足** |
| 数据包总量 1,000–5,000 | 2,804 个唯一包 | **满足** |

结论：**SQLi、XSS、扫描、正常 HTTP/DNS 覆盖充足；TLS 只有 1 个会话，路径穿越和命令注入没有独立场景，不能声称已覆盖。**

---

## 4. 完整性检查

| 检查项 | 结果 |
|---|---|
| PCAP 可正常读取 | 2 个唯一文件均可被 scapy 完整读取；解析错误 0 |
| 损坏/截断 | 未发现；文件包数分别为 2,798 / 6 |
| 重复文件 | `phase2_mixed` 与 staging 副本同 SHA256；不是独立数据 |
| 文件内精确重复包 | 两个文件均为 0 个重复包哈希 |
| 单向/缺少完整会话 | 主样本 350 个双向 TCP 会话；TLS 样本 1 个双向会话，但握手未完成 |
| HTTP 可解析 | 200 请求 / 200 响应；方法与 Host 可提取 |
| TLS 只能提取元数据 | 是；只有 ClientHello/ServerHello/SNI，没有应用数据 |
| 包数/会话数统计 | 包数由 PcapReader 统计；TCP 会话按双向端点去重；DNS 按 UDP 5 元组统计 |

---

## 5. 数据来源与可信度

| 文件 | 来源 | 可信度 |
|---|---|---|
| `phase2_mixed.pcap` | `.staging_dataset` 合成数据集；有生成器、manifest、labels、Suricata/Zeek 预期输出 | **合成数据，来源和生成过程可追溯；不是真实网络采集** |
| `phase2_tls.pcap` | 无独立生成记录，只有前序阶段说明 | **来源未知/人工 TLS 夹具；不能描述为真实采集** |
| staging 副本 | 与主样本同 SHA256 | 同一合成文件的副本 |

**不得把上述数据描述为真实用户流量或真实攻击采集。** 所有攻击均为受控合成场景；没有从互联网下载 PCAP，也没有生成新 PCAP。

---

## 6. 数据缺口

1. TLS 只有 1 个会话，达不到 5 个独立 TLS 会话目标；没有 TLS 应用数据。
2. 路径穿越没有独立标签场景（只有 SQLi URI 中出现 `/etc/passwd`）。
3. 命令注入没有标签场景；现有 Suricata 规则 9000109/9000110 也未被该数据命中。
4. 没有真实网络流量、真实用户、真实攻击成功样本。
5. 150 个 SYN 流主要是一个扫描活动的多端口探测，不能当作 150 个独立攻击场景。
6. 没有 HTTPS 明文/解密数据；不能用于证明 HTTPS 请求体检测。

这些缺口如实保留，**不自行补数据**。
