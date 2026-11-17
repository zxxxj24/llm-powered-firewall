# 第二阶段样本来源核查（PCAP Provenance）

**核查日期**：2026-11-15
**核查范围**：`data/test_samples/` 下全部文件
**核查方式**：只读检查文件元数据、SHA256、PCAP 头/记录、项目内 manifest/README/生成脚本；
**未重新生成、未下载、未替换、未修改任何样本文件**。

## 1. 结论先行

| 文件 | 大小 | 包数 | 来源类别 | 能否作为真实流量证据 |
|---|---:|---:|---|---|
| `phase2_mixed.pcap` | 616,694 B | 2,798 | **人工构造 / 项目内合成数据集样本** | **否** |
| `phase2_tls.pcap` | 2,272 B | 6 | **人工构造测试夹具；无落盘生成记录，按严格口径标记为“来源未知的测试夹具”** | **否** |

本目录中：

* **真实采集流量：0 个**；
* **公开数据集样本：0 个**；
* **可强证明的人工构造/合成样本：1 个**（`phase2_mixed.pcap`）；
* **人工构造痕迹明显、但无法提供独立生成记录：1 个**（`phase2_tls.pcap`，按严格规则归为“来源未知的测试夹具”）。

> 因此，第二阶段开发报告中 Suricata/Zeek 的告警和事件计数，只能表述为
> **“合成/测试夹具上的引擎运行结果”**，**不能表述为真实网络流量的检测结果**。
> Coraza 部分使用的是本地真实 HTTP 请求（不是抓包流量），也不应表述为真实网络流量采集。

## 2. 文件清单与 PCAP 元数据

PCAP 解析结果（libpcap，little-endian，version 2.4，snaplen 65535，linktype 1/Ethernet）：

| 文件 | 字节数 | SHA256 | 包数 | 首个包时间（CST） | 最后包时间（CST） | 文件创建时间 | 文件修改时间 |
|---|---:|---|---:|---|---|---|---|
| `phase2_mixed.pcap` | 616,694 | `2f1e3b47d3fe42ff7b5a656fb404730a78eba17e409abbea2201a1f0e2ccd856` | 2,798 | 2026-11-15 09:00:02.245694 | 2026-11-15 10:12:00.212769 | 2026-11-15 17:34:01.648820 | 2026-11-15 14:52:13.071382 |
| `phase2_tls.pcap` | 2,272 | `ba9fa48f5f783cc8ad810764ed97232a6948ad0120e91dd61733613fe30ed734` | 6 | 2026-11-15 17:52:04.873526 | 2026-11-15 17:52:04.878526 | 2026-11-15 17:52:04.873526 | 2026-11-15 17:52:04.873526 |

补充：

* 两个文件都是标准 Ethernet PCAP，PCAP 记录完整，无尾部残留（`trailing=0`）；
* 均无 Mark-of-the-Web / Zone.Identifier 数据流；
* 文件所有者均为本机用户 `DESKTOP-GHHCRTL\zxxxj`；
* `phase2_mixed.pcap` 的文件修改时间保留了源文件的 `14:52:13`，创建时间是复制到
  `data/test_samples` 的 `17:34:01`，这与“复制已有文件”一致，而不是重新生成。

### 2.1 为什么 `http_mixed_200.pcap` 有 2,798 个包，而不是 2 个

文件名的 `200` 指 **200 条 HTTP 事务**，不是 200 个或 2 个数据包。实际包数分解：

| 统计项 | 数量 |
|---|---:|
| PCAP 总包数 | **2,798** |
| IPv4 TCP 包 | 2,678 |
| IPv4 UDP 包 | 120 |
| HTTP 请求（载荷以 GET/POST/HEAD 开头） | **200** |
| HTTP 响应（载荷以 HTTP/ 开头） | **200** |
| 仅 SYN 的 TCP 包 | 350 |
| DNS 包（含 53 端口） | 120 |

原因：

* 每条 HTTP 事务需要 TCP 三次握手、请求、ACK、响应、ACK/FIN 等多个包；
* 200 条 HTTP 事务本身就有 200 个请求包 + 200 个响应包；
* 还有 350 个 SYN-only 包（200 个正常连接的 SYN + 150 个扫描 SYN）；
* 还有 60 个 DNS 查询 + 60 个 DNS 响应（共 120 个 UDP 包）；
* 再加上 ACK、FIN、重传等控制包，总计 2,798 个包是合理的。

因此，“文件名 200”与“2 个数据包”不是同一个概念；该文件确实包含 200 条 HTTP 事务，
而不是 2 个包。

## 3. `phase2_mixed.pcap` 的来源证据

### 3.1 与项目内合成数据集源文件完全一致

源文件：

```text
.staging_dataset/pcap/http_mixed_200.pcap
```

| 项目 | 源文件 | `data/test_samples/phase2_mixed.pcap` |
|---|---|---|
| 大小 | 616,694 B | 616,694 B |
| SHA256 | `2f1e3b47d3fe42ff7b5a656fb404730a78eba17e409abbea2201a1f0e2ccd856` | 同左 |
| 文件创建时间 | 2026-11-15 14:50:22 | 2026-11-15 17:34:01（复制时间） |
| 文件修改时间 | 2026-11-15 14:52:13 | 2026-11-15 14:52:13（保留源 mtime） |

SHA256 完全一致，且大小一致，可以确认 `data/test_samples/phase2_mixed.pcap`
是上述源文件的逐字节副本。

### 3.1b 外部数据目录与项目内 staging 的时间关系

同一 SHA256 的文件也存在于外部数据目录：

```text
D:\Code_WorkSpace\llm-powered-firewall_data\pcap\http_mixed_200.pcap
```

| 文件 | 创建时间 | 修改时间 | SHA256 |
|---|---|---|---|
| 外部 `..._data\pcap\http_mixed_200.pcap` | 2026-11-15 14:52:50.018804 | 2026-11-15 14:52:13.071382 | `2f1e3b47...d856` |
| 项目 `.staging_dataset\pcap\http_mixed_200.pcap` | 2026-11-15 14:50:22.386190 | 2026-11-15 14:52:13.071382 | 同左 |
| 项目 `data\test_samples\phase2_mixed.pcap` | 2026-11-15 17:34:01.648820 | 2026-11-15 14:52:13.071382 | 同左 |

时间关系说明：

* 项目内 `.staging_dataset` 的 PCAP 创建于 `14:50:22`，外部 `_data` 的 PCAP 创建于
  `14:52:50`；两者字节相同，外部目录是更晚出现的副本/整理结果；
* 本阶段复制发生在 `17:34:01`，目标只是项目内 `data/test_samples/phase2_mixed.pcap`；
* 本阶段**没有**创建、修改或写入 `D:\Code_WorkSpace\llm-powered-firewall_data`；
* 外部目录在本次第二阶段开始前（本阶段首次操作约 17:30）已经存在；无法从当前文件时间戳
  判断更早的复制操作者，但可以确定不是本阶段写入的。
* 外部目录中最新文件修改时间为 `2026-11-15 16:16:50`（manifest），PCAP 的修改时间仍为
  `2026-11-15 14:52:13`；本阶段 17:30 之后外部目录没有新的文件写入记录。
* 本阶段只对外部 pcap 做了只读哈希/解析核对，没有写入外部目录。

如果以外部 `_data` 目录作为数据集的规范来源，那么项目内的
`.staging_dataset` 和 `data/test_samples/phase2_mixed.pcap` 都是同一合成 PCAP 的副本；
三者不是真实采集流量。

### 3.2 源数据集明确声明为合成流量

`.staging_dataset/README.md` 明确写明：

* 标题：**“LLM-Powered Firewall 合成流量数据集”**；
* “数据是协议正确的**合成流量**”；
* 所有公网 IP 使用 RFC 5737 文档地址，域名使用 `.example` 保留域名；
* 包含 200 条 HTTP 事务、60 条 DNS、150 个 SYN 扫描流；
* `generator/generate_dataset.py` 是可复现的 **scapy** 生成脚本；
* `manifest.json` 的 `dataset` 字段为
  `"llm-powered-firewall synthetic HTTP traffic fixture"`；
* manifest 的 `generated_at` 为 `2026-11-15T14:52:13.109+08:00`；
* manifest 中该 PCAP 的 SHA256 为
  `2f1e3b47d3fe42ff7b5a656fb404730a78eba17e409abbea2201a1f0e2ccd856`，与两份文件一致；
* README 的 `generator/generate_dataset.py --out .` 是生成命令，固定随机种子 `20261115`。

嵌入时间范围与 manifest 的 `time_range` 一致：

* manifest：`2026-11-15T09:00:02.245+08:00` 至 `2026-11-15T10:12:00.212+08:00`；
* PCAP 实际首/末包：`09:00:02.245694` 至 `10:12:00.212769`（CST）。

### 3.3 结论

`phase2_mixed.pcap` 是**项目内合成流量数据集样本**，不是真实采集流量，也不是公开数据集样本。
其来源证据等级：**强**（源文件 + SHA256 + manifest + 生成脚本 + 嵌入时间一致）。

## 4. `phase2_tls.pcap` 的来源证据

### 4.1 可确认的事实

* 文件创建时间：`2026-11-15 17:52:04.873526`；
* PCAP 内首个包时间：`2026-11-15 17:52:04.873526`，最后包时间：`17:52:04.878526`；
* 共 6 个包，包含 TCP SYN/SYN-ACK/ACK、TLS ClientHello、ServerHello 和 FIN；
* 源/目的地址为 `10.20.30.40:40123` → `203.0.113.50:443`，属于 RFC 1918 / RFC 5737
  测试地址；
* 文中 SNI 为 `phase2.example`，是保留测试域名；
* 项目内除文档/测试引用外，没有保存 `phase2_tls` 的生成脚本、manifest、标签或生成日志。

### 4.2 生成方式（会话记录）

该文件是在本次第二阶段会话中人工构造的：

1. 用 Python `ssl.MemoryBIO` 生成真实格式的 TLS ClientHello / ServerHello 字节；
2. 用 Python 标准库手工封装 Ethernet/IP/TCP 头和校验和；
3. 写入 6 个 PCAP 记录。

这些操作**没有落盘为可复现脚本**；文件本身也没有外部下载标记或公开数据集 manifest。
因此，虽然可以从时间、内容与会话记录判断它是人工构造，但**无法提供独立、可复现的生成记录**。

### 4.3 结论与验收标签

* 性质：**人工构造的 TLS 测试夹具**；
* 不能作为真实采集流量或公开数据集样本；
* 按用户要求“如果无法证明来源，必须标记为来源未知的测试夹具”，本文件在严格验收口径下标记为：

> **来源未知的测试夹具（人工构造痕迹明显；无落盘生成脚本/manifest）**

它不是生产流量，也不能用于证明“真实 HTTPS 流量检测”。

## 5. 对第二阶段检测结论的影响

| 检测结果 | 使用的输入 | 正确表述 |
|---|---|---|
| Suricata 14 条 alert | `phase2_mixed.pcap` 合成流量 | 合成 PCAP 上的 Suricata 规则运行结果 |
| Zeek 670 条行为事件 | `phase2_mixed.pcap` 合成流量 | 合成 PCAP 上的 Zeek 解析结果 |
| Zeek TLS 2 条 | `phase2_tls.pcap` 人工构造夹具 | 人工 TLS 握手夹具上的 Zeek 解析结果 |
| Coraza SQLi/XSS/命令注入/路径遍历 | 本地真实 HTTP 请求 | Coraza/CRS 对本地 HTTP 请求的检测结果，不是抓包流量 |

因此，第二阶段报告中所有 `phase2_mixed` / `phase2_tls` 相关数字都应加上
**“合成/测试夹具”**限定；不能改写成“真实网络流量检测结果”。

## 6. 与外部答案键的补充对照（非手工标注）

外部规范数据目录中包含答案键：

```text
D:\Code_WorkSpace\llm-powered-firewall_data\labels\http_labels.jsonl        # 200 条
D:\Code_WorkSpace\llm-powered-firewall_data\labels\dns_labels.jsonl         # 60 条
D:\Code_WorkSpace\llm-powered-firewall_data\coraza\expected_labels.jsonl    # 175 条
```

这些是**合成数据集的标签**，不是人工标注。以下对照均使用已有原始输出，
**未重新运行引擎，未修改外部数据**。

### 6.1 Suricata 对照

现有 `data/raw/suricata/9ae2ab21-.../eve.json` 的 14 条 alert 与 200 条 HTTP 标签
按五元组对照：

| 指标 | 结果 |
|---|---:|
| Suricata alert 总数 | 14 |
| 可匹配到 HTTP 标签的 alert | 12 |
| 覆盖的唯一 HTTP 事务 | 11 |
| benign 标签被警报告警 | 0 / 80 |
| SQLi 事务覆盖 | 6 / 25 |
| XSS 事务覆盖 | 5 / 20 |
| brute_force 事务覆盖 | 0 / 30 |
| port_scan HTTP 事务覆盖 | 0 / 20 |
| abnormal_outbound/C2 事务覆盖 | 0 / 25 |
| 未匹配 HTTP 标签的 alert | 2（SYN 扫描，非 HTTP 事务） |

解释：

* 这是**合成标签覆盖率对照**，不是人工标注，也不是 precision/recall 基准；
* 当前 local.rules 只覆盖 scan/SQLi/XSS/LFI/RCE 等少数规则，没有 brute-force、
  C2 心跳、DNS 隧道规则，因此后几类为 0 是预期结果，不代表引擎无法检测；
* 11/120 的“全部恶意 HTTP 事务覆盖率”不能当作检测准确率；针对已写规则的
  SQLi+XSS 子集，覆盖为 11/45；
* 0/80 benign 命中只能说明该合成样本上未观察到这些规则的 benign 五元组误报，
  不能证明真实流量上的误报率；
* 2 条未匹配 alert 是 SYN 扫描（端口 3389/730），源数据集没有对应的 HTTP 标签，
  不应误算成 HTTP 误报。

### 6.2 Zeek 解析对照

| 项目 | 现有 Zeek 输出 | 外部标签 |
|---|---:|---:|
| conn.log | 410 | 数据集无逐连接答案键 |
| dns.log | 60 | 60 |
| http.log | 200 | 200 |

按五元组匹配结果：

* **200/200 HTTP 事务**全部匹配；
* **60/60 DNS 事务**全部匹配；
* HTTP 字段有 34 处 URI 表示差异（标签是 percent-encoded，Zeek 输出为解码后的 URI）；
  用 `unquote_plus` 归一后语义一致；
* DNS 的 qtype/rcode 是 Zeek 数值枚举（如 A=1、NOERROR=0）与答案键字符串表示差异，
  不是缺失或错误。

因此，Zeek 对这份合成 PCAP 的协议字段解析与答案键一致；这不代表 Zeek 具备
攻击判定能力（其事件仍统一标为 unknown）。

### 6.3 Coraza 对照的范围限制

外部答案键包含 **175 条入站 HTTP 请求**：80 条 benign，95 条 malicious
（30 brute_force、25 SQLi、20 XSS、20 port_scan），不含 25 条外联、SYN 扫描和 DNS。

本阶段实际 Coraza 验收只做了 **8 个手工设计用例**（正常 GET、SQLi、XSS、命令注入、
路径遍历、告警-only、POST JSON、POST 表单 SQLi），**8/175**。这 8 个用例的预期结果都
符合，但：

* 没有回放全部 175 条 Coraza 请求；
* 因此不能给出 Coraza 在答案键上的完整 precision/recall；
* 也不能把 8/8 说成“Coraza 对 175 条请求全部正确”。

**总结：**
真实引擎验收证据对“引擎能运行、原始日志能落盘、规则能触发、解析链路能闭环”
是强证据；Zeek 解析与答案键高度一致；Suricata 规则覆盖有限且偏科；Coraza 只有
8/175 的定向用例证据。对“完整检测准确率/误报率”，没有手工 ground truth，证据不足。
本次没有进行 PCAP 逐包人工标记，也没有对 Suricata/Zeek 结果做人工复核后的
precision/recall 计算。

## 7. 核查命令摘要

本次实际使用（只读）：

```powershell
Get-ChildItem data\test_samples -File |
  ForEach-Object { Get-FileHash -Algorithm SHA256 -LiteralPath $_.FullName }

Get-Item data\test_samples\phase2_mixed.pcap, data\test_samples\phase2_tls.pcap |
  Select-Object Name, Length, CreationTime, LastWriteTime

Get-FileHash .staging_dataset\pcap\http_mixed_200.pcap, data\test_samples\phase2_mixed.pcap

# 只读 Python：解析 libpcap 全局头和记录，统计包数/时间/长度，不写回文件
```

未执行：

* 任何 PCAP 重新生成/转换；
* 任何数据下载；
* 任何样本替换、覆盖、删除；
* 任何对 `.staging_dataset` 的修改。
