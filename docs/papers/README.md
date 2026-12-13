# 相关论文清单与下载说明

用于 LLM 智能防火墙项目的 related work、方案论证与实验设计。分两类：**开放获取**（arXiv，可直接下）和**付费墙**（IEEE / Springer 会议论文，正文需订阅）。

## 为什么我（会话内）下不了

- 本会话的出网只到「文本级网页」：`web_fetch` 能取 HTML/文本，不能落二进制 PDF。
- 我实测了三条路，全部卡在同一处：
  - `curl.exe`：schannel `SEC_E_NO_CREDENTIALS`；
  - `Invoke-WebRequest`：`基础连接已经关闭`；
  - Node 走本机 7897 代理 CONNECT 隧道：`www.baidu.com` TLS 握手成功（200），但 `arxiv.org`、`export.arxiv.org`、`openreview.net`、`proceedings.neurips.cc` 全部 `ECONNRESET`。
- 结论：不是脚本的问题，是这个出口把境外学术站点走了直连/被墙。你在浏览器里「打不开」大概率是同一个原因（Clash 规则把 arxiv 走了 DIRECT，或当前节点不通）。

## 先修网络，再跑脚本

```powershell
# 在能自由上外网的终端里测一下，返回 200 才算通
curl.exe -x http://127.0.0.1:7897 -I https://arxiv.org
```

如果这里就 `ECONNRESET`：

1. 打开 Clash，把 `arxiv.org` 的规则从 DIRECT 改成走代理组，或直接切一个能出海的节点，再测一次；
2. 还是不行就换网络（手机热点 / 学校 VPN / 图书馆代理）再跑脚本；
3. 不想折腾网络的话，先看 `abstracts.md`（三篇摘要已抓下来），付费墙那 5 篇走学校图书馆。


## 怎么下

```powershell
pwsh -ExecutionPolicy Bypass -File .\docs\papers\download-papers.ps1
# 代理端口不同
pwsh -ExecutionPolicy Bypass -File .\docs\papers\download-papers.ps1 -Proxy http://127.0.0.1:1080
# 没有代理，直连测试
pwsh -ExecutionPolicy Bypass -File .\docs\papers\download-papers.ps1 -NoProxy
```

脚本会：逐篇试 `arxiv.org/pdf/<id>` → `export.arxiv.org/pdf/<id>`，校验文件头是否 `%PDF-`，失败会删掉半截文件并打印原因。PDF 落到 `docs/papers/pdf/`。

PowerShell 的 TLS 在你机器上如果也被 schannel 卡住，用 Node 版（自带 OpenSSL，仍然走 7897 代理的 CONNECT 隧道）：

```powershell
node .\docs\papers\fetch-papers.cjs
```


## 开放获取（6 篇，脚本可下）

| # | 论文 | 出处 | 对应模块 |
|---|------|------|----------|
| 1 | CORTEX: Collaborative LLM Agents for High-Stakes Alert Triage | arXiv [2510.00311](https://arxiv.org/abs/2510.00311) | 告警研判 / bounded tools / 可审计结论 |
| 2 | Defeating Prompt Injections by Design (CaMeL) | arXiv [2503.18813](https://arxiv.org/abs/2503.18813) | LLM 安全边界（invariant 4：只调工具、不执行） |
| 3 | AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents | NeurIPS 2024 D&B / arXiv [2406.13352](https://arxiv.org/abs/2406.13352) | 注入抵抗评测（替代当前 smoke 测试） |
| 4 | CyberSecEval 2: A Wide-Ranging Cybersecurity Evaluation Suite for LLMs | arXiv [2404.13161](https://arxiv.org/abs/2404.13161) | 评测口径（precision/recall 报告方式） |
| 5 | Large Language Models for Cyber Security: A Systematic Literature Review | arXiv [2405.04760](https://arxiv.org/abs/2405.04760) | 写 related work 的索引 |
| 6 | Large Language Models for Network Intrusion Detection Systems: Foundations, Implementations, and Future Directions | arXiv [2507.04752](https://arxiv.org/abs/2507.04752) | 检测侧综述 |

国内不开代理也能看摘要的三个镜像页（国家预印本平台）：

- CORTEX：https://sinoxiv.napstic.cn/article/25216927
- AgentDojo：https://sinoxiv.napstic.cn/article/4640032
- LLM4Security 综述：https://sinoxiv.napstic.cn/article/4012631

## 付费墙（5 篇，需机构订阅）

这些是 IEEE / Springer 的会议论文，没有找到 arXiv 预印本。**不建议走 sci-hub 之类的渠道**，合规做法：

1. 校园网 / 学校图书馆的 IEEE Xplore、SpringerLink 权限；
2. 图书馆文献传递（一般 1–2 个工作日）；
3. 给通讯作者发邮件要 preprint（学生团队通常会答应）；
4. 作者主页 / ResearchGate 上的 accepted manuscript。

| # | 论文 | 出处 | 对应模块 |
|---|------|------|----------|
| 7 | PACE: Policy Adaptation for Cybersecurity Events Through Formal Verification of LLM-Generated Firewall Policies | IEEE [11401967](https://ieeexplore.ieee.org/document/11401967) | policy centre 的 `validate → approve` 学术依据 |
| 8 | Neural Synthesis of Perimeter Defense Policies: Fine-Tuning Language Models for Automated Intrusion Countermeasure Generation | IEEE [11620116](https://ieeexplore.ieee.org/document/11620116) | 对照路线：模型直接产可执行策略的风险 |
| 9 | FireAI: A Framework for Dynamic Firewall Policy Generation using Generative AI | IEEE [11399441](https://ieeexplore.ieee.org/document/11399441) | 动态策略生成工程对比（TTL/回滚） |
| 10 | Leveraging Large Language Models for Autonomous Cyber Defense: Insights from CAGE-2 Simulations | IEEE [10991969](https://ieeexplore.ieee.org/document/10991969) | 闭环评测指标（拦截率、误杀、恢复时间） |
| 11 | Let the Alerts Speak: LLM-Based IDS Alert Interpretation for SOC Triage | ARES 2026 Workshops，[Springer](https://dl.acm.org/doi/10.1007/978-3-032-35579-9_19) | IDS 告警字段怎么喂给模型 |

## 下载后

把 PDF 丢进 `docs/papers/pdf/` 后告诉我，我可以做三件事：

1. 逐篇抽 3–5 条「能直接用到我们代码/文档里的点」，写进 `docs/reports/`；
2. 生成 related work 章节草稿（按 detection / triage / policy / safety / eval 五段）；
3. 把 PACE 的验证思路映射到 `validate_policy` / `approve_policy`，看我们要不要补形式化约束。
