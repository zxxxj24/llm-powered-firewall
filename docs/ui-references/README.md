# Security UI Reference Board

打开 [index.html](index.html) 查看带截图的参考板（22 个条目，可筛选、点击跳转原始页面）。

## 内容结构

- **真实产品界面（10）**：Security Onion Alerts / Hunt / Case、Stamus Networks、OpenCTI、Wazuh、Datadog Cloud Security、SOCRadar、CrowdSec、ntopng
- **商业官网视觉（4）**：Wiz、CrowdStrike Falcon、Recorded Future、RedSeal
- **概念稿 / 灵感（8）**：Live SOC Dashboard、Cybersecurity Dashboard Cards、Cyber Threat Intelligence Platform、Visualizing Private Threat Intelligence、Securox、SOCius、Cybersecurity Threat Dashboard、S·PEN FUI-HUD
- **更多链接（12）**：SentinelOne、Axonius、Microsoft Defender XDR、Elastic Security、Shuffle、TheHive、Arkime、Figma Perimeter / Aegis、Hooli WAF、Cyber UXcellence Awards 等（具体链接见页面）

## 如果只看 4 个

1. [Security Onion](https://securityonionsolutions.com/software/) — Alerts / Hunt / Case，最接近 SOC 日常
2. [Stamus Networks](https://www.stamus-networks.com/platform) — Suricata + Zeek 的 NDR 控制台
3. [OpenCTI](https://filigran.io/solutions/open-cti/) — 威胁情报关系图 + 对象属性
4. [Live SOC Dashboard](https://dribbble.com/shots/27558527-Live-SOC-Dashboard-for-Threat-Detection-Resp) — 概念稿，视觉冲击最强

## 给 LLM 智能防火墙的建议

- 事件中心参考 Security Onion 的顶部聚合 + 紧凑分组表 + 右侧滑出详情。
- 网络侧参考 Stamus 的左导航 + KPI + 事件表，保留 Suricata / Zeek 原生字段与 ID。
- 威胁情报参考 OpenCTI 的关系图 + 对象属性面板。
- 浅色管理端参考 Wiz 的信息架构；现有 teal（`#008284`）可以保留。
- LLM 入口只展示“建议 + 置信度 + 证据 + 待审批”，不要做成一键封禁。

## 说明

图片来自公开官网、Dribbble、Behance 等页面截图，仅作内部设计参考；图片与商标版权归原作者/公司所有。
