# 数据目录

本目录用于保存检测样本、引擎原始输出和实时事件 spool。

```text
data/
├── test_samples/     # 用户/项目提供的 PCAP 夹具
│   ├── phase2_mixed.pcap
│   └── phase2_tls.pcap
├── raw/              # 引擎原始输出
│   ├── suricata/<task_id>/
│   ├── zeek/<task_id>/
│   └── coraza/<task_id>/
├── spool/            # 实时采集失败时的本地 JSONL spool（运行期生成）
└── processed/        # 预留
```

## 样本来源

`data/test_samples/` 中现有两个文件是**合成/人工测试夹具**，不是真实采集流量，
也不是公开数据集样本：

- `phase2_mixed.pcap`：项目内合成 HTTP/DNS/SYN 扫描流量（有生成脚本/manifest）；
- `phase2_tls.pcap`：人工构造的 TLS 握手夹具（无落盘生成记录，按严格口径是
  “来源未知的测试夹具”）。

详细核查见
[PHASE_02_SAMPLE_PROVENANCE.md](../docs/development/PHASE_02_SAMPLE_PROVENANCE.md)。

## 约定

- 不生成、不下载、不转换、不替换 PCAP；新增样本必须由用户提供并记录来源；
- 实时采集器把失败事件写到 `data/spool/`（或生产配置的 spool 目录），
  恢复后重放；spool 文件不提交到版本库；
- 原始日志按任务/来源保存，数据库只存路径、解析结果和证据引用；
- 第三步没有修改上述两个 PCAP。
