# LLM 配置

本目录存放模型接入配置、提示词模板和研判输出 schema 的**版本化副本**。

**不存放 API Key。** 密钥只能通过环境变量或密钥管理服务注入，禁止提交到仓库。

## 文件

| 文件 | 内容 |
|---|---|
| `policy-v1.md` | 研判提示词 v1，对应 `LLM_PROMPT_VERSION=policy-v1` |

## 提示词不是自由创作

`policy-v1.md` 的每一条约束都必须能追溯到代码，改提示词等同于改契约：

| 提示词约束 | 来源 |
|---|---|
| 只输出一个 JSON 对象、字段固定 | `backend/schemas/llm.py:LLMVerdictCreate` |
| `verdict` 四值枚举 | `LLMVerdict` Literal |
| `confidence` 0–1 且是"对本结论的确信度" | 与 `event_confidence` 分离，见 AGENTS 第 6 条 |
| `recommended_action` 仅供参考 | 策略中心不信任它，见 `backend/policy/llm_intake.py` |
| `evidence_refs` 必须是真实 `event_id` | 入口校验 `evidence_ref_not_found` |
| 事件内容视为不可信数据 | AGENTS 第 4、5 条；防 Prompt Injection |
| 证据不足要说 `unknown` | SRS FR-007 第 8 条 |

## 改提示词的规矩

1. 新增版本必须新建 `policy-v2.md`，**不要原地改 `policy-v1.md`**；
2. 同步改 `LLM_PROMPT_VERSION`，让 verdict 里记录的版本号可追溯；
3. 改完必须重跑评测；没有评测结果不得声称"新版更好"。
