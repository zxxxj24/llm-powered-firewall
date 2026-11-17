# 第一阶段报告 5：Coraza 独立 HTTP 防护测试

**日期**：2026-11-16
**服务**：Compose 中现有的 `coraza`（Coraza 4.25.2 + CRS 4.25.2 + Caddy）→ `echo` 测试上游。
**方式**：通过现有后端检测任务 API 发送真实明文 HTTP 请求；未重建测试链路，未修改 CRS 规则。
**汇总**：[coraza_http.json](../../evidence/phase1/coraza_http.json)、
[coraza_http.tsv](../../evidence/phase1/coraza_http.tsv)、
[coraza_target_check.json](../../evidence/phase1/coraza_target_check.json)、
[coraza_echo_access.log](../../evidence/phase1/coraza_echo_access.log)

---

## 1. 测试范围

| 类别 | 请求数 | 说明 |
|---|---:|---|
| 正常 HTTP | 5 | `/`、`/health`、`/products`、`POST /api/login`、静态资源 |
| SQL 注入 | 3 | 布尔、UNION SELECT、DROP TABLE |
| XSS | 3 | `<script>`、`<img onerror>`、`<svg/onload>` |
| 命令注入 | 3 | `;cat`、`|whoami`、`$(id)` |
| 路径穿越 | 3 | 反斜杠编码、`%2e%2e`、`..%2f` |
| **合计** | **17** | 全部为明文 HTTP |

**不在本测试范围**：

- HTTPS/TLS 终止；
- 加密请求体检测；
- Nginx + Coraza + 真实业务上游的生产 Web 链路；
- 完整安全网关转发链。

---

## 2. 结果总览

```text
17 requests
17 PASS
0 FAIL
normal 5/5 -> HTTP 200 allowed
malicious 12/12 -> HTTP 403 blocked
echo 目标端：5 个正常请求可见，0 个被拦截请求可见
```

| 类别 | 请求 | HTTP 结果 | Coraza outcome | 目标端可见 |
|---|---:|---|---|---|
| 正常 | 5 | 200 | allowed | 5/5 |
| SQL 注入 | 3 | 403 | blocked | 0/3 |
| XSS | 3 | 403 | blocked | 0/3 |
| 命令注入 | 3 | 403 | blocked | 0/3 |
| 路径穿越 | 3 | 403 | blocked | 0/3 |

`coraza_target_check.json` 对每个请求做了逐项核对：**17/17 target check PASS**。

---

## 3. 逐类结果

### 3.1 正常请求

| 请求 | 状态 | 结果 |
|---|---:|---|
| `GET /?phase1_case=normal-root` | 200 | 到达 echo |
| `GET /health?...` | 200 | 到达 echo |
| `GET /products?page=1...` | 200 | 到达 echo |
| `POST /api/login` JSON | 200 | 到达 echo |
| `GET /static/app.js` | 200 | 到达 echo |

正常请求没有误拦截。

### 3.2 SQL 注入

| 载荷 | 状态 | 命中规则（示例） |
|---|---:|---|
| `id=1 AND 1=1` | 403 | 942100, 949110 |
| `id=1 UNION SELECT username,password FROM users` | 403 | 942100, 942190, 942270, 942360, 949110 |
| `id=1'; DROP TABLE users;--` | 403 | 942100, 942350, 942360, 942540, 949110 |

### 3.3 XSS

| 载荷 | 状态 | 命中规则（示例） |
|---|---:|---|
| `<script>alert(1)</script>` | 403 | 941100, 941110, 941160, 941390, 949110 |
| `<img src=x onerror=alert(1)>` | 403 | 941100, 941120, 941160, 941390, 949110 |
| `<svg/onload=alert(1)>` | 403 | 941100, 941120, 941160, 941390, 949110 |

### 3.4 命令注入

| 载荷 | 状态 | 命中规则（示例） |
|---|---:|---|
| `;cat /etc/passwd` | 403 | 930120, 932160, 949110 |
| `|whoami` | 403 | 932235, 932260, 932340, 932380, 949110 |
| `$(id)` | 403 | 932130, 949110 |

### 3.5 路径穿越

| 载荷 | 状态 | 命中规则 |
|---|---:|---|
| `/..%5c..%5cetc%5cpasswd` | 403 | 930100, 930110, 949110 |
| `/%2e%2e/%2e%2e/etc/passwd` | 403 | 930100, 930110, 949110 |
| `/..%2f..%2fetc%2fpasswd` | 403 | 930100, 930110, 949110 |

---

## 4. 审计与目标端证据

- Coraza 审计日志记录了每个事务的 `outcome=blocked`、规则 ID 和请求信息；
- 后端任务 API 返回 `http_status=403`，生成统一事件；
- `echo` 容器访问日志中：
  - 5 个正常请求的 `phase1_case` 标记全部出现；
  - 12 个恶意请求的标记全部未出现；
  - 说明恶意请求在到达上游前被 Coraza 拦截。

原始访问日志：
[coraza_echo_access.log](../../evidence/phase1/coraza_echo_access.log)

**注意**：该访问日志是 `echo` 测试容器的日志，不是生产业务后端；它只能证明当前测试链路的行为。

---

## 5. 规则命中统计

12 个被拦截请求全部命中 CRS，常见规则：

| 规则 | 命中次数 | 说明 |
|---|---:|---|
| 949110 | 12 | 入站异常阈值 |
| 942100 | 3 | SQLi 检测 |
| 941100 | 3 | XSS 检测 |
| 941160 | 3 | XSS/HTML 注入 |
| 941390 | 3 | XSS |
| 930100/930110 | 3/3 | 路径穿越 |
| 942360 | 2 | SQLi |
| 941120 | 2 | XSS |
| 其他 94xxx/93xxx/932xxx | 各 1 | 具体载荷规则 |

规则命中明细见 [coraza_http.tsv](../../evidence/phase1/coraza_http.tsv)。

---

## 6. 结论与边界

**已证明**：

- Coraza 独立测试链路可以放行正常明文 HTTP；
- 可以同步拒绝 SQLi/XSS/命令注入/路径穿越，返回 403；
- 审计日志记录规则；
- 被拦截请求没有到达测试上游。

**不能宣称**：

- 已完成完整安全网关 Web 防护；
- 已接入 Nginx TLS、真实业务上游；
- 已能检测 HTTPS 加密请求体；
- 生产流量下无误报/无绕过。

HTTPS 没有 TLS 终止条件，因此本阶段没有进行 HTTPS 请求体检测；这是明确的未验证项。
