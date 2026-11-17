# 第三步验收证据

这些文件由 `gateway/lab/run-acceptance.sh` 在 **WSL2/Linux 隔离网络命名空间**
中生成，不是生产环境证据：

- 使用 veth `wan0`/`lan0`/`mgmt0`，不是物理双网卡；
- 目标是受控的 Python HTTP/OpenSSL 服务；
- 测试流量是实验室受控请求，不是用户真实采集流量；
- 没有生成/下载/替换任何 PCAP；离线测试仍使用仓库原有 `data/test_samples/`。

| 文件 | 内容 |
|---|---|
| `summary.txt` | 逐项 PASS/FAIL |
| `01-topology.txt` | netns/接口/路由/镜像/管理口 |
| `02-migration.log` | Alembic 0001→0006（当前 head） |
| `03-start.log` | 数据面/控制面启动 |
| `04-afpacket.txt` | AF_PACKET IPS 双接口激活、版本 |
| `05-baseline.txt` | 双向 200、路由、NAT |
| `05-wan0-capture.txt` / `05-lan0-capture.txt` | 双向抓包文本 |
| `06-suricata-actions.txt` | PASS/DROP、EVE 告警、目标端日志 |
| `07-zeek-live.txt` | conn/dns/ssl/http + tc 镜像 |
| `08-events-db.txt` | 实时事件来源/方向/元数据 |
| `09-dynamic-block.txt` | 扫描→策略→dataset→curl 失败 |
| `10-ttl-expiry.txt` | TTL 过期、curl 恢复 |
| `11-api-policy.txt` | 白名单 409、创建/撤销、执行记录 |
| `12-db-outage.txt` | DB 停机 spool、恢复补写 |
| `13-zeek-failure.txt` | Zeek 退出不影响转发 |
| `14-suricata-failure.txt` | Suricata fail-closed / 重启恢复 |
| `15-offline.txt` | 原有 `-r` PCAP 检测 |
| `16-coraza.txt` | Coraza 适配器回归 |
| `17-llm-stub-closure.txt` | 桩研判闭环：事件→队列→stub verdict→approved→dataset→目标端计数 |
| `18-final-status.txt` | 最终策略/事件/进程状态 |

## 复现

```bash
sudo bash gateway/lab/lab.sh up
sudo bash gateway/lab/run-acceptance.sh
sudo bash gateway/lab/lab.sh down
```

脚本会重置实验数据库 `llm_firewall_phase3`、实验日志和实验 netns，不会动开发库
或宿主机物理网卡。运行前请确认当前没有其他实验进程占用 `wan0`/`lan0`。

Lab 控制面监听 `127.0.0.1:8100`（`LAB_API_PORT`），不要用 `8000`——那是 Compose
backend 的端口，详见 `gateway/README.md` 的端口约定。
