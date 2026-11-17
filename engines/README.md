# 引擎容器与离线 runner

本目录包含第二阶段离线检测用的薄 runner 和固定镜像定义，**不是第三步的
在线数据面**：

- `common/runner.py`：固定参数、无 shell 的 HTTP runner；Suricata/Zeek 仍用
  `-r` 读取 PCAP，保留为离线回归能力；
- `suricata/Dockerfile`：固定 `jasonish/suricata:7.0.11`；
- `zeek/Dockerfile`：固定 `zeek/zeek:6.0.4`；
- `coraza/rules/900-phase2.conf`：告警-only 测试规则；真实 CRS 在固定 Coraza 镜像内；
- `echo/default.conf`：Coraza 测试反代上游。

第三步的在线路径在 `gateway/`：

- `gateway/suricata/suricata-ips.yaml`：AF_PACKET IPS 双接口配对；
- `gateway/zeek/realtime.zeek`：实时 JSON 日志；
- `gateway/event_collector/`、`gateway/policy_detector/`、`gateway/policy_executor/`：
  实时事件与动态阻断。

不要修改本目录来“模拟”在线 IPS；离线 runner 与在线主机进程是两个部署面。
