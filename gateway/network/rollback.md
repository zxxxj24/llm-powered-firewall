# 网络变更回滚

`setup-transparent.sh` 只改变 WAN/LAN 的 `up`、MTU 和 offload；不添加 IP、
不创建 bridge、不写 NAT。它把变更前状态保存为：

```text
/var/lib/phase3/network-before-<timestamp>.json
```

回滚必须通过**带外管理/BMC/串口/本地键盘**执行，不能依赖正在被修改的网络。

## 快速回滚

1. 停止 Suricata，恢复内核的正常转发/管理路径：

```bash
sudo systemctl stop phase3-suricata
```

2. 如果之前有 IP 地址，重新加回（示例，按实际地址替换）：

```bash
sudo ip addr add 203.0.113.2/24 dev wan0
sudo ip addr add 10.0.0.1/24 dev lan0
sudo ip link set wan0 up
sudo ip link set lan0 up
```

3. 恢复默认路由和转发（如果是路由网关配置）：

```bash
sudo ip route replace default via <原网关> dev wan0
sudo sysctl -w net.ipv4.ip_forward=1
```

4. 如果变更前 LAN/WAN 是 Linux bridge 的成员，按变更前状态重新 enslave：

```bash
sudo ip link set wan0 master br0
sudo ip link set lan0 master br0
```

5. 用 `ip -br addr`、`ip route`、`ping` 和带外控制台确认管理通道恢复。

## 注意

- `setup-transparent.sh` 不会自动删除接口上的 IP；如果接口原本有 IP，它会拒绝
  执行，除非显式 `--force`。使用 `--force` 前必须确认已经保存恢复命令。
- AF_PACKET IPS 是 fail-closed：Suricata 停止后 WAN/LAN 之间没有转发。
  回滚时要先停止 Suricata，再恢复其他转发路径。
- 不要把本文件的 L2 回滚步骤与 nftables NAT 配置混用；L3 模式是另一套部署方案。
