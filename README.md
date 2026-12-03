# QVeil (`qveil/1+h3-pq`)

**QVeil**（[https://github.com/yz9999/QVeil](https://github.com/yz9999/QVeil)）是一个基于 **[Go 1.24+](https://go.dev/doc/go1.24) 纯标准库（零第三方依赖）** 构建的生产级无证书后量子 HTTP/3 多路复用代理服务端（`qveil-server`）与配套 SOCKS5 客户端（`qveil-client`），内置**双端四元组零断流动态端口跳跃（Port Hopping）**与一键部署运维脚本 `install.sh`。

## 一键部署（默认启用随机高位端口 + 4000 端口动态跳跃防封锁）

`install.sh` 默认自动分配 `20000~59999` 随机安全主端口与 `4000` 个连续高位跳跃端口段（自动屏蔽 `<1024` 及 `80 / 443 / 8080 / 8443 / 27017 / 51820` 等常见端口），优先通过 `nftables` / `iptables` 内核 `PREROUTING REDIRECT` 零拷贝转发（受限容器自动降级为 Go 原生多套接字池）：

```bash
# 全自动免交互一键安装（自动配置端口跳跃并输出带 hop= 与 hop_int= 的 qveil:// 连接串）
curl -fsSL https://raw.githubusercontent.com/yz9999/QVeil/main/install.sh | sudo bash -s -- -y

# 自定义端口跳跃区间与随机跳变秒数（默认每 15~40 秒双端四元组无损跳变一次）
curl -fsSL https://raw.githubusercontent.com/yz9999/QVeil/main/install.sh | \
  sudo bash -s -- install --hop-range 30000-35000 --hop-int 15-40 -y
```

## 日常端口跳跃与多用户管理（`qveil-ctl`）

```bash
sudo qveil-ctl set-hop random 15-35   # 一键重新随机更换端口跳跃区间与跳变秒数
sudo qveil-ctl change-port            # 一键更换主监听随机高位 UDP 端口
sudo qveil-ctl show-uri               # 查看所有已授权客户端的 qveil:// 链接（含端口跳跃参数）
sudo qveil-ctl add-user laptop        # 新增独立 short_id 用户并通过 SIGHUP 零停机热生效
sudo qveil-ctl del-user laptop        # 吊销用户并零停机热生效
sudo qveil-ctl status                 # 查看 systemd 状态与实时端口迁移统计 (port_hops_total)
sudo qveil-ctl uninstall              # 一键彻底卸载并清理端口跳跃防火墙规则
```

## 客户端连接（自动识别 URI 中的端口跳跃配置）

```bash
./qveil-client -u "qveil://<服务端输出的连接串>" --socks 127.0.0.1:1080
```

完整协议设计与端口跳跃原理请参阅 [SPECIFICATION.md](SPECIFICATION.md)。
