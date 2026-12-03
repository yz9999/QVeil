# QVeil（纯 Go 版）：无证书后量子 HTTP/3 隐蔽代理与动态端口跳跃指南

**项目仓库**：[https://github.com/yz9999/QVeil](https://github.com/yz9999/QVeil)

**QVeil**（协议代号 `qveil/1+h3-pq`）是基于 **[Go 1.24+](https://go.dev/doc/go1.24) 纯标准库（零第三方依赖）** 构建的生产级代理协议服务端与客户端工程，已全面支持**防运营商 QoS 限速与长连接阻断的双端四元组零断流端口跳跃（Port Hopping）**。项目原生调用标准库 [crypto/mlkem](https://pkg.go.dev/crypto/mlkem)（[NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) `ML-KEM-768`）与 `X25519` 混合密钥协商（[RFC 10024](https://www.rfc-editor.org/info/rfc10024/)），无需自备域名与 X.509 证书，支持 **TCP + UDP 单会话多路复用**、**[RFC 9114](https://www.rfc-editor.org/rfc/rfc9114) HTTP/3 与 [RFC 9000](https://www.rfc-editor.org/info/rfc9000/) QUIC v1 线格式伪装**、**主动探测透明回源**、**TLS-in-TLS 长度特征整形**，以及**抗丢包高带宽利用率的 Brutal/BBR-Lite 发包器与自适应尾部刷写 XOR-FEC**。

## 1. 现代代理协议对标与 Go 服务端架构取舍

| 设计维度 | 参考协议 / 标准规范 | 现有方案痛点 | QVeil Go 服务端与客户端实现 |
| :--- | :--- | :--- | :--- |
| **动态端口跳跃防阻断** | [Hysteria 2 端口跳跃](https://v2.hysteria.network/docs/advanced/Port-Hopping/)、[RFC 9000 连接迁移](https://www.rfc-editor.org/info/rfc9000/) | 运营商对长时间固定 UDP 四元组流量实施 QoS 降速或精确端口封禁 | 客户端按随机抖动周期（默认 `15~40s`）**同时轮换本机源端口与服务端目标端口**，复用 8 字节连接 ID 零重握手迁移并保留旧套接字 `3s` 排空在途包，实现下载与游戏全程 **0 丢包不断流**；服务端支持内核 `nftables`/`iptables` 宽范围重定向与 Go 原生多套接字池双模式 |
| **无证书与防主动探测** | [XTLS REALITY](https://ambientnode.uk/reality-and-xtls-vision)、[ShadowQUIC](https://github.com/spongebob888/shadowquic) | 需申请与续期 ACME 证书，域名易在 CT 证书透明度日志中暴露 | 服务端仅持 32 字节静态 `X25519` 私钥与多用户 `short_id`；鉴权失败或探测流量透明拼接至真实 HTTP/3 源站（如 `www.cloudflare.com:443`）并实施 3 倍防放大限制 |
| **后量子前向安全** | [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)、[RFC 10024](https://www.rfc-editor.org/info/rfc10024/) | 经典 ECDHE 面临先截获后量子解密（HNDL）威胁 | 直接调用 Go 1.24+ 原生 [crypto/mlkem](https://pkg.go.dev/crypto/mlkem)、[crypto/hkdf](https://pkg.go.dev/crypto/hkdf) 与 [crypto/sha3](https://pkg.go.dev/crypto/sha3)，`CGO_ENABLED=0` 零外部依赖静态编译标准 `0x11EC` 握手 |
| **TCP + UDP 统一多路复用** | [RFC 9298 (MASQUE)](https://www.rfc-editor.org/info/rfc9298/)、[RFC 1928 (SOCKS5)](https://www.rfc-editor.org/info/rfc1928/) | TCP 承载 UDP 产生队头阻塞；UDP 共用单套接字破坏 NAT 端口一致性 | 本地 SOCKS5 同时接管 TCP（流式 SACK 选择性重传）与 UDP（每流独立 64 KiB 缓冲池 `net.UDPConn` NAT 映射与超 MTU 分片重组） |
| **TLS 长度与握手后特征** | [AnyTLS](https://github.com/anytls/anytls-go/blob/main/docs/protocol.md)、[Aparecium 分析防护](https://github.com/XTLS/Xray-core/issues/4778) | 嵌套 HTTPS 握手暴露固定长度特征；缺失控制帧易被统计识别 | 前 8 次写入随机区间切分与 `0x00` 填充，1-RTT 升级自动注入 HTTP/3 `SETTINGS` 与 `NewSessionTicket` 尺寸拟态包，稳定期切入零填充直通模式 |

## 2. 双引擎零断流端口跳跃（Port Hopping）工作原理

1. **客户端双端四元组随机抖动轮换（`internal/client/client.go`）**：
   - `qveil://` 链接支持 `hop=<范围或列表>&hop_int=<最小秒-最大秒>`（例如 `hop=32000-36000&hop_int=15-40` 或 `hop=24000-24100,38000,45000-45200`）。
   - 每次到达 `[min_sec, max_sec]` 内的随机跳变时刻，客户端从非屏蔽端口池中随机抽取一个不同于当前端口的新服务端端口，新建本地临时 UDP 套接字（使客户端 `src_port` 与服务端 `dst_port` **同时改变**），先启动新套接字接收协程，再通过 `atomic.Pointer` 无锁切换发包通道并立即发送 `1-RTT PING` 帧刷新服务端回程路径，同时**保留旧套接字继续接收排空 `3 秒`**，彻底消除跳变瞬间的在途包丢失。
2. **服务端内核级宽范围重定向 + Go 原生多端口池自动回退**：
   - **内核模式（Linux VPS 默认）**：`install.sh` 在独立命名空间（`nftables` 的 `inet qveil_hop` 表或 `iptables` 的 `QVEIL_HOP` 链）将随机分配的 `4000` 个连续高位 UDP 端口通过 `PREROUTING REDIRECT` 零拷贝导向主监听端口（利用 Linux `conntrack` 自动还原回包源端口，仅占 1 个文件描述符），并通过 `systemd` 的 `ExecStartPre` / `ExecStopPost` 实现开机自恢复与停机自清理。
   - **原生多套接字模式（无 NAT 权限容器 / Windows / macOS 回退）**：若检测到受限容器无内核 NAT 权限，或配置了 `server.jsonc` 的 `"hop_ports"`，`qveil-server` 直接在用户态绑定多个 UDP 套接字并在客户端跳变时通过 `atomic.Pointer` 无锁切换回包套接字与客户端地址，在 `/metrics` 中实时统计 `qveil_port_migrations_total`。

## 3. 升级仓库与一键部署运维指南

> **重要提示**：由于本次新增了 Go 服务端与客户端的原生端口跳跃引擎代码，请先将压缩包内的最新源码推送至 [yz9999/QVeil](https://github.com/yz9999/QVeil) 并发布新版本 Release（如 `v1.1.0`），客户端与服务端即可全面启用动态端口跳跃。

### 3.1 在 VPS 上一键创建带端口跳跃的代理服务端

```bash
# 全自动一键部署：自动随机生成 20000-59999 主端口 + 随机 4000 个纯净跳跃端口段（自动避开 <1024 及 80/443/8080/8443/27017/51820 等屏蔽端口）
curl -fsSL https://raw.githubusercontent.com/yz9999/QVeil/main/install.sh | sudo bash -s -- -y

# 自定义端口跳跃区间与随机跳变秒数范围部署
curl -fsSL https://raw.githubusercontent.com/yz9999/QVeil/main/install.sh | \
  sudo bash -s -- install --hop-range 30000-35000 --hop-int 15-40 -y
```

部署完成后，若云服务器开启了云厂商安全组（AWS / 阿里云 / 腾讯云 / Oracle Cloud），请在控制台放行脚本提示的 **入站 UDP 主端口** 与 **入站 UDP 跳跃端口段**（例如 `30000-35000`）。

### 3.2 日常端口跳跃调整与多用户管理（`qveil-ctl`）

```bash
sudo qveil-ctl set-hop random 15-35      # 一键重新随机生成 4000 端口跳跃段并设置 15~35 秒随机跳变
sudo qveil-ctl set-hop 32000-38000 10-25 # 指定自定义端口跳跃区间与跳变间隔
sudo qveil-ctl set-hop off               # 关闭端口跳跃，恢复单随机端口模式
sudo qveil-ctl change-port               # 一键更换主监听随机安全高位 UDP 端口
sudo qveil-ctl show-uri                  # 查看所有用户的最新 qveil:// 链接（自动包含 hop 与 hop_int 参数）
sudo qveil-ctl add-user macbook          # 新增用户并通过 SIGHUP 零停机热生效
sudo qveil-ctl status                    # 查看服务状态与 /healthz 实时端口跳变次数 (port_hops_total)
sudo qveil-ctl uninstall                 # 一键卸载并自动清理 nftables/iptables 跳跃规则
```