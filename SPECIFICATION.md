# QVeil（最高防护双栈版）：无证书纯后量子 HTTP/3 + TLS 1.3 隐蔽代理与无关联跳变规范

**项目仓库**：[https://github.com/yz9999/QVeil](https://github.com/yz9999/QVeil)

**QVeil**（协议代号 `qveil/1+h3-pq`）是基于 **[Go 1.24+](https://go.dev/doc/go1.24) 纯标准库（零第三方依赖）** 构建的生产级代理协议服务端与客户端工程。针对国家级被动深度包检测（DPI）、[JA4 / JA4QUIC](https://blog.cloudflare.com/ja4-signals/) 指纹库匹配、跨端口连接 ID 追踪、[NDSS 2025 跨层 RTT 主动探测指纹](https://www.ndss-symposium.org/wp-content/uploads/2025-966-paper.pdf)、运营商 UDP 全阻断以及“先截获后量子解密（HNDL）”威胁，项目已全面升级至**最高防护等级**：原生采用标准库 [crypto/mlkem](https://pkg.go.dev/crypto/mlkem)（[NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) `ML-KEM-768`）与临时 `X25519` 严格 `1-RTT` 混合前向安全（[RFC 10024](https://www.rfc-editor.org/info/rfc10024/)），融合 **Chrome 级 `GREASE` + 扩展随机洗牌 + `Handshake` 长包拟态**、**[RFC 9000](https://www.rfc-editor.org/info/rfc9000/) §9.5 跳端口同步换 `DCID`**、**同端口外层 UDP（[HTTP/3](https://www.rfc-editor.org/rfc/rfc9114)）+ 外层 TCP（TLS 1.3）双栈透明回源与自动回退**、**TLS-in-TLS 长度特征整形**及**自适应尾部刷写 XOR-FEC**。

## 1. 全维度最高防护升级矩阵

| 防护维度 | 对抗的检测 / 攻击模型 | 标准与研究依据 | QVeil 最高防护实现机制 |
| :--- | :--- | :--- | :--- |
| **Chrome 级握手与状态机拟态** | 被动 DPI 校验固定扩展顺序或缺失 `Handshake` 包导致异常识别 | [JA4 指纹信号](https://blog.cloudflare.com/ja4-signals/)、[RFC 9000](https://www.rfc-editor.org/info/rfc9000/) §17.2.4、[RFC 9001](https://www.rfc-editor.org/info/rfc9001/) | 注入 RFC 8701 `GREASE` 随机码点、完整 Chromium 14 项扩展（含 Brotli 证书压缩 `0x001b` 与 ALPS `0x44cd`）及每次握手 Fisher-Yates 随机洗牌；在 `Initial` 与 `1-RTT` 之间双向发送真实尺寸的 `0xE0` `Handshake` 加密长包（服务端约 `2.4 KB` 证书链拟态 + 客户端约 `112 B` Finished 拟态） |
| **跳端口同步轮换无关联 `DCID`** | 骨干网 DPI 通过固定明文短包头 `DCID` 将跳变后的新旧 UDP 端口重新串联 | [Hysteria 2 端口跳跃](https://v2.hysteria.network/docs/advanced/Port-Hopping/)、[RFC 9000](https://www.rfc-editor.org/info/rfc9000/) §9.5 | 服务端在加密隧道内通过 `FTNewConnID`（`0x04`）预分发 8 组密码学随机备用连接 ID；客户端每次跳变本地与远端端口时**原子切换全新 `DCID`**，并在 `3s` 排空后发送 `FTRetireConnID`（`0x05`）触发服务端销毁旧 ID 并补发新令牌 |
| **同端口 TCP+UDP 双栈伪装回退** | 跨国出口或校园网/企业网一刀切丢弃全部 UDP 流量，或对同端口发起 TCP HTTPS 扫描 | [XTLS REALITY](https://ambientnode.uk/reality-and-xtls-vision)、[ShadowQUIC](https://github.com/spongebob888/shadowquic) | 主端口同时监听 UDP 与 TCP：未授权 UDP/TCP 探测（含 HTTP `GET`、Nmap 或错误密钥握手）逐字节透明拼接至真实源站 `:443`；客户端默认 `mode=auto`，检测到 UDP 握手受阻时在同端口自动回退至外层 TCP TLS 1.3 记录流，继续无损承载 SOCKS5 TCP 与 UDP |
| **严格 `1-RTT` 纯后量子前向安全** | 量子对手录存首包静态 `X25519` 派生的 `0-RTT` 早期数据实施事后解密 | [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)、[RFC 10024](https://www.rfc-editor.org/info/rfc10024/)、[crypto/mlkem](https://pkg.go.dev/crypto/mlkem) | 默认禁用 `0-RTT`（`enable_0rtt: false`），握手未完成前的早期 `CONNECT_TCP` / `UDP_DATAGRAM` 帧安全暂存于内存队列，待 `ML-KEM-768` + 临时 `X25519` 1-RTT 密钥就绪后统一加密发出，确保**每一个应用字节**具备纯后量子前向安全 |
| **就近低 RTT 源站自动优选** | 审查者对比代理握手 RTT 与源站真实 `:443` RTT 差值识别跨境回源 | [NDSS 2025 跨层 RTT 论文](https://www.ndss-symposium.org/wp-content/uploads/2025-966-paper.pdf) | `install.sh` 内置 `probe-sni` 引擎，自动实测 VPS 本机到 `www.cloudflare.com`、`www.microsoft.com`、`www.apple.com`、`dl.google.com`、`aws.amazon.com` 的真实握手延迟并默认选用最低 RTT 邻近源站 |
| **嵌套 TLS 整形与抗丢包传输** | 内层 HTTPS 握手长度特征识别与高丢包跨国链路吞吐塌陷 | [AnyTLS 填充规范](https://github.com/anytls/anytls-go/blob/main/docs/protocol.md)、[Aparecium 分析](https://github.com/XTLS/Xray-core/issues/4778)、[RFC 9298](https://www.rfc-editor.org/info/rfc9298/) | 前 8 次写入执行随机区间切分与填充、稳定期切入零开销 Vision 直通；融合 [crypto/hkdf](https://pkg.go.dev/crypto/hkdf)、[crypto/sha3](https://pkg.go.dev/crypto/sha3)、32 位 SACK 选择性重传与 `12ms` 尾部刷写 XOR-FEC |

## 2. 关键安全机制工作流程

1. **双端端口 + `DCID` 无关联同步跳变（`internal/transport/session.go` & `internal/client/client.go`）**：
   - 隧道升级至 `1-RTT` 后，服务端在 64 分片无锁会话表中预先注册 8 个独立随机 `8B CID` 并通过加密帧下发客户端备用池。
   - 每隔 `[min_sec, max_sec]` 随机抖动周期，客户端新建本地临时 UDP 套接字指向池内新目标端口，同时从备用池弹出一个从未使用过的新 `DCID` 替换外层短包头目标连接 ID，令外部观察者看到的 `(src_port, dst_port, DCID)` 三项标识在同一时刻全部突变，并在旧套接字排空后通知服务端回收旧 `DCID`。
2. **同端口双栈透明回源与自动故障切换（`internal/wire/tls_tcp_mimic.go` & `internal/server/server.go`）**：
   - `ReadInitialTLSClientHelloWithCapture` 在读取首包时完整保留原始字节流：无论是浏览器 HTTPS 访问、明文 `GET / HTTP/1.1` 还是未授权扫描，服务端均零损回放首包并双向拼接至 `masquerade_upstream` 的真实 TCP `:443`。
   - 当客户端处于 UDP 全封锁网络（`mode=auto`）时，若 `1.6s` 内未收到 QUIC 响应，立即自动切换至主端口 TCP TLS 1.3 握手（发送不含 QUIC 扩展的纯正 Chrome `h2 + http/1.1` `ClientHello`），在标准 `0x17 ApplicationData` 记录内多路复用承载 [RFC 1928](https://www.rfc-editor.org/info/rfc1928/) `SOCKS5 CONNECT` 与 `UDP ASSOCIATE`。

## 3. 仓库发布与一键部署运维指南

> **升级步骤**：请将最新源码包覆盖推送至 [yz9999/QVeil](https://github.com/yz9999/QVeil) 并创建新 Release（例如 `v2.0.0`），随后在 VPS 执行下方一键脚本即可启用全部最高防护能力。

### 3.1 一键创建最高防护双栈服务端

```bash
# 全自动部署：自动实测优选最低 RTT 伪装源站 + 随机 20000-59999 双栈主端口 + 随机 4000 跳跃端口段
curl -fsSL https://raw.githubusercontent.com/yz9999/QVeil/main/install.sh | sudo bash -s -- -y

# 自定义端口跳跃区间与跳变周期部署
curl -fsSL https://raw.githubusercontent.com/yz9999/QVeil/main/install.sh | \
  sudo bash -s -- install --hop-range 30000-35000 --hop-int 15-40 -y
```

若云服务器启用了云厂商安全组，请放行脚本提示的 **入站 TCP + UDP 主端口**（保障 UDP 受阻时自动回退 TCP TLS 1.3）以及 **入站 UDP 跳跃端口段**。

### 3.2 日常运维管理命令（`qveil-ctl`）

```bash
sudo qveil-ctl probe-sni                 # 实测 VPS 到各大权威源站 :443 握手 RTT 并推荐最佳 SNI
sudo qveil-ctl set-hop random 15-35      # 一键重新随机更换 4000 跳跃端口段与跳变秒数
sudo qveil-ctl change-port               # 一键更换主监听随机高位 TCP+UDP 双栈端口
sudo qveil-ctl show-uri                  # 查看所有用户的最新 qveil:// 链接（含 mode=auto 与 hop 参数）
sudo qveil-ctl add-user macbook          # 新增用户并通过 SIGHUP 零停机热生效
sudo qveil-ctl status                    # 查看服务状态及 port_hops / cid_rotations / tcp_fallback 指标
sudo qveil-ctl uninstall                 # 一键卸载并自动清理 nftables/iptables 跳跃规则
```