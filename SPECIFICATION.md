# QVeil（纯 Go 版）：无证书后量子 HTTP/3 高并发隐蔽代理服务端规范与 GitHub 云编译指南

**QVeil**（协议代号 `qveil/1+h3-pq`）是一个基于 **[Go 1.24+](https://go.dev/doc/go1.24) 纯标准库（零第三方依赖）** 构建的生产级代理协议服务端与配套客户端工程，已内置完整的 **[GitHub Actions](https://docs.github.com/en/actions) 自动化测试、6 平台静态交叉编译与 Release / GHCR 容器镜像发布工作流**。项目原生调用标准库 [crypto/mlkem](https://pkg.go.dev/crypto/mlkem)（[NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) `ML-KEM-768`）与 `X25519` 混合密钥协商（[RFC 10024](https://www.rfc-editor.org/info/rfc10024/)），无需自备域名与 X.509 证书，支持 **TCP + UDP 单端口多路复用**、**[RFC 9114](https://www.rfc-editor.org/rfc/rfc9114) HTTP/3 与 [RFC 9000](https://www.rfc-editor.org/info/rfc9000/) QUIC v1 线格式伪装**、**主动审查探测透明回源**、**TLS-in-TLS 长度特征整形**，以及**抗丢包高带宽利用率的 Brutal/BBR-Lite 发包器与自适应尾部刷写 XOR-FEC**。

## 1. 现代代理协议对标与 Go 服务端架构取舍

| 设计维度 | 参考协议 / 标准规范 | 现有方案痛点 | QVeil Go 服务端工程实现 |
| :--- | :--- | :--- | :--- |
| **无证书与防主动探测** | [XTLS REALITY](https://ambientnode.uk/reality-and-xtls-vision)、[ShadowQUIC](https://github.com/spongebob888/shadowquic) | 需申请与续期 ACME 证书，域名易在 CT 证书透明度日志中暴露 | 服务端仅持 32 字节静态 `X25519` 私钥与多用户 `short_id`；鉴权失败或探测流量在 UDP 层透明拼接（Splice）至真实 HTTP/3 源站，并实施 [RFC 9000](https://www.rfc-editor.org/info/rfc9000/) 第 8 节 3 倍防放大限制 |
| **后量子前向安全** | [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)、[RFC 10024](https://www.rfc-editor.org/info/rfc10024/) | 经典 ECDHE 面临先截获后量子解密（HNDL）威胁；外部 C 绑定在云端交叉编译易出错 | 直接调用 Go 1.24+ 原生 [crypto/mlkem](https://pkg.go.dev/crypto/mlkem)、[crypto/hkdf](https://pkg.go.dev/crypto/hkdf) 与 [crypto/sha3](https://pkg.go.dev/crypto/sha3)，实现 `CGO_ENABLED=0` 零外部依赖全平台静态交叉编译与标准 `0x11EC`（1216B / 1120B）握手 |
| **HTTP/3 与初始包合规** | [RFC 9001](https://www.rfc-editor.org/info/rfc9001/)、[Hysteria 2](https://v2.hysteria.network/docs/developers/Protocol/) | 自定义 UDP 头部无法通过深度包检测（DPI）对 QUIC Initial 的标准解密校验 | 采用 QUIC v1 标准初始盐 `38762cf7f55934b34d179ae6a4c80cadccbb7f0a`、`AES-128-GCM` 与 `AES-ECB` 头部保护封装真实 `h3` `ClientHello`；数据面采用 AES-NI 硬件加速的 `AES-256-GCM` 短包头 |
| **TCP + UDP 统一多路复用** | [RFC 9298 (MASQUE)](https://www.rfc-editor.org/info/rfc9298/)、[RFC 9297](https://www.rfc-editor.org/info/rfc9297/)、[RFC 1928 (SOCKS5)](https://www.rfc-editor.org/info/rfc1928/) | TCP 承载 UDP 产生严重队头阻塞；UDP 流共用单套接字会破坏全锥型 NAT 端口一致性 | TCP 流实现标准 `io.ReadWriteCloser`、32 位 SACK 快速重传与半关闭（`CloseWrite`）；每条 `flow_id` 独立维护出站 `net.UDPConn` NAT 映射与超 MTU 分片重组 |
| **TLS 长度与握手后特征** | [AnyTLS](https://github.com/anytls/anytls-go/blob/main/docs/protocol.md)、[Aparecium 分析防护](https://github.com/XTLS/Xray-core/issues/4778) | 嵌套 HTTPS 握手暴露固定长度特征；握手后缺少控制帧易被统计识别 | 前 8 次写入执行可配置区间切分与 `0x00` 填充，1-RTT 升级时自动注入 HTTP/3 `SETTINGS` 与 `NewSessionTicket` 尺寸拟态包，稳定期自动切入零填充直通模式 |
| **高并发与安全加固** | Linux `SO_REUSEPORT`、防 SSRF / DNS 重绑定 | 全局互斥锁在高并发下竞争严重；凭证泄露可能被利用扫描服务端内网元数据 | **64 分片读写锁会话表** + `sync.Pool` 零分配收发缓冲 + 32 分片防重放环 + 多核 `SO_REUSEPORT` + `SIGHUP` 在线热重载用户 + 基于 `net/netip` 的防 SSRF/DNS 重绑定 `OutboundACL` |

## 2. Go 协议服务端核心架构深度设计

### 2.1 多核无锁热路径与跨套接字连接迁移

1. **Linux 内核级多队列分发（`SO_REUSEPORT`）**：`cmd/qveil-server/sockopt_linux.go` 通过标准库 `syscall.RawConn` 为每个 Worker 绑定独立的 `SO_REUSEPORT` UDP 套接字并自动调优 16 MiB 内核收发缓冲区（`SO_RCVBUF` / `SO_SNDBUF`），由内核网络栈直接按四元组并行分发数据包。
2. **64 分片会话路由（`[64]sessionShard`）与零分配缓冲池（`internal/bufpool`）**：1-RTT 短包到达时按 8 字节连接 ID 首字节定位分片（`cid[0] & 63`），仅持分片级读锁获取会话指针，加解密直接使用 `sync.Pool` 复用的 2 KiB 数据报切片与 32 KiB TCP 流转发缓冲。
3. **跨 `SO_REUSEPORT` 套接字的 QUIC 连接迁移**：客户端在 Wi-Fi 与蜂窝网络切换或 NAT 端口漂移时，`serverSession` 在 AEAD 验签通过后通过 `atomic.Pointer` 无锁原子更新 `replyAddr` 与对应的 `replyConn`，确保回程流量始终从匹配的四元组套接字发出。

### 2.2 无证书后量子混合握手（Mirage-H3）与防 SSRF 隔离

1. **紧凑凭证与 Flight 1 隐式认证**：服务端仅配置 32 字节 `X25519` 私钥与多用户 8 字节 `short_id`。客户端生成临时 `ML-KEM-768` 公钥 $ek_C$（1184B）与临时 `X25519` 公钥 $X_C$（32B）组成 1216 字节 `0x11EC` `key_share`，并用 $\text{X25519}(x_C, pk_S)$ 导出的密钥将 `[unix_ms(8B) || short_id(8B)]` 密封为恰好 **32 字节**写入 `ClientHello.legacy_session_id`。
2. **32 分片常数时间防重放与透明回源**：`internal/crypto/replay.go` 校验 $\pm 120\text{s}$ 时间窗并在 32 分片环形哈希表中拦截重放包。任何 AEAD 校验失败、模数非法（[NIST FIPS 203](https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.203.pdf) 第 7.2 节检查）或重放报文均交由 `MasqueradeManager` 将已缓存的原始 QUIC Initial 分片原样回放至 `masquerade_upstream`（如 `www.cloudflare.com:443`）。
3. **Flight 2 三重混合前向安全**：服务端执行 `ekPQ.Encapsulate()` 与临时 `X25519` 交换，返回 1120 字节 `0x11EC` `ServerHello` 份额，双方基于 $ss_{\text{PQ}} \parallel ss_{\text{ECDHE}} \parallel ss_{\text{auth}}$ 及握手摘要导出硬件加速的 `AES-256-GCM` 1-RTT 会话密钥与 [RFC 9001](https://www.rfc-editor.org/info/rfc9001/) `AES-ECB` 头部保护密钥。
4. **出站防 SSRF 与防 DNS 重绑定（`OutboundACL`）**：`internal/server/acl.go` 单次解析目标域名为 `netip.AddrPort` 并默认拦截回环地址、私有网段、云厂商元数据地址（`169.254.169.254`）及运营商级 NAT（`100.64.0.0/10`），直接拨号已校验的 `AddrPort` 以消除二次解析 TOCTOU 风险。

## 3. 报文线格式与内层帧编码

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+
|0|1|S|R|R|K|P P|  <- 低 5 位经 RFC 9001 §5.4.3 AES-ECB 头部保护掩码混淆
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                Destination Connection ID (64 bits)            |
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|              Packet Number (32 bits, AES-ECB HP 保护)          |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|   Envelope(1B) + Multiplexed Inner Frames + Zero Padding      |
|                   (AES-256-GCM 硬件加速密文)                    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                   AES-GCM Authentication Tag (128 bits)       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

| 帧类型码 | 帧名称 | 二进制结构摘要 | 服务端处理行为 |
| :--- | :--- | :--- | :--- |
| `0x00` | `PADDING` | `[0x00]` | 零开销跳过，用于抹平内层 TLS 握手长度特征 |
| `0x01` / `0x02` | `PING` / `PONG` | `[type:u8][timestamp_us:u64]` | 即时回显 `PONG` 或更新 `CongestionController` 微秒级 `minRTT`/`SRTT` |
| `0x10` | `CONNECT_TCP` | `[0x10][stream_id:varint][addr][port:u16][init_len:varint][init_data]` | 经 `OutboundACL` 校验后异步拨号目标 TCP，回发 `SYN_OK` 并内联转发 0-RTT 首包 |
| `0x11` | `STREAM_DATA` | `[0x11][stream_id:varint][seq:varint][flags:u8][len:varint][data]` | 乱序重组缓冲按序投递至 `io.CopyBuffer`，收到 `FIN` 执行 TCP 半关闭 `CloseWrite()` |
| `0x12` | `STREAM_ACK` | `[0x12][stream_id:varint][cum_seq:varint][sack_mask:u32]` | 确认已达分片并基于 32 位 SACK 位图触发无等待快速重传 |
| `0x13` | `STREAM_RST` | `[0x13][stream_id:varint][err_code:varint]` | 立即释放对应出站 TCP 套接字与流内存 |
| `0x30` | `UDP_DATAGRAM` | `[0x30][flow_id:varint][frag_id:u16][idx:u8][total:u8][addr][len:varint][payload]` | 超 MTU 分片自动重组后经每流独立 `net.UDPConn` 出站转发（兼容 [RFC 9298](https://www.rfc-editor.org/info/rfc9298/)） |
| `0x31` | `FEC_PARITY` | `[0x31][group_id:u32][group_k:u8][len:varint][xor_bytes]` | 配合 `12ms` 突发尾部刷写机制，在单包丢失时 **0 额外 RTT** 恢复原始帧 |
| `0xFE` | `CONN_CLOSE` | `[0xFE][err_code:varint][reason_len:varint][reason]` | 回收会话及下属全部 TCP 流与 UDP NAT 端口 |

## 4. 上传至 GitHub 自动编译与部署全流程

压缩包采用**标准 Git 仓库根目录扁平布局**（`.github/workflows/`、`go.mod`、`cmd/`、`internal/` 直接位于压缩包顶层），无需本地安装 Go 环境即可通过 GitHub Actions 云端一键编译全平台静态单文件二进制。

### 4.1 仓库结构与内置工作流

```text
.
├── .github/workflows/
│   ├── build.yml                       # 推送即触发：go vet + race 竞态测试 + 6 平台静态交叉编译 + 自动 Release
│   └── docker-ghcr.yml                 # 多架构 (linux/amd64, linux/arm64) Distroless 容器镜像构建推送 GHCR
├── .gitignore                          # 自动忽略本地私钥配置 server.jsonc / client.jsonc 与编译产物
├── go.mod                              # Go 1.24 零外部依赖声明（无需下载任何第三方包，云端秒级构建）
├── Makefile                            # 本地或 CI 辅助构建脚本
├── cmd/
│   ├── qveil-server/                   # Go 协议服务端（含 Linux SO_REUSEPORT 与 Unix/Windows 跨平台信号适配）
│   └── qveil-client/                   # 配套纯 Go 本地 SOCKS5（CONNECT + UDP ASSOCIATE）客户端
├── internal/                           # bufpool / config / crypto / wire / transport / server / client 核心包
└── deploy/                             # Dockerfile (<8MB)、docker-compose.yml、systemd 服务与 JSONC 配置模板
```

### 4.2 上传 GitHub 编译的两种方式

**方式一：通过 Git 命令行推送（推荐，自动保留隐藏目录 `.github`）**

```bash
mkdir qveil && unzip qveil-go-github.zip -d qveil && cd qveil
git init
git add .
git commit -m "feat: initial QVeil post-quantum HTTP/3 Go server"
git branch -M main
git remote add origin https://github.com/<你的用户名>/<你的仓库名>.git
git push -u origin main
```

推送完成后打开 GitHub 仓库的 **Actions** 标签页，`Build & Release QVeil (Go PQ-H3)` 工作流会自动运行 `go vet ./...` 与 `go test -race -v ./...`，并同时产出以下 **6 个平台**的静态免依赖压缩包（直接在 Actions 页面底部 **Artifacts** 点击下载）：

- `qveil-linux-amd64.tar.gz`（通用 x86_64 Linux VPS 服务端 + 客户端）
- `qveil-linux-amd64-v3.tar.gz`（现代 AVX2/AES-NI 高吞吐 x86_64 VPS 优化版）
- `qveil-linux-arm64.tar.gz`（Oracle Ampere / AWS Graviton 等 ARM64 VPS）
- `qveil-darwin-arm64.tar.gz` / `qveil-darwin-amd64.tar.gz`（macOS 客户端）
- `qveil-windows-amd64.zip`（Windows `qveil-client.exe` 与 `qveil-server.exe`）

**方式二：网页端上传或一键发布正式版 GitHub Release**

- 若使用 GitHub 网页端 **Add file -> Upload files** 拖拽上传，请确保将隐藏的 `.github` 文件夹一并拖入（macOS 访达按 `Cmd + Shift + .` 显示隐藏文件夹，Windows 资源管理器勾选“隐藏的项目”）。
- 如需直接生成带 `SHA256SUMS.txt` 的正式 **Releases** 下载页，无需敲命令行打标签：直接进入 GitHub 仓库 **Actions -> Build & Release QVeil -> Run workflow**，在 `release_tag` 输入框填写 `v1.0.0` 并点击运行即可自动发布到仓库 Releases 页面。

### 4.3 下载编译产物后的 VPS 三步部署

```bash
# 1. 在 Linux VPS 解压从 GitHub Actions / Releases 下载的对应架构包
tar -xzf qveil-linux-amd64.tar.gz && cd qveil-linux-amd64

# 2. 一键生成无证书后量子私钥、server.jsonc 配置与客户端 qveil:// 分享链接
./qveil-server keygen --host 203.0.113.10 --port 443 --sni www.cloudflare.com

# 3. 保存配置为 /etc/qveil/server.jsonc 并启动服务端（支持 kill -HUP 在线热重载多用户 short_id）
sudo mkdir -p /etc/qveil && sudo nano /etc/qveil/server.jsonc
sudo ./qveil-server -c /etc/qveil/server.jsonc
```