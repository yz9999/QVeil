# QVeil Go (`qveil/1+h3-pq`)

**QVeil Go** 是一个基于 **[Go 1.24+](https://go.dev/doc/go1.24) 纯标准库（零第三方依赖）** 实现的生产级无证书后量子 HTTP/3 多路复用代理服务端（`qveil-server`）与配套 SOCKS5 客户端（`qveil-client`），已内置开箱即用的 **[GitHub Actions](https://docs.github.com/en/actions) 全平台静态交叉编译与自动发布工作流**。

## 核心工程特性

- **零外部依赖纯标准库后量子安全**：直接调用 Go 1.24+ 标准库 [crypto/mlkem](https://pkg.go.dev/crypto/mlkem)（[NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) `ML-KEM-768`）、`crypto/ecdh`（`X25519`）、[crypto/hkdf](https://pkg.go.dev/crypto/hkdf) 与 [crypto/sha3](https://pkg.go.dev/crypto/sha3)，实现 [RFC 10024](https://www.rfc-editor.org/info/rfc10024/) `X25519MLKEM768`（`0x11EC`）混合密钥协商，`CGO_ENABLED=0` 无需下载任何外部模块即可静态交叉编译。
- **64 分片高并发无锁热路径**：64 分片读写锁会话路由表、32 分片常数时间防重放环、`sync.Pool` 零分配缓冲池、Linux `SO_REUSEPORT` 多核收包队列，以及跨套接字无锁 QUIC 连接迁移。
- **免域名免证书与防放大透明回源**：融合 [XTLS REALITY](https://ambientnode.uk/reality-and-xtls-vision) 与 [ShadowQUIC](https://github.com/spongebob888/shadowquic) 思路，未授权或主动探测流量在 UDP 层透明中继至真实 HTTP/3 源站（如 `www.cloudflare.com:443`），并实施 [RFC 9000](https://www.rfc-editor.org/info/rfc9000/) 第 8 节 3 倍防放大限制。
- **抗丢包与消除 TLS-in-TLS 长度特征**：结合 [Hysteria 2](https://v2.hysteria.network/docs/developers/Protocol/) Brutal / BBR-Lite 速率控制、带 `12ms` 突发尾部刷写的自适应块异或 FEC，以及 [AnyTLS](https://github.com/anytls/anytls-go/blob/main/docs/protocol.md) 早期写入随机切分填充 + [Aparecium](https://github.com/XTLS/Xray-core/issues/4778) 握手后拟态防护。
- **生产级安全加固**：内置基于 `net/netip` 的防 SSRF 与防 DNS 重绑定 `OutboundACL`、`SIGHUP` 在线热重载多用户 `short_id`、以及本机 `/healthz` 和 Prometheus `/metrics` 指标端点。

## 上传 GitHub 自动编译指南

1. **推送代码触发自动编译**：将解压后的全部文件（含隐藏目录 `.github`）推送到你的 GitHub 仓库任意分支：
   ```bash
   git init && git add . && git commit -m "init"
   git branch -M main
   git remote add origin https://github.com/<用户名>/<仓库名>.git
   git push -u origin main
   ```
2. **下载全平台静态二进制**：进入 GitHub 仓库 **Actions** 页面，等待 `Build & Release QVeil (Go PQ-H3)` 完成，即可在底部 **Artifacts** 下载 `linux-amd64`、`linux-amd64-v3`、`linux-arm64`、`darwin-arm64`、`darwin-amd64` 或 `windows-amd64` 成品包。
3. **一键创建正式版 Release**：在 **Actions -> Build & Release QVeil -> Run workflow** 中填写 `release_tag`（如 `v1.0.0`）并点击运行，即可自动生成带 SHA-256 校验文件的 GitHub Release。

## 服务端三步快速部署

```bash
# 1. 解压 Actions 编译好的 Linux 压缩包并一键生成无证书密钥与 qveil:// 链接
tar -xzf qveil-linux-amd64.tar.gz && cd qveil-linux-amd64
./qveil-server keygen --host YOUR_SERVER_IP --port 443 --sni www.cloudflare.com

# 2. 将生成的 JSON 保存为 server.jsonc 并启动服务端
sudo ./qveil-server -c server.jsonc

# 3. 客户端使用输出的 qveil:// 链接启动本地 SOCKS5 (TCP + UDP ASSOCIATE)
./qveil-client -u "qveil://<PUBLIC_KEY>@YOUR_SERVER_IP:443?fec=auto&sid=<SHORT_ID>&sni=www.cloudflare.com#Node1" --socks 127.0.0.1:1080
```
