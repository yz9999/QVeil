# QVeil (`qveil/1+h3-pq` Maximum-Protection Edition)

**QVeil**（[https://github.com/yz9999/QVeil](https://github.com/yz9999/QVeil)）是一个基于 **[Go 1.24+](https://go.dev/doc/go1.24) 纯标准库（零第三方依赖）** 构建的生产级无证书后量子多路复用代理服务端（`qveil-server`）与配套 [RFC 1928](https://www.rfc-editor.org/info/rfc1928/) SOCKS5 客户端（`qveil-client`）。现已全面升级至**最高防护等级**：

1. **Chrome 级 [JA4 / JA4QUIC](https://blog.cloudflare.com/ja4-signals/) 指纹拟态与完整 QUIC `Handshake` 航班**：内置 RFC 8701 `GREASE` 随机码点、14 项 Chromium TLS 1.3 扩展集与每次握手 Fisher-Yates 随机扩展洗牌，并在 `Initial` 与 `1-RTT` 之间发送符合 [RFC 9000](https://www.rfc-editor.org/info/rfc9000/) §17.2.4 的 `Handshake`（`0xE0`）拟态长包。
2. **[RFC 9000](https://www.rfc-editor.org/info/rfc9000/) §9.5 无关联 `DCID` 同步轮换端口跳跃**：服务端通过加密 `NEW_CONNECTION_ID` 帧预分发 8 组随机备用连接 ID 并在回收旧 ID 时自动补发；客户端每次跳变本地与远端 UDP 端口时**同步更换外层 `DCID`**，彻底斩断跨端口流量关联追踪。
3. **同端口 UDP（[HTTP/3](https://www.rfc-editor.org/rfc/rfc9114)）+ TCP（TLS 1.3）双栈透明回源与自动回退**：主端口同时监听 UDP 与 TCP，未授权 TCP/UDP 探测均透明拼接至真实源站；当网络完全阻断 UDP 时，客户端（`mode=auto`）自动无缝回退至外层 TCP TLS 1.3 隧道承载全部 SOCKS5 TCP + UDP 流量。
4. **默认严格 `1-RTT` 纯后量子前向安全**：默认关闭 `0-RTT` 早期数据暴露，所有内层代理载荷均在完成 [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) `ML-KEM-768` + 临时 `X25519`（[RFC 10024](https://www.rfc-editor.org/info/rfc10024/) `0x11EC`）协商后发出。
5. **自动就近低 RTT 源站优选（抗 [NDSS 2025 跨层 RTT 指纹](https://www.ndss-symposium.org/wp-content/uploads/2025-966-paper.pdf)）**：`install.sh` 自动实测 VPS 到各大权威 HTTP/3 站点的握手延迟并优选最低 RTT 邻近源站。

## 一键部署（默认随机高位双栈主端口 + 4000 跳跃端口 + 自动低延迟 SNI）

```bash
# 全自动免交互最高防护一键部署（自动屏蔽 <1024 及 80/443/8080/8443/27017/51820 等高危端口）
curl -fsSL https://raw.githubusercontent.com/yz9999/QVeil/main/install.sh | sudo bash -s -- -y

# 自定义端口跳跃区间与随机跳变秒数
curl -fsSL https://raw.githubusercontent.com/yz9999/QVeil/main/install.sh | \
  sudo bash -s -- install --hop-range 30000-35000 --hop-int 15-40 -y
```

## 日常运维与多用户管理（`qveil-ctl`）

```bash
sudo qveil-ctl probe-sni              # 实测 VPS 到候选源站 :443 延迟并推荐最低 RTT 伪装域名
sudo qveil-ctl set-hop random 15-35   # 一键重新随机更换端口+DCID 跳跃区间与跳变秒数
sudo qveil-ctl change-port            # 一键更换主监听随机高位 TCP+UDP 双栈端口
sudo qveil-ctl show-uri               # 查看所有已授权客户端的 qveil:// 链接（含双栈与跳跃参数）
sudo qveil-ctl add-user laptop        # 新增独立 short_id 用户并通过 SIGHUP 零停机热生效
sudo qveil-ctl del-user laptop        # 吊销用户并零停机热生效
sudo qveil-ctl status                 # 查看状态及 port_hops / cid_rotations / tcp_fallback 实时计数
sudo qveil-ctl uninstall              # 一键彻底卸载并清理端口跳跃防火墙规则
```

## 客户端连接（支持 `mode=auto|udp|tcp`）

```bash
./qveil-client -u "qveil://<服务端输出的连接串>" --socks 127.0.0.1:1080
```

完整最高防护架构与协议规范请参阅 [SPECIFICATION.md](SPECIFICATION.md)。
