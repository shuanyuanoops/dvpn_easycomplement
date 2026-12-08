# VPN 基础机制：从「看懂每一个包」到「能读 dVPN 论文」

> 这份是 `dvpn_reading_list.md` 的前置材料。
> 目标不是背协议，而是建立一句话就能讲清的心智模型：
>
> **VPN = 把 IP 包抓进一个虚拟网卡，加密后塞进外层 UDP/IP，送到对端再拆开，并以对端身份转发出去。**
>
> 剩下的所有复杂性，都是这句话的补丁：身份怎么认、密钥怎么换、路由怎么改、MTU 怎么不炸、流量怎么算钱。
>
> **配套**：同目录的 `dvpn_packet_walkthrough.md` 把一个包从 App 到出口、到目标服务器、再回到 App 的全过程逐层拆开了。建议先看完本文第 1–3 节，再去读那份。

---

## 1. 一个包到底经历了什么

### 1.1 没有 VPN

```
App
 └─ TCP/UDP
     └─ IP  src=192.168.1.10  dst=93.184.216.34
         └─ Ethernet → 家用路由器 → ISP → 互联网 → 目标服务器
```

目标服务器看到的源 IP 是 `192.168.1.10` 经过 NAT 后的公网 IP。

### 1.2 有 VPN（以 WireGuard 为例）

```
App
 └─ TCP/UDP
     └─ 内层 IP  src=10.0.0.2  dst=93.184.216.34     ← 注意：源地址是隧道内地址
         └─ 被路由到 wg0 虚拟网卡
             └─ WireGuard 加密整个内层 IP 包
                 └─ 外层 UDP  src=192.168.1.10:51820  dst=203.0.113.5:51820
                     └─ 外层 IP → ISP → VPN 网关
```

网关收到后：

```
外层 IP/UDP → 解密 → 得到内层 IP 包
  └─ 查路由 → 从 eth0 发出，并做 SNAT
      └─ src=203.0.113.5  dst=93.184.216.34
```

目标服务器看到的是 **VPN 网关的 IP**。

### 1.3 必须记住的三层地址

| 层 | 例子 | 谁看得见 |
|---|---|---|
| 内层 IP | `10.0.0.2 → 93.184.216.34` | 客户端、VPN 网关 |
| 外层 IP | `192.168.1.10 → 203.0.113.5` | ISP、路径上的路由器 |
| 应用层 | `https://example.com` | 目标服务器、出口节点（部分可见） |

**关键认知**：VPN 只保护「客户端到网关」这一段。网关之后，流量就是普通公网流量。

---

## 2. 四个核心机制

### 2.1 隧道与封装（Tunneling / Encapsulation）

- **TUN**：三层设备，读写的是 IP 包。WireGuard、OpenVPN 的 tun 模式都用它。
- **TAP**：二层设备，读写的是以太网帧。用于需要广播/非 IP 协议的场景（如桥接局域网）。
- **封装**：把内层包当作 payload，加上外层头。
  - WireGuard：`外层 IP + UDP + WG header + 加密(内层 IP 包)`
  - OpenVPN：`外层 IP + UDP/TCP + OpenVPN header + 加密(内层包)`
  - IPsec：`外层 IP + ESP + 加密(内层包)`

**为什么大多用 UDP？**
TCP-over-TCP 会触发「meltdown」：内层 TCP 和外层 TCP 各自重传，拥塞控制叠加，延迟爆炸。所以 VPN 数据面几乎都用 UDP，可靠性交给内层 TCP。

**代价**：UDP 可能被 QoS 限速、被防火墙拦。所以有的场景会退回 TCP 443（牺牲性能换可达性）。

### 2.2 加密与完整性（AEAD）

现代 VPN 不再用「AES-CBC + HMAC」这种拼装，而是 **AEAD**：

- `ChaCha20-Poly1305`（WireGuard）
- `AES-256-GCM`（WireGuard 可选、OpenVPN、IPsec）

AEAD 一次搞定三件事：

1. 机密性（加密）
2. 完整性（篡改会被发现）
3. 认证（知道是谁发的）

还要配一个 **nonce/counter** 和 **replay window**，防止重放。WireGuard 用 64 位计数器，窗口滑动。

> 记住：**不要自己拼加密**。用现成的 AEAD + 成熟的握手协议。

### 2.3 身份与密钥协商（Handshake）

VPN 要回答两个问题：

1. 对面是谁？（认证）
2. 用什么密钥加密？（密钥交换）

三种主流做法：

| 方式 | 代表 | 特点 |
|---|---|---|
| 预共享密钥 PSK | WireGuard 可选、IPsec | 简单，但没法大规模分发/撤销 |
| 证书 / PKI | OpenVPN、IPsec | 成熟，但 CA、吊销、配置重 |
| 静态公钥 + Noise | WireGuard | 配置极简，每端一对密钥 |

**WireGuard 的 Noise IK 握手（简化）**：

```
发起方已知响应方的静态公钥
→ 1 个 RTT 完成：双方认证 + 协商会话密钥
→ 每 2 分钟或每 2^60 个包重新握手（rekey）
→ 提供前向保密（PFS）
```

**前向保密**：长期私钥泄露，也不能解密过去的会话。这是现代协议的底线。

**认证失败 = 静默丢弃**。WireGuard 不回错误包，避免被扫描探测。

### 2.4 路由、NAT 与「默认路由劫持」

VPN 客户端启动后，通常要做三件事：

1. **改路由**：让默认流量走 `wg0`。
2. **配 DNS**：否则 DNS 查询还是发给 ISP（DNS leak）。
3. **配防火墙**：防止流量绕过隧道（kill switch）。

**默认路由的经典技巧**：

不直接替换 `0.0.0.0/0`，而是加两条更具体的路由：

```
0.0.0.0/1     → wg0
128.0.0.0/1   → wg0
```

因为 `/1` 比 `/0` 更具体，会优先生效；同时原来的默认路由还在，保证 **VPN 自己的外层 UDP 连接**不会绕回隧道（否则死循环）。

**WireGuard 的 `AllowedIPs` 同时干两件事**：

1. **路由**：发往这些网段的包，走这个 peer。
2. **ACL**：只接受源地址属于这些网段的包。

所以：

- `AllowedIPs = 0.0.0.0/0, ::/0` → 这是出口网关。
- `AllowedIPs = 10.0.0.2/32` → 只允许这个客户端用 `10.0.0.2` 作为源地址，防源地址伪造。

这个设计对 dVPN 很关键：**出口节点的准入和路由是同一张表**。

**NAT 穿透**：

- 客户端在 NAT 后面，网关不知道它的公网地址。
- 解决：客户端主动发 UDP，NAT 建映射；之后双方用这个五元组通信。
- 需要 **keepalive**（WireGuard 默认 25 秒）保活映射。
- 双方都在 NAT 后时，需要 STUN/TURN/ICE 或中继。

---

## 3. 工程上天天踩的坑

### 3.1 MTU / MSS

外层封装会吃掉 MTU。以 WireGuard over IPv4 为例：

```
外层 IPv4      20 B
外层 UDP        8 B
WG 数据头      32 B
------------------------
总计           60 B
内层 MTU = 1500 - 60 = 1440
```

IPv6 外层则再少 20 B，约 1420。

**症状**：小包正常，大包卡死（网页加载一半、SSH 卡住）。因为路径上的 ICMP "Fragmentation Needed" 被防火墙丢了（PMTUD blackhole）。

**解法**：

- 手动把隧道 MTU 设小（1420 / 1380）。
- **MSS clamping**：在网关上把 TCP SYN 的 MSS 改小，让对端别发太大。
- 允许关键 ICMP。

### 3.2 DNS 泄漏

流量走了 VPN，但 DNS 还发给 ISP。结果：ISP 知道你访问了哪些域名。

**解法**：

- 下发 VPN 内的 DNS。
- 用防火墙拦掉非隧道接口的 53 端口。
- 考虑 DoH/DoT，但注意它也可能绕过你的策略。

### 3.3 IPv6 泄漏

只隧道了 IPv4，IPv6 流量直接走本地网络。很多 VPN 的「泄漏」是这个原因。

**解法**：`::/0` 也进隧道，或在客户端禁用 IPv6。

### 3.4 Kill Switch

VPN 断开时，流量不能退回直连。

nftables 思路（示意）：

```nft
table inet vpn {
  chain output {
    type filter hook output priority 0; policy drop;
    oifname "wg0" accept
    oifname "lo" accept
    ip daddr <VPN网关IP> udp dport 51820 accept
    ct state established,related accept
  }
}
```

顺序很重要：先放行隧道和 VPN 自身的外层连接，其余默认 drop。

### 3.5 性能

- **内核态 vs 用户态**：WireGuard 在内核，OpenVPN 多在用户态。
- **多核**：多队列、per-CPU、RSS。
- **批处理**：GSO/GRO、UDP segmentation offload。
- **加密加速**：AES-NI、ARMv8 Crypto Extensions。

对 dVPN 的启示：**数据面直接用 WireGuard，别自己写加密转发**。创新放在控制面、计量面、激励面。

---

## 4. 主流协议对比

| 维度 | WireGuard | OpenVPN | IPsec / IKEv2 | TLS VPN（OpenConnect 等） |
|---|---|---|---|---|
| 工作层 | L3 | L2/L3 | L3 | L3/L4 |
| 传输 | UDP | UDP / TCP | ESP（IP 协议 50）/ UDP | TCP / UDP / HTTPS |
| 握手 | Noise IK | TLS | IKEv2 | TLS |
| 配置复杂度 | 极低 | 中 | 高 | 中 |
| 性能 | 很高（内核） | 中（用户态） | 高（内核/硬件） | 中 |
| NAT 穿透 | 好 | 好 | 需要 NAT-T | 好（443） |
| 抗审查 | 一般（易识别） | 较好（可 TCP 443） | 一般 | 较好（像 HTTPS） |
| 典型场景 | 现代 VPN / dVPN | 企业远程接入 | 站点互联 / 企业 | 浏览器/客户端接入 |
| 代码量 | 很小 | 大 | 大 | 中 |

**历史包袱**：PPTP 已不安全（MS-CHAPv2 可破），L2TP 本身不加密，通常配 IPsec。看到这两个直接跳过。

---

## 5. VPN ≠ 匿名

这是最容易被营销混淆的地方。

### 5.1 单跳 VPN 暴露什么

出口节点能看到：

- 你的 **真实源 IP**（外层包的源地址）。
- 你访问的 **目的 IP**。
- **DNS 查询**（如果没加密）。
- **TLS SNI**（除非用 ECH）。
- 流量大小、时间、频率。

看不到：

- HTTPS 的正文（有 TLS）。
- 你的账号密码（如果站点用 HTTPS）。

所以单跳 VPN 的隐私承诺，本质是 **「我相信这个运营方不记录、不倒卖」**。dVPN 把这个信任从一家公司分散成很多陌生人，但 **单个出口节点仍然能看到同样多的东西**。

### 5.2 多跳才改变信任结构

- 2 跳：entry 知道你是谁但不知道你去哪；exit 知道你去哪但不知道你是谁。
- 3 跳（Tor）：entry / middle / exit 分离，但没有单点知道全部。
- 代价：延迟、吞吐、复杂度。

### 5.3 流量分析仍然存在

即使加密，包的大小和时序也会泄露信息（网站指纹、视频/网页区分）。强匿名需要 cover traffic、padding、混合（mixnet）。

### 5.4 VPN vs 代理 vs Tor

| | VPN | 代理 | Tor |
|---|---|---|---|
| 透明性 | L3，应用无感 | 通常要应用配置 | 需要客户端 |
| 跳数 | 1（常见） | 1 | 3 |
| 匿名目标 | 隐藏源 IP | 隐藏源 IP | 抗流量分析 |
| 性能 | 高 | 高 | 低 |
| 信任 | 运营方 | 运营方 | 入口/出口不串谋 |

---

## 6. 把传统 VPN 映射到 dVPN

| 传统 VPN 组件 | dVPN 对应物 | 新出现的问题 |
|---|---|---|
| 厂商的网关 | 陌生人运行的 exit node | 节点可能作恶、掉线、跑路 |
| 账号/密码 | 钱包/公钥/链上身份 | 密钥管理、女巫攻击 |
| 厂商下发的配置 | 链上目录 + 节点公告 | 公告造假、目录被污染 |
| 固定网关选择 | 客户端按质押/声誉/价格选 | 选择机制的可操纵性 |
| 订阅计费 | 按流量 + 收据 + 链上结算 | 计量争议、支付频率 |
| 品牌信任 + 法律 | 质押、声誉、仲裁、挑战 | 罚没条件、仲裁成本 |
| no-log 承诺 | 多跳、TEE、密码学证明 | 性能与隐私的权衡 |
| SLA | 激励/惩罚 + 可验证带宽 | 如何证明「慢」是谁的问题 |

**一句话**：dVPN = 传统 VPN 的数据面 + 一个去中心化的控制面/结算面。你现在缺的主要是数据面直觉，而 dVPN 论文里大量篇幅其实在讲控制面。

---

## 7. 动手实验（按顺序做，比读十篇论文有用）

> 环境：一台 Linux（物理机/虚拟机/WSL2 均可），有 root。最好再有一台 VPS 或第二个 netns。
> 工具：`ip`、`wg`、`tcpdump`、`nft`、`openssl`、Go/Rust/C 任选。

### Lab 1：用 netns 看封装（1–2 小时）

目标：亲眼看到「内层 IP 包」和「外层 UDP 包」。

```bash
# 建两个网络命名空间
ip netns add client
ip netns add server

# 用 veth 连起来，模拟公网
ip link add veth-c type veth peer name veth-s
ip link set veth-c netns client
ip link set veth-s netns server

ip -n client addr add 192.0.2.1/24 dev veth-c
ip -n server addr add 192.0.2.2/24 dev veth-s
ip -n client link set veth-c up
ip -n server link set veth-s up
ip -n client link set lo up
ip -n server link set lo up
```

然后在 `server` 里起一个 WireGuard，`client` 里连上；在 `veth-s` 上抓包：

```bash
ip netns exec server tcpdump -ni veth-s -vv
```

同时从 client ping 一个内层地址。你会看到：

```
IP 192.0.2.1.51820 > 192.0.2.2.51820: UDP, length ...
```

**要回答**：外层包的源/目的 IP 是什么？内层包在哪？加密后还能看到内层 IP 吗？

### Lab 2：手写一个最小 TUN 隧道（半天）

目标：理解「读 tun → 加密 → UDP 发 → 收 → 解密 → 写 tun」的循环。

步骤：

1. 打开 `/dev/net/tun`，设置 `IFF_TUN | IFF_NO_PI`。
2. 给 tun 配一个内层 IP（如 `10.9.0.1/24`）。
3. 起一个 UDP socket。
4. 循环：`read(tun)` → 加一个简单头（或直接）→ `sendto(peer)`；另一方向同理。
5. 用 `tcpdump` 验证。

先不做加密，跑通再加 `ChaCha20-Poly1305`。**做完这个，你对 VPN 的理解会超过 80% 的论文读者。**

### Lab 3：WireGuard 组网 + `AllowedIPs` 实验（1 小时）

```bash
wg genkey | tee client.key | wg pubkey > client.pub
wg genkey | tee server.key | wg pubkey > server.pub
```

配好后：

```bash
wg show
ip route
```

实验：

- 把 `AllowedIPs` 从 `10.0.0.2/32` 改成 `0.0.0.0/0`，观察路由表变化。
- 尝试从 peer 用未授权的源 IP 发包，观察被丢弃。
- 断开再连，观察 handshake 计数和 keepalive。

### Lab 4：MTU / DNS / Kill Switch（2 小时）

```bash
# 找最大不分片 ping
ping -M do -s 1412 10.0.0.1   # 加上 28 字节 IP/ICMP 头 = 1440
```

- 逐步调大，找到隧道 MTU 的真实上限。
- 在网关上做 MSS clamping，验证网页加载恢复。
- 配 `resolvectl` 或改 `/etc/resolv.conf`，用 `tcpdump port 53` 看 DNS 走哪。
- 写一条 nftables kill switch，拔掉 VPN 验证是否断网。

### Lab 5：给隧道加「计量 + 收据」（1 天，直接为 dVPN 铺路）

目标：把「转发」和「计费」连起来。

1. 在 exit 侧统计每个 peer 的字节数（`nft` counter、eBPF、或用户态隧道里直接数）。
2. 每 N 秒生成一张收据：
   ```
   { peer_pubkey, bytes_in, bytes_out, timestamp, nonce }
   ```
3. 用 Ed25519 签名。
4. 客户端也本地记账，比较双方数字。
5. 想清楚：**如果双方数字不一致，谁说了算？**

这就是 dVPN 机制设计的核心问题。做完 Lab 5，再回去读 TorCoin / Proof of Backhaul，会非常顺。

---

## 8. 学习资源

### 书

- **Kurose & Ross, _Computer Networking: A Top-Down Approach_** — 第 4 章网络层、第 8 章安全。最友好的入门。
- **Peterson & Davie, _Computer Networks: A Systems Approach_** — 免费在线，系统视角。
- **Stevens, _TCP/IP Illustrated, Vol. 1_** — 查细节用，不必通读。
- **Snader, _VPNs Illustrated: Tunnels, VPNs, and IPsec_** — 讲隧道和 IPsec 的经典，稍老但概念不过时。

### 论文 / 规范

- **WireGuard 论文**（NDSS 2017）：<https://www.wireguard.com/papers/wireguard.pdf>
- **RFC 8446 (TLS 1.3)**：<https://www.rfc-editor.org/rfc/rfc8446>
- **RFC 4301 (IPsec)**、**RFC 7296 (IKEv2)**：需要时查。
- **RFC 8445 (ICE)**：NAT 穿透。
- **The Illustrated TLS 1.3 Connection**：<https://tls13.xargs.org/>
- **Noise Protocol Framework**：<https://noiseprotocol.org/noise.html>

### 工程文档

- WireGuard 官方文档：<https://www.wireguard.com/>
- OpenVPN 文档：<https://openvpn.net/community-resources/>
- nftables wiki：<https://wiki.nftables.org/>
- Beej's Guide to Network Programming：<https://beej.us/guide/bgnet/>

---

## 9. 四周补基础计划

| 周 | 学 | 做 | 自测 |
|---|---|---|---|
| W1 | IP/路由/NAT/MTU；Kurose 第 4 章 | Lab 1 | 能画出包的内外层结构 |
| W2 | AEAD、TLS 1.3、Noise；Kurose 第 8 章 | Lab 2 | 能解释握手为什么能认证双方 |
| W3 | WireGuard 论文 + 配置；路由与 AllowedIPs | Lab 3 + Lab 4 | 能解释 0/1 + 128/1 技巧 |
| W4 | VPN 攻击面（泄漏、DNS、kill switch）；dVPN 映射 | Lab 5 | 能说清单跳 VPN 出口看到什么 |

---

## 10. 自测题（能答上 10 个，基础就过关）

1. VPN 加密的是哪一段？端到端还是客户端到网关？
2. TUN 和 TAP 的区别？各自适合什么场景？
3. 为什么 VPN 数据面通常用 UDP 而不是 TCP？
4. AEAD 同时提供了哪三个性质？
5. WireGuard 的 `AllowedIPs` 同时承担哪两个作用？
6. 为什么加 `0.0.0.0/1` 和 `128.0.0.0/1` 而不是直接改默认路由？
7. WireGuard over IPv4 的内层 MTU 大概是多少？为什么？
8. 什么是 DNS 泄漏？怎么防？
9. 单跳 VPN 的出口节点能看到什么？看不到什么？
10. 为什么「VPN ≠ 匿名」？多跳改变了什么？
11. kill switch 的防火墙规则应该按什么顺序写？
12. dVPN 相比传统 VPN，多了哪三个必须解决的问题？

参考答案就在上文各节里。答不上的，回到对应小节 + 做对应 Lab。

---

## 11. 最后：一张图记住全部

```
┌─────────────── 客户端 ───────────────┐        ┌────────── 出口节点 ──────────┐
│ App → TCP/IP (内层)                  │        │                              │
│        ↓ 路由到 tun0                 │        │                              │
│   [ 加密 + 封装 ]                    │        │                              │
│        ↓                             │        │                              │
│ 外层 IP/UDP ────── 公网/ISP ────────▶│───────▶│ 解封装 → 解密 → 查路由       │
│                                      │        │        ↓                     │
│  身份：静态公钥 / 证书 / PSK         │        │ 以出口 IP 发出 → 目标服务器  │
│  密钥：Noise / TLS / IKE             │        │                              │
│  路由：AllowedIPs / 路由表           │        │ 计量：字节数 → 收据 → 结算   │
│  防漏：DNS / IPv6 / kill switch      │        │ 信任：质押 / 声誉 / 仲裁     │
└──────────────────────────────────────┘        └──────────────────────────────┘
```

把这张图里的每个方块都能展开讲 2 分钟，你就可以开始设计 dVPN 了。
