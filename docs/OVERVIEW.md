# dVPN 项目总览

这份文档回答三个问题：

1. 这个项目到底由哪些部分组成？
2. 每一部分现在是真的、只是 demo，还是纯模拟？
3. 它们之间哪些已经接上，哪些还没接？

先给结论：**这是一个课程级原型，不是可部署的 dVPN。** 真实传输、仿真、分布式选路原型、模拟链是四块不同的东西；其中有些已经串成 demo，有些还是独立模拟。

---

## 0.1 项目目标（以此为准）

**不是复现 TorPath。** 目标是做一个综合实现：

- 让中间节点尽可能少知道信息，同时还能完成传输；
- 不追求论文里所有密码学组件；
- Neff shuffle、门限解密、commit/reveal 这些可以借鉴，但只在它们真正改善“中间节点知道多少”时采用；
- 当前真实传输仍是 controller 分配 + client 知道三跳；分布式选路是模拟，不是最终形态。

## 0. 一分钟版本

- **真实数据面**：client TUN → TLS 网关 → entry → middle → exit → exit TUN / NAT。用 UDP 洋葱、X25519 会话密钥、AES-GCM、per-hop tag、seq。
- **选路**：现在真实传输用**单个 controller 随机分配**，client 知道完整三跳（因为要自己套洋葱）。`internal/torpath` 里另有一个矩阵/path lookup 模拟，client 只拿 entry，但**还没接进真实传输**。
- **计量**：真实传输有逐链路双签（sender/receiver 各签一半）+ 包 hash 挑战；另有客户端签 grant、exit 签 claim、`cmd/settle` 按 `min(claim, grant)` 结算。
- **链**：`internal/chain` 是模拟账本，有注册/质押/结算/争议/Merkle；**没有接进真实传输，也没有接进 controller/usage**。
- **仿真**：`cmd/sim`/`cmd/bench` 是独立的事件仿真，用来算延迟、吞吐、丢包/重复包下的审计、E+X 指标；不经过真实 socket。
- **TLS/ECH**：client ↔ tlsgate 是 TLS 1.3 + ECH；tlsgate → entry 仍是 UDP。证书是自签，client 默认 `-tls-insecure`，只加密不认证。

---

## 1. 项目边界

### 目标

- 3 跳（entry/middle/exit）的 dVPN 原型；
- 隐私优先：没有单点同时知道客户端和目标；
- 计量：能证明谁转发了多少，能处理丢包/重复包；
- 可运行的本地 demo，不要求真实公网部署；
- 用 Go 标准库为主。

### 非目标（当前没做）

- 完整 TorPath（Neff shuffle + 门限解密 + 临时公钥矩阵）；
- 生产级区块链/共识；
- 真实公网 NAT、真实互联网出口；
- 真实 cover traffic / 抗流量分析；
- PKI/REALITY；
- 商业级计费/支付。

---

## 2. 四块东西，不要混在一起

```
┌─────────────────────────────────────────────────────────────┐
│ A. 真实传输（真 UDP/TCP/TUN，能跑脚本）                      │
│                                                             │
│  app -> client TUN -> tlsgate(TLS1.3+ECH) -> entry          │
│       -> middle -> exit -> exit TUN -> 本地 HTTP / 假 WAN   │
│                                                             │
│  组件：cmd/client, cmd/relay, cmd/tlsgate, cmd/sink,         │
│        internal/{frame,onion,circuit,handshake,identity,     │
│        transport,tun,receipt,link,usage,registry}            │
└─────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────┐
│ B. 仿真（没有 socket，算指标）                               │
│                                                             │
│  cmd/sim -> internal/sim -> internal/{privacy,audit,link}    │
│  cmd/bench -> 多 seed 表格                                   │
└─────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────┐
│ C. TorPath 矩阵 / path lookup 原型（单进程模拟）             │
│                                                             │
│  cmd/torpathsim -> internal/torpath（临时公钥矩阵）          │
└─────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────┐
│ D. 模拟链（独立 demo）                                       │
│                                                             │
│  cmd/chain -> internal/{chain,merkle,link,receipt}           │
└─────────────────────────────────────────────────────────────┘
```

**关键点**：A 是唯一“真的走网络”的部分；B/C/D 都不经过真实 socket。C/D 也**没有被 A 调用**。

---

## 3. 真实传输：一条数据怎么走

### 3.0 为什么用 UDP

- 隧道本身不做可靠传输，避免 TCP-over-TCP 的头阻塞；
- 丢包交给两端 TCP/QUIC 或应用处理；
- 代价是 UDP 可能被封锁，需要 TCP fallback（当前没做）。

### 3.1 拓扑

```
应用
  | 内层 IP 包：源 10.99.0.2，目的 10.99.0.1 或 203.0.113.1
  v
client TUN (dvpn0)
  | 外层：UDP 或 TLS
  v
tlsgate（可选）: 终止 TLS 1.3 + ECH，把 1024 B 帧转成 UDP
  v
entry -> middle -> exit
  | exit 解出内层 IP 包
  v
exit TUN (dvpn1)
  |-- 本地 HTTP 服务（demo）
  `-- 或 host 转发 + MASQUERADE -> 假 WAN（run_nat）
```

- **entry**：知道客户端（或 tlsgate）的地址，不知道最终目标。
- **middle**：只知道前后两跳。
- **exit**：知道目标，不知道客户端真实地址。
- **tlsgate**：可选；部署在 entry 前面，entry 只看到网关的 UDP 地址。

### 3.2 建链

1. 客户端从 controller `/assign`（或脚本固定 `-path`）拿到 entry/middle/exit。
2. 客户端为每跳生成 32 B `sessionKey`，用 relay 的 X25519 公钥封起来。
3. entry/middle 的 sealed 明文：
   ```
   nextHopID(16) || sessionKey(32)
   ```
   exit 的 sealed 明文：
   ```
   sessionKey(32) || replyKey(32) || nonce(8) || clientIP(4)
   ```
4. 客户端把三个 sealed key 拼成 handshake 发给 entry；entry 解自己的，转发剩余；middle 同理；exit 解自己的，回 ACK。
5. ACK 沿反向 tag 回来；客户端 300 ms 没收到就重试 3 次。

这不是完整 TLS/Noise 握手：会话密钥由客户端生成，relay 只解封自己的那份。

### 3.3 数据

1. client TUN 读一个 IP 包。
2. `onion.Build` 反向套层：
   ```
   exit 层：next="dest" + payload，用 exit key 加密
   middle 层：next="exit" + 上一层，用 middle key 加密
   entry 层：next="middle" + 上一层，用 entry key 加密
   ```
3. 固定 1024 B cell，套 entry tag `t0` 和 seq，发给 entry。
4. entry 解一层，`t0 -> t1`，发 middle；middle `t1 -> t2`，发 exit。
5. exit 解最后一层，拿到 IP 包，写进 exit TUN。
6. 回包：exit 按目的 IP 找客户端，replyKey 加密，`t2 -> t1 -> t0` 回传；client 解密写回 TUN。

### 3.4 tag 和 seq

- 每个 relay 自己维护 `in`/`out` 表；
- tag 是随机 64 位，只在本 relay 内查重；
- 没有全局 circuit ID；全局唯一反而帮助关联；
- 帧头 `len|type|tag|seq`，relay 按 tag 拒绝重复/旧包；
- tag 有 TTL。

### 3.5 TUN 和多客户端

- client/exit 都有 `-tun` 模式；
- exit 握手时拿到客户端内层 IP，维护 `目的 IP -> circuit`；
- 回包只发给对应客户端，不再广播；
- `run_multi.sh` 用两个 netns、两个内层 IP（10.99.0.2/.3）验证过。

### 3.6 NAT

- 本地 demo：exit TUN 上直接起 HTTP 服务，不需要 NAT；
- 公网：exit 必须转发 + MASQUERADE，或者自己作为 TCP 代理；
- `run_nat.sh` 用假 WAN（203.0.113.1）验证了真实转发 + NAT，不是真实互联网。

---

## 4. 选路：现在到底谁选

### 4.0 注册表：DHT 模拟

`internal/dht` 是分散存储模拟：

- 每个节点只存 K（默认 3）个最接近 key 的记录；
- `Put` 复制到 K 个最近节点；
- `Get` 从最近节点查，不经过中心服务器；
- 测试 20 节点、K=3，确认只有 3 个副本；
- `RelayRecord`/`PutRelay`/`GetRelay` 提供 relay 公共目录，不含 client 分配；
- `internal/dhtnet` + `cmd/dhtnode` 是**真实 UDP DHT**：3 个节点，PUT 复制到 K 个最近节点，GET 跨节点查询，无中心注册表；
- `bash scripts/run_dht.sh` 实测 bootstrap/join put/get，不再写静态全量 peers。

真实 transport 还没用 DHT；旧 `internal/registry` 只给 legacy controller/client 用。

### 4.1 真实传输（已接）

```
client -> controller GET /assign
controller -> 从 relays.json 随机选 entry/middle/exit
client -> 拿到完整三跳 ID/地址/身份文档
client -> 自己套洋葱
```

- controller 随机分配；
- **client 知道完整三跳**；
- 客户端不“挑选”，只是接收分配结果；
- `AS` 是注册表标签，controller 优先选 AS 不同的三跳，但不查 BGP。

### 4.2 TorPath 矩阵/path lookup 原型（未接真实传输）

- 每个 client/relay 生成临时 X25519 公钥；
- 矩阵一行只有 `client/entry/middle/exit` 的临时公钥，没有 ID/地址/AS；
- path lookup 用 `(owner_pub, to_pub, sealed_ip)` tuple，shuffle 后每个参与者只解自己需要的 tuple；
- client 只得到 entry IP；relay 只得到相邻 IP；
- client 用矩阵里的临时公钥 + 自己的私钥算每跳 sessionKey，套三层 onion。

`cmd/torpathsim -clients 1000 -relays 30` 跑 1000 行矩阵。

`bash scripts/run_matrix_dist.sh` 是**分散 setup + DHT 矩阵 + 矩阵 TUN**：每个 participant 自己 `init` 私钥，只把 `pub:<id>` 放进 DHT；3 个独立 AS share；publish 从 DHT 取 pub、合并 share、发布矩阵到 DHT；各自 `tuple`/`resolve` 只得到 entry 或邻居；没有中央 `gen`。`bash scripts/run_dht.sh` 是 DHT bootstrap/join put/get 的独立 demo。
`cmd/torpathsim -clients 1000 -relays 30` 跑 1000 行矩阵。

`bash scripts/run_matrix_dist.sh` 是**分散 setup + DHT 矩阵 + 矩阵 TUN**：每个 participant 自己 `init` 私钥，只发布公钥；AS 2-of-3 发布矩阵；各自 `tuple`/`resolve` 只得到 entry 或邻居；没有中央 `gen`。`bash scripts/run_matrix_tun.sh` 是旧离线包的 TUN：client TUN → entry/middle/exit → exit TUN → HTTP，运行时没有 controller/registry；离线 `gen` 仍知道全局。`bash scripts/run_matrix.sh` 是 echo 版：离线 `matrixlab gen` 生成每个参与者的文件；运行时 client 只读 entry 地址 + 3 把 key，不经过 controller/registry；relay 只读自己的下一跳。实测 100/100 回包。gen 是离线 setup，知道全局；运行时没有中央。配对使用 **3 个 AS 的 2-of-3 seed share**：任意 2 个 AS 可以恢复 seed 并发布矩阵；单个 AS 不知道；board 只拿到矩阵的临时公钥，不拿 seed，也不拿真实 ID。临时公钥用 `Submission{Role,Pub}` 匿名提交，提交里没有 ID/地址/AS/client 身份；`CombineSeed` 会先校验每个 share 的 commit。

**注意**：当前 shuffle 是模拟的 3 次随机置换，不是 Neff 证明；没有真实门限解密。单进程的 `buildTest` 只是测试 harness，已不导出；`cmd/torpathsim` 走 `BuildBlind`，只接受临时公钥，测试确认矩阵里没有 ID/地址/AS。真实 UDP 还没接。

### 关于“又造一个知道全局的人”

- **relay registry 知道所有 relay 的 ID/地址/长期公钥是正常的**：它只是目录，Tor consensus 也是公开的；
- 不能让它知道 **临时公钥属于谁**，也不能让它知道 **哪个 client 用了哪条路径**；
- 所以临时公钥必须和身份解耦、匿名提交；矩阵/公告板只存临时公钥；
- 当前 `BuildBlind` 是这个方向的最小代码；`buildTest` 是未导出的测试 harness，不能当成最终信任模型。

### 4.3 和 TorPath 的区别

论文 TorPath：

- assignment server consensus group；
- 临时公钥矩阵；
- verifiable shuffle（Neff）；
- 门限/共同解密；
- client 只拿 entry，relay 只拿邻居；
- proof-of-bandwidth commit/reveal。

我们：

- controller 单点随机（真实传输）；
- 3 server 模拟（未接真实传输）；
- 没有 shuffle/门限；
- 计量是双签 + 客户端 grant，不是论文的 coin#/B/R 揭示。

所以**不能说实现了 TorPath**。

---

## 5. 加密、身份、sessionKey

| 机制 | 用在哪 | 解决什么 | 现状 |
|---|---|---|---|
| X25519 | 握手，封 sessionKey | 每跳密钥只给该 relay | 已接真实传输 |
| AES-256-GCM | 洋葱每层 | 内容机密性/完整性 | 已接 |
| Ed25519 身份文档 | relay 的 X25519 公钥签名 | 防换钥（TOFU） | 已接，非 PKI |
| TLS 1.3 | client ↔ tlsgate | 入口段加密 | 已接 |
| ECH | client ↔ tlsgate | 隐藏 ClientHello/SNI | 已接，自签+insecure |
| per-hop tag | 每跳转发 | 不暴露全局 circuit ID | 已接 |
| seq | 数据帧 | 防重放/重复 | 已接 |

`sessionKey` 是客户端为每一跳生成的 32 B 对称密钥；不是 TLS 会话密钥，也不是长期密钥。

---

## 6. 计量、收据、用量

### 6.1 逐链路双签（真实传输）

每段链路两个半条记录：

```
sender:   link-half-v1|tag|from|to|sender|packets|bytes
receiver: link-half-v1|tag|from|to|receiver|packets|bytes
```

- 各自 Ed25519 签名；
- relay 的 `/links` 暴露自己的半条；
- `/hash?tag=&seq=` 返回带签名的包 hash；
- `cmd/linkaudit` 按 tag 配对、验签、比计数、抽查 hash。

**问题**：两个总数无法区分“丢包”和“多报”；真实传输现在精确比对，有丢包就失败；仿真里有 3σ 容忍，但真传输没有。

### 6.2 客户端签用量（已接真实传输）

- client 每 200 ms 写签名 grant：`session=内层IP`、`node=exit id`、`bytes/packets`、epoch；
- exit 在 SIGTERM 时写签名 claim；
- `cmd/settle` 验双方签名，`paid = min(claim, grant)`。

实测：`grant=398 claim=398 paid=398`；`cmd/settle` demo 用 grant=1000/claim=1500 证明封顶到 1000。

局限：200 ms 间隔、SIGKILL 可能丢最后一次 grant、exit 只在 SIGTERM 写 claim、多客户端 usage 未单独跑。

### 6.3 链

`internal/chain`：

- 注册、质押、结算、争议；
- Ed25519 交易、nonce、唯一 epoch、争议窗口；
- Merkle root/proof；
- 原子出块。

**没接真实传输**：`cmd/chain` 是独立 demo；controller/relay/usage 都不读链；收据不上链。

---

## 7. TLS / ECH

- `cmd/tlsgate`：client ↔ gate 是 TLS 1.3；gate 把固定 1024 B 帧转成 UDP 给 entry；entry 回复再写回 TLS。
- `internal/ech`：生成 X25519/HKDF-SHA256/AES-128-GCM 的 ECHConfigList；gate 写 config，client `-ech-config` 加载。
- 证书是自签（`x509.CreateCertificate` 自己签自己），client 默认 `-tls-insecure`，所以**只加密不认证**。
- TLS 只保护 client→gateway；middle/exit 之间仍是 UDP 洋葱。
- REALITY 没做；ECH 不等于 REALITY。

---

## 8. 脚本矩阵

| 脚本 | 证明什么 | 用到的组件 |
|---|---|---|
| `run_local.sh` | 固定 3 跳 UDP、收据/字节链 | client/relay/sink/audit |
| `legacy/controller` | 旧中央分配，仅作历史参考；不是最终方案 | legacy/registry |
| `run_tun_lab.sh` | client TUN → exit TUN → HTTP | TUN |
| `run_tls.sh` | TLS 1.3 入口 | tlsgate |
| `run_tls_ech.sh` | TLS 1.3 + ECH | tlsgate/ech |
| `run_e2e.sh` | TUN + TLS/ECH + 双签一条龙 | 全部真实传输 |
| `run_multi.sh` | 两个客户端、两个内层 IP、exit 分流 | TUN/relay/links |
| `run_nat.sh` | exit 转发 + MASQUERADE 到假 WAN | TUN/iptables |
| `run_usage.sh` | TUN+TLS/ECH+双签+用量结算 | usage/settle |

独立模拟：

| 命令 | 内容 |
|---|---|
| `go run ./cmd/sim` | 事件仿真：hops/cell/cover/loss/dup/审计 |
| `go run ./cmd/bench` | 多 seed 表格 + CI |
| `go run ./cmd/torpathsim` | 1000 client 临时公钥矩阵 + path lookup |
| `go run ./cmd/chain` | 模拟链注册/结算/争议 |

---

## 9. 状态矩阵

| 能力 | 状态 |
|---|---|
| 真实 UDP 3 跳洋葱 | 已实现，脚本验证 |
| per-hop tag / seq / 反向加密 | 已实现 |
| X25519 + Ed25519 身份绑定 | 已实现（TOFU） |
| TLS 1.3 + ECH 入口 | 已实现（自签/insecure） |
| TUN 数据面 | 已实现（用户命名空间 lab） |
| 双客户端 + exit 按 IP 分流 | 已实现并验证 2 个 |
| exit NAT | 假 WAN 验证；真实公网未做 |
| 逐链路双签 + 挑战 | 已实现；无丢包容忍 |
| 客户端签用量 | 已接入；200ms/SIGTERM 限制 |
| controller 随机 + AS 偏好 | 已实现；client 知道全路径 |
| TorPath 矩阵/path lookup | 模拟；client 只知道 entry；未接真实 UDP |
| 模拟链 | 独立 demo；未接真实传输 |
| 完整 TorPath（shuffle/门限） | 未实现 |
| cover/抗流量分析 | 未实现 |
| PKI/REALITY | 未实现 |

---

## 10. 术语表

- **sessionKey**：客户端为每一跳生成的 32 B 对称密钥，用于该跳洋葱层。
- **tag**：每跳本地随机 64 位转发标识；下一跳会重写。
- **AS**：注册表里的网络归属标签；不是论文里的 assignment server。
- **assignment server**：分布式选路里独立选一跳的服务器。
- **bulletin board**：把三个 server 的选择拼成 ticket 的公告板。
- **telescoping**：逐跳扩展电路，client 只拿密钥、不拿远端身份；已不是主线，原型已删除。
- **TUN**：内核虚拟网卡，读写 IP 包。
- **NAT/MASQUERADE**：exit 把内层私有源地址改成自己的公网地址，记住映射。
- **grant/claim**：客户端签“最多用多少”，节点签“实际交付多少”。
- **Merkle root/proof**：把多条收据压成一个根，争议时证明某条收据在集合里。
- **ECH**：TLS 扩展，加密 ClientHello/SNI；不隐藏 IP。
- **REALITY**：伪装成真实网站的 TLS 握手；不是标准 TLS，也不是 ECH。
- **TorPath**：Ghosh 等人的分布式选路 + proof-of-bandwidth 方案。

---

## 11. 常见误解

1. **“client 自己选路”**：不是。controller 随机分配，client 只是接收并知道完整路径。
2. **“AS 就是多个组织”**：不是。AS 是标签；论文里的组织是 assignment server 组。
3. **“多客户端只支持两个”**：不是硬限制；代码按内层 IP 分流，但只实测了两个。
4. **“链已经接进真实传输”**：没有。`cmd/chain` 是独立 demo。
5. **“telescoping 已经是真的”**：没有；它不是主线，原型已删除。
6. **“NAT 已经能上公网”**：没有。`run_nat.sh` 是假 WAN。
7. **“TLS 有 ECH 就等于匿名”**：不是。证书自签/insecure，且只保护 client→gateway。
8. **“洋葱是 t-of-n”**：不是。是分层加密 + 源路由；t-of-n 是论文里 assignment server 的门限解密。

---

## 11.1 失败模式

| 失败 | 现象 | 当前处理 |
|---|---|---|
| 帧长度错 | relay 丢包 | 丢弃并日志 |
| GCM 校验失败 | relay 丢包 | 丢弃 |
| next hop 不匹配 | relay 丢弃 | 丢弃 |
| UDP 丢包 | 收不到 | 由两端 TCP/QUIC 处理；计费需容忍 |
| relay 挂 | 路径断 | 重新选路（未做） |
| 收据不符 | 审计失败 | 标记/罚没（链是模拟） |

## 11.2 更硬但当前不做的方案

- TEE 计数器：信任硬件，侧信道风险；
- 逐包票据（Orchid/HOPR）：支付与转发绑定，开销大；
- ZK 计量证明：证明计数一致，电路复杂；
- DKG + Neff shuffle：无可信 dealer 的门限解密 + 可洗牌；
- 真实混网/cover traffic：抗时序，延迟高；
- TCP fallback / 多路径；
- 真实链上结算。

这些不是做不到，是当前不做；报告里要写清 trade-off。

## 12. 下一步的选择

1. **把 TorPath 矩阵/path lookup 接进真实 UDP**：
   - 临时公钥匿名提交；
   - 矩阵 + path lookup；
   - client 只连 entry。
2. **真实 AS shuffle/门限**：
   - Neff shuffle / 门限解密；
   - 去掉单进程 builder。
3. **链接入**：
   - controller 读链上注册；
   - 结算/争议用真收据 Merkle root。
4. **真实公网出口**：
   - exit 在真实网卡上 NAT/转发，或用户态 TCP 代理。

当前建议：先做 1，因为它直接替换“client 知道三跳”的数据面；2 和 3 再往后。
