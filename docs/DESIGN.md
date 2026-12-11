# dVPN 完整设计（当前实现，以此文为准）

更新时间：2026-12-09。  
状态：**课程原型**，不是生产 dVPN，也不是匿名网络。

## 0. 一句话

3 个 relay 位置的路径，client 的 payload 只加密给 exit；TLS 1.3+ECH 只保护
client→gateway；链只做注册/质押/usage 结算，不做传输。

```text
client TUN
  -> TLS 1.3 + ECH + leaf pin -> matrixgate
  -> UDP -> pos0 -> pos1 -> pos2(exit)
  -> exit TUN -> HTTP/dest
```

## 1. 角色和信任边界

| 角色 | 看到什么 | 看不到什么 |
|---|---|---|
| client | 自己的 TUN/IP、entry 地址、exit 临时公钥、自己的 key | pos1/pos2 的地址/身份 |
| matrixgate | client 的 TLS 连接、客户端 IP、1200 B 密文帧 | IP 包明文 |
| pos0 (entry) | gateway 的 UDP 地址、pos1 地址、密文 | exit、dest、payload |
| pos1 (middle) | pos0/pos2 地址、密文 | client、dest、payload |
| pos2 (exit) | pos1 地址、dest、payload 明文 | client 真实 IP、完整路径 |
| VCA | root/leaf 签发 | 流量 |
| DHT | 临时公钥、加密 submission、矩阵 | 私钥、明文 IP、payload |
| chaind | 注册、质押、usage 结算/hash | payload、目标、原始 grant/claim |
| dest | exit 的公网 IP；如果 HTTPS，内容端到端加密 | client 真实 IP |

- client 直接对话的是 **matrixgate**，不是 pos0。
- gateway 终止 TLS/ECH，把帧用 UDP 转给 pos0。
- TLS 只保护 client↔gateway；gateway→relay、relay↔relay 是 UDP。
- exit 是 payload 的信任边界；如果应用是 HTTPS，exit 只看到 HTTPS 密文。

## 2. 密钥

| key | 谁有 | 用途 |
|---|---|---|
| client X25519 | client | exit 回程加密给 client |
| exit X25519 | exit 有私钥；client 有公钥 | client 去程加密给 exit |
| gateway TLS leaf + key | gateway | TLS 1.3/ECH；client 用 leaf SHA256 pin |
| VCA root | 测试环境 | 签发 gateway leaf；视为完全可信，不做撤销/轮换 |
| client usage Ed25519 | client | 签 usage.Grant |
| exit usage Ed25519 | exit | 签 usage.Claim |
| chain relay Ed25519 | relay/operator | 注册/质押交易签名 |
| DKG shares | 3 个 AS | 2-of-3 门限解密 |

`node = hex(exit X25519 公钥)` 只是公钥的十六进制，不是私钥。

## 3. Setup：DKG + 加密提交 + Neff shuffle + 矩阵

代码：`internal/threshold`、`internal/setup`、`cmd/matrixlab`。

### 3.1 每个 participant 自己生成临时密钥

`matrixlab init`：

- client/relay 各自生成 X25519 临时密钥；
- 私钥只在本机；
- 公钥通过随机 token 提交，不带 id/label/地址。

### 3.2 DKG

现在是 3 个独立进程的网络 DKG：

- `cmd/dkgd`：每个 AS 一个进程，长期 Ed25519 身份，只持有自己的 share；
- `cmd/dkgctl`：协调者只转发签名 envelope，不组装 share；
- 每轮 deal/response/justification 都签名并绑定 session/config/sender/recipient；
- 完成后每个 AS 写自己的 share（0600），public transcript 写 commits/QUAL；
- `cmd/dkgexport` 把网络 DKG 的 public transcript/share 转成 `dkg.json` + `as-shares/*`；
- `publish` 只拿 public DKG，通过两个 `asnode` 的 `/partial` 取带 DLEQ 的 partial；
- `cmd/verifier` 独立验证 2-of-3、DLEQ、Neff proof、partial combine、矩阵。

限制：

- 1 个 AS 离线时，kyber justification 会让缺失索引的 share 在传输中可被被动
  协调者拼出；在线 AS 的私有 share 不离开进程，但这是 DKG 的信任细节；
- dkgd/asnode 仍是本地 HTTP，无 mTLS/认证/限流。

### 3.3 提交加密

participant 把 32 B 临时公钥拆成两段 16 B：

```text
C1_j = r_j G
C2_j = M_j + r_j Y
```

两段作为一条 submission：

```text
subc:<random-token>  client
subr:<random-token>  relay
```

DHT key 不含 id/label。

### 3.4 Neff shuffle

`internal/threshold/shuffle.go`：

- 用 kyber `SequencesShuffle` 对两段做同一置换；
- 同一 submission 的两段不会被拆开；
- 输出重随机化密文 + Neff proof；
- `VerifyShuffle` 通过才继续；
- 证明写 `shuffle-proofs.json`。

### 3.5 2-of-3 门限解密

- 每个 AS 算 `s_i*C1`；
- 任意 2 份 Lagrange 合并得到 `rY`；
- `M = C2 - rY`；
- `M.Data()` 还原 16 B 段，拼回 32 B 公钥；
- 1 份 share 解不出。

### 3.6 矩阵选择约束

`matrixlab init` 现在带公开 relay 元数据：

```text
AS, online, stake, max_paths, max_bytes, price
```

`BuildMatrixConstrained` 过滤：

- online；
- stake >= min-stake；
- capacity > 0；
- 同一行 AS 两两不同；
- 行内 pub 不重复；
- 每 relay 全矩阵出现次数 <= reuse-cap。

无法满足时返回错误，不静默复用/超 cap。矩阵 JSON 带
`relay_metadata`、`relay_selection` 证据。

限制：

- 元数据是明文自述，未和 chaind registry 绑定，可被 DHT 写入者替换；
- AS/stake/capacity 和临时 pub 并列发布，可跨 epoch 关联运营者；
- `max_paths/max_bytes` 的运行时准入 helper 已有，但 relay 运行时拒绝/reroute
  还没接；当前是 fail-closed 选路，不是运行时拒绝。

### 3.7 矩阵和 path lookup

- 解密后的 pub 分 client/relay 池；
- `setup.BuildMatrixSeeded` 生成矩阵行：
  ```text
  client_pub | pos0_pub | pos1_pub | pos2_pub
  ```
- 矩阵只有临时公钥，不写 id/地址/固定职责；
- DHT key `matrix`；
- 每个 participant 从矩阵找自己的 pub，得到邻居 pub；
- `tuple = (owner_pub, to_pub, sealed_ip)`，自己的 IP 用邻居 pub 加密；
- `resolve` 只解 `to_pub == 自己 pub` 的 tuple，得到 entry 或邻居 IP；
- runtime 文件只存整数 position，不存 id/role。


### 3.8 当前矩阵的隐私缺口（重要）

当前 `matrix` 是**公开**放在 DHT 的，`Matrix.MarshalJSON` 会写完整行：

```text
client_pub | pos0_pub | pos1_pub | pos2_pub
```

因此：

- 任何能读 DHT 的人都能看到所有路径的**拓扑**，即使没有真实 IP；
- client/relay 进程加载的是完整矩阵，不只是自己那一行；
- 一旦某个临时公钥被关联到真实节点/客户端，整条路径就暴露；
- 矩阵没有加密；“只含临时公钥”不等于“不泄露路径”。

当前实现**没有**做到“每个人只能读自己的邻接信息”。这是隐私部分的主要未完成项。

### 3.9 矩阵构建没有实现的约束

`BuildBlindSeeded` 目前只做：

- 从 client/relay 池随机选三个 relay；
- 拒绝同一行内 pub 重复；
- 打乱行顺序。

它**没有**：

- AS 多样性；
- 节点在线状态；
- 质押状态；
- 路径之间是否允许共享 relay 的控制；
- 节点容量/限流；
- 真实身份/地址绑定。

这些约束需要 registry/chain 提供元数据，并在矩阵构建前过滤；当前 `chaind` 和矩阵构建没有连接。


## 4. 数据面

### 4.1 去程

1. client TUN 读一个 IP 包（明文）；
2. 首包做一次 session init/ack；之后用 session key 做 AEAD（28 B/帧）；
3. 不再每包带 client 公钥/临时公钥；
4. 通过 TLS 1.3 + ECH 发给 matrixgate；
5. gateway 解 TLS，拿到 exit 密文，UDP 给 pos0；
6. pos0/pos1 按 runtime next 地址转发，不 peel；
7. exit 用自己私钥解出 IP 包，写 exit TUN；
8. exit TUN 转发到 HTTP/dest。

### 4.2 回程

1. exit TUN 读回复；
2. 用 client 临时公钥加密；
3. 沿 prev 回 pos1/pos0；
4. gateway 套 TLS；
5. client 解 TLS + exit 回复密文，写回 client TUN。

### 4.3 逐跳 MAC

每条 relay 链路加 HMAC-SHA256 认证，不是 onion：

```text
X25519(本地, 邻居) -> HKDF(session, epoch, position, direction) -> MAC key
```

- 6 个方向 key：L0/L1/L2 的 forward/reverse；
- 数据帧/控制帧都带 MAC；
- 每跳先验 MAC，再 peel/forward/签 receipt；
- 概率型 Padding 可选候选 256/512/768/1024/1200，TLS 用 2 B 长度前缀；
- MAC 绑定实际 frame 长度，padding 必须为 0；
- MAC 失败不更新 clientAddr/receipt cache/lastClientPub；
- 帧布局：旧 23 B 头 + 32 B MAC + inner，1200 B 仍兼容。

限制：

- 外层 1200 固定可切到概率 Padding，但长度隐藏不完美；
- MAC 是相邻 hop 的对称认证，不是第三方签名；恶意相邻 hop 能伪造该链路；
- 不隐藏 type/tag/seq/长度；
- 反向 reply 的 seq=0，没有反向 anti-replay window（数据帧有）。

### 4.4 TLS/ECH/pin

- `cmd/matrixgate` TLS 1.3 listener；
- ECH 用 `internal/ech`；
- VCA 签发 leaf；client `-tls-pin` 校验 leaf SHA256；
- pin 不对就断开；
- CA 视为完全安全，不做撤销/轮换。

### 4.5 双向数据与连接生命周期（设计，未实现）

回程不是“重发之前的数据”。HTTP 场景：

- 去程：client 的请求；
- 回程：网站新生成的响应，网站是这一方向的数据源；
- 只上传时回程只有 TCP ACK；下载时回程是主要数据。

所以去程/回程是两个方向，不是同一批数据的重放。当前只计去程；双向需要每方向
独立 link_id/seq/receipt，回程由 client/pos0/pos1 签收，可分别定价。

连接不是一包一连接。应设 session_start、max_duration、max_bytes、
soft_threshold=50%；到 50% 通知 AS/client/exit，选合适时间重建；旧连接 drain
in-flight，新连接用新 session/keys，避免双计费。DKG 不需要每次连接重建；DKG 按
epoch/AS 集变化，session key 可按连接派生。

## 5. usage 计量

### 5.1 client

- 只统计成功交给 transport 的帧；
- 计的是接收方实际收到的 `len(inner)` wire bytes，不是 TUN IP 包长度；
- 只统计去程；
- 每 100ms 写 Ed25519 签名 grant：
  ```text
  session, client, node, epoch, bytes, packets, pub, sig
  ```

### 5.2 exit

- 用实际收到的 `len(inner)` 统计 wire bytes/包数；
- 只统计去程；
- 每 100ms 写 Ed25519 签名 claim；
- SIGTERM 写最终 claim。

### 5.3 结算

```text
paid = min(claim.bytes, grant.bytes)
amount = paid * price
```

- exit 多报被 grant 封顶；
- 不是逐包证明；
- 逐链路 receipt 已作为证据，但结算仍只给 exit；pos0/pos1 没有独立付款；
- 丢包/重复包无法精确判定。


### 5.4 计量缺口与重构方向

在最小闭环之前，只有：

```text
client grant（累计字节/包）
exit claim（累计字节/包）
paid = min(grant, claim)
```

它不能回答：

- 哪个包被谁丢弃；
- entry/middle 是否真的转发；
- 总包数相同但具体包重复/替换；
- 网络丢包还是节点故意丢包；
- 哪个链路该负责。

因此计量不能只停在 grant/claim。建议分四层：

1. **协议检查**：帧长、AEAD、seq、重放、下一跳、额度；
2. **链路对账**：每条链路独立 `SEND/RECEIVE/ACK`，接收方签名确认；
3. **审计**：批次 Merkle root + 随机挑战 + 冲突证据；
4. **结算**：只对已确认交付计费；未确认先挂起；明确作弊证据才罚没。

关键原则：

- 丢包 ≠ 作弊；
- 签名只证明“签了某个数”，不证明数是真的；
- 逐链路 ID/摘要不能用全局 cell hash，否则跨跳可关联；
- 2-of-3 门限解密 ≠ 2-of-3 匿名性；
- publish 不再持有 share；2-of-3 partial 由独立 AS HTTP 提供，DLEQ 由 verifier 检查。
- 网络 DKG 已是 3 个 dkgd 进程；但 1 个 AS 离线时 justification 会让缺失 share 在传输中可被拼出。
- 2 个 AS 合谋仍可解密，这是 2-of-3 的信任假设。

优先级：逐链路 seq + ACK > 每跳独立计数 > Merkle/随机挑战 > 争议规则 > TEE/ZK。


### 5.5 已实现的最小闭环（wire bytes + 审计绑定）

当前已经实现并验证：

- 三条链路独立：`matrix/0` client→pos0，`matrix/1` pos0→pos1，`matrix/2` pos1→pos2；
- 每条链路独立 seq，不使用全局 cell hash；
- 计的是 `len(inner)` 的实际 wire bytes，不是 sender 声明的 metered；
- client grant/exit claim 与 L0/L1/L2 receipt 用同一 wire bytes 口径；
- 每个 client/relay 一把独立 Ed25519 receipt key；
- 每收到一个数据帧，接收方签一条 receipt：
  `session, link_id, seq, bytes, packets, sender_pub, receiver_pub, sig`；
- 发送方验证签名、link_id、seq、bytes 后写 JSONL；
- receipt 丢失时，sender 发 `TypeReceiptQuery`，receiver 从缓存重发；
- `cmd/metercheck` 独立校验三条 ledger：签名、重复、序号、跨链路 pub 衔接、
  总 bytes/packets；
- `cmd/auditor` 读 grant/claim，验证两者的 Ed25519 签名和 totals，
  并要求 `L0.sender == grant.receipt_pub`、`L2.receiver == claim.receipt_pub`；
- chaind 要求 auditor 签名、grant/claim hash、node/epoch/session、
  amount == bytes * price、audit hash 单次使用；
- `scripts/run_matrix_dist.sh` 实测 L0/L1/L2 都是 6 包 / 950 wire bytes，
  grant/claim/audit/settlement 950。

限制：

- 这是**每帧一条 receipt**，不是 batch/Merkle；
- forward/reverse 都计量；
- 计费口径是 wire bytes（内部密文 cell），不是 IP payload；
- 没有用 receipt 做链上逐跳付款；链上只结算 exit 的 grant/claim；
- 逐跳 MAC 已加；但 MAC 是相邻 hop 对称认证，恶意相邻 hop 仍能伪造该链路，且不能归因到第三方；
- receipt 公钥作为公开 metadata 发布，会把 X25519 临时公钥和 receipt 公钥关联；
- sender 只能证明“我收到下游签名确认”，不能证明 exit 真的交付给 dest；
- 没有可信第三方观察者时，仍无法在所有情况下区分网络丢包和接收方故意不确认。

### 5.6 L1 Batch / 双向 / Exit 计量（已实现）

当前实现已升级到 `docs/L1落地方案.md` 的 Stage 1-7：

- `Direction = FORWARD/REVERSE`，双向独立 seq/batch/receipt/ledger；
- `BatchReceipt`：tag/epoch/batch_id/direction/session/flow/link_id/seq 范围/
  accepted frames/bytes/bitmap/payload hash/receiver sig/sender countersig；
- Batch 阈值 256 帧或 100ms，低流量定时关闭；
- Flow/Session 状态和 per-flow/per-direction counters；一个进程仍只有一条
  circuit，多 flow 隔离在计量层，路由层未重写；
- ExitMeter 四类数据：Authorized/AcceptedIPForward/AcceptedIPReverse/
  Egress/Ingress；与 L1 wire bytes 分开，不取 min、不相加；
- Auditor 分开验证 forward/reverse batch；exit meter 作为单独 evidence，
  不改变 L1 totals/settlement；
- chaind 结算方向独立，幂等键 `(session,node,epoch,direction)`；reverse 需要
  client-signed ReverseGrant；
- `internal/chainadapter` 抽象 + LocalHTTPAdapter，tx id/status/timeout；
- `internal/observer` 只有接口/签名报告，不参与结算。

仍有限制：

- L1 只证明接收进程接受；双签不能防双方合谋；sender countersign 不是发送前
  pre-commitment；
- ExitMeter 是 exit 自报；`Egress/Ingress` 是 TUN 本地收发，不是物理网卡/网站证明；
- 反向只审计/结算，未与 forward 的 grant/claim 合并；
- 没有 Merkle，只有 hash-chain payload commitment；
- 没有 per-hop 匿名 tag 轮换；
- Observer 网络/采样/质押未实现；
- 一个进程仍一条 circuit。

### 5.7 Evidence Collector 与 Observer

- Evidence Collector 是 Auditor 内部模块（`cmd/auditor serve`），接收节点签名的
  BatchReceipt/ExitMeter/SessionEvent/Manifest；应用层 Ed25519 请求签名、
  nonce/timestamp、RequestID 幂等、注册节点 pub 校验；JSONL 持久化。
- Session Manifest：**open 在发数据前**登记（grant hash、预期节点/六条方向链路/
  映射/截止；claim hash 为空），发 Session START，然后才发数据；final 在关闭时
  登记 claim hash 和实际范围；Auditor 用它判断缺失。
- Auditor 输出 `CONSISTENT/INCOMPLETE/CONFLICT/UNVERIFIED`，不是 PASS；
  `settlement_eligible=false`。
- Independent Observer（`cmd/observer`）独立进程，读 Exit TUN 和公网接口的
  sysfs kernel counters，按窗口生成签名报告；两个观测点分开，不混加。
- 主脚本会在 exit TUN 建立后、HTTP 前启动 Observer，报告经
  `-observer-report`/`-observer-pub` 进入 Auditor；evidence audit 显示
  `observer=OBSERVED`。
- Auditor 用 `-observer-pub` pin 验 ObserverReport；报告只进入证据审计 findings，
  不改变结算金额/资格。
- 关键审计摘要：`audit_summary_hash`（evidence-audit 文件 SHA256）作为
  client-signed 字段进入 forward/reverse settlement，chaind 持久化；原始证据不上链。

限制：

- Collector 只验证节点提交的证据，不是独立观测；节点不交就看不到。
- Observer 是 sysfs 接口级计数，不是包捕获；不能关联到 session，也不证明网站收到。
- 没有 TLS/HTTPS 监听；应用层签名认证；部署时需在前面加 TLS。
- Observer 的 public 接口在 netns 测试里用 `lo`，真实部署应换真实 egress；
  Observer 仍是接口级、无 session 关联。
- Observer 离线不影响转发/结算；Observer 报告不是结算输入。



## 6. 链

`chaind` 是**单进程模拟账本**，不是共识链：

- `POST /register`：节点注册/质押；
- `POST /settle`：usage 结算（bytes/packets/amount/grant hash/claim hash）；
- `GET /state`、`GET /health`；
- JSON 持久化，重启可读。

上链：

- relay 注册/质押；
- usage 结算结果；
- 可选 CA 指纹。

不上链：

- payload；
- 目标/SNI；
- 原始 grant/claim；
- 逐包日志；
- 临时公钥/矩阵。

真链建议：EVM L2（Base 或 Arbitrum），按 epoch 批量结算，链上只放
registry/stake/settlement hash/amount；先 Base Sepolia/Arbitrum Sepolia。


当前建议：**Base Sepolia → Base**，同时保留 Arbitrum 适配能力；不要现在发
原生 token，先用 USDC/测试稳定币。ChainAdapter 接口要返回 tx id/状态，不能
把 RPC 成功当最终结算。


## 7. 代码目录

### 主路径

| 目录 | 作用 |
|---|---|
| `internal/threshold` | DKG、门限 ElGamal、Neff shuffle、门限解密 |
| `internal/setup` | participant、tuple、resolve、矩阵构建 |
| `internal/torpath` | blind matrix / AS share 辅助 |
| `internal/matrix` | 运行时文件 |
| `internal/dhtnet` | 真实 UDP DHT |
| `internal/transport` | UDP/TLS FrameConn、ECH、pin |
| `internal/tun` | TUN 设备 |
| `internal/usage` | grant/claim/settle |
| `internal/linkmeter` | 双向 batch receipt/Flow/Session/审计 |
| `internal/exitmeter` | Exit 四类本地计量 |
| `internal/chainadapter` | 链适配器抽象 + local HTTP |
| `internal/observer` | Observer 报告/sysfs 计数/HTTP/存储 |
| `internal/evidence` | 证据收集、Manifest、证据审计 |
| `cmd/observer` | 独立 Exit Observer |
| `cmd/evidence-uploader` | 有界队列证据上报 |
| `internal/torpath/selection.go` | AS/质押/在线/容量/reuseCap 约束 |
| `cmd/asnode` | 单 share AS HTTP partial + DLEQ |
| `cmd/verifier` | 独立 DKG/Neff/DLEQ/矩阵验证 |
| `cmd/auditor` | L1 batch + exit meter + evidence/observer 审计 |
| `cmd/metercheck` | 独立验证三条链路 ledger |
| `internal/vca` | 虚拟 CA |
| `internal/chainstore` | chaind 状态/校验/持久化 |
| `internal/ech` | ECHConfig 生成 |
| `internal/frame` | 1200 B 偏移/固定帧 |
| `internal/handshake` | X25519 seal/open |
| `cmd/matrixlab` | init/publish/tuple/resolve/dkg/relay/client |
| `cmd/asnode` | AS share HTTP |
| `cmd/verifier` | 独立验证 |
| `cmd/auditor` | 独立审计 |
| `cmd/matrixgate` | TLS 1.3 + ECH 网关 |
| `cmd/dhtnode` | DHT 节点 |
| `cmd/chaind` | 模拟链服务 |
| `cmd/chainclient` | 注册/结算客户端 |
| `cmd/settle` | 本地 grant/claim 校验 |

### 仿真/旧路径

| 目录 | 作用 |
|---|---|
| `internal/sim` | 事件仿真 |
| `internal/audit` | 审计/outlier |
| `internal/circuit` | 旧电路模型 |
| `internal/onion` | 旧三层 onion |
| `internal/link` | 双签链路收据 |
| `internal/receipt` | 收据/签名 |
| `internal/merkle` | Merkle root/proof |
| `internal/chain` | 旧模拟链 demo |
| `internal/identity` | 旧 TOFU 身份 |
| `internal/privacy` | 仿真隐私指标 |
| `internal/dht` | 进程内 DHT |
| `legacy/` | 旧 client/relay/tlsgate/sink/controller/registry/scripts |

## 8. 运行

```bash
bash scripts/run_matrix_dist.sh   # 主路径：DKG+shuffle+TLS/ECH+usage+chaind+TUN
bash scripts/run_dht.sh           # DHT bootstrap/join put/get
go test ./...
```

## 9. 明确没做

- 网络 DKG 已是 3 个 dkgd 进程；1 个 AS 离线时 justification 的信任细节仍需处理；
- publish 不再持有 share；但 AS `/partial` 无认证/TLS/限流；
- 2-of-3 的 DLEQ 已校验；2 个 AS 合谋仍可解密；
- 选路元数据未认证，relay 运行时拒绝/reroute 未接；
- chaind 不是共识链；
- TLS 只保护 client↔gateway；
- relay 之间 UDP；
- usage 结算仍只到 exit；逐链路 receipt 已有，但还没有用于逐跳付款；
- receipt 已升级为 batch；payload commitment 是 hash-chain，不是 Merkle；
- 没有 cover traffic/抗流量分析；
- 没有真链、没有真 USDC 结算；
- 没有 CA 撤销/轮换（CA 视为完全安全）。
