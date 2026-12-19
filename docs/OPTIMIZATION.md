# 优化总表（先简版，后面慢慢加）

原始更新时间：2026-12-11；后续身份章节补记至 2026-12-14。本文是优化与身份轮换设计记录，不是当前状态总表；其中“未实现”项需以最新 Stage 文档和源码复核。当前阶段入口：`docs/STAGE4B_STAGE5_HANDOFF.md`。

## 1. 这次发现的字节问题

一次 HTTP 测试：

```text
IP payload 去程        398 B / 6 包
L1 去程 WireBytes      950 B
IP payload 回程        1286 B / 6 包
L1 回程 WireBytes      1646 B
```

去程每包多 92 B：

```text
32 B  client 公钥前缀
32 B  Seal 临时公钥
12 B  AES-GCM nonce
16 B  AES-GCM tag
= 92 B/包
```

6 包就是 552 B；398 + 552 = 950。

回程每包多 60 B（没有 client 公钥前缀）：

```text
32 + 12 + 16 = 60 B/包
60 × 6 = 360；1286 + 360 = 1646
```

注意：950 不是完整线上字节。外层帧仍是 1200 B/包，还有 header、MAC、padding、TLS/UDP 开销。

## 2. 根因

- client/exit 每个数据包都重新做一次 X25519 `Seal`；
- 每包都带临时公钥；
- 去程每包还带 client 公钥；
- 外层固定 1200 B padding；
- 逐跳 MAC/header 保留。

## 3. 已做：Session 级 AEAD

- 首包做一次 session init/ack；
- 之后每包只用 session key + nonce + tag；
- 去程每包 92 → 28 B；
- 回程每包 60 → 28 B；
- forward/reverse key 分开；
- nonce 用 seq，防重放；
- AAD 绑定 session/epoch/direction；
- MAC/L1/审计/结算不变。

实测：

```text
去程 950 → 566 B
回程 1646 → 1454 B
```

但外层帧还是 1200 B，所以**线上字节还没真正降**；这一步只降了 inner/L1 WireBytes。

## 4. 待做：概率型 Padding

- 固定 1200 B 改成候选长度；
- 滑动窗口统计包长；
- 概率抽样，保留长度重叠；
- 固定 1200 B 作为回退；
- TLS 流要加长度前缀，UDP 用 datagram 长度；
- 统计 PaddingBytes / PaddedFrames / 最终帧长度分布。

目标：在保留一定包长隐藏的同时，降低平均线上字节。

## 5. 暂缓

- Data Batch（多个 IP 包合成一次 AEAD）；
- 缩短逐跳 MAC；
- 删除/压缩 header；
- 定时换路/Session 重建。

## 6. 需要的统计结构

```text
IPBytes
InnerBytes
CryptoOverhead
SessionHandshakeBytes
PaddingBytes
PaddedFrames
FrameBytes
FrameSizeHistogram
ReceiptBytes（控制面，单独）
```

不要把这些重复相加，也不要混入 L1 结算口径。

## 7. 测量方式

用相同拓扑/请求/包序列比较：

```text
A 基线：逐包 Seal + 固定 1200
B Session AEAD + 固定 1200
C Session AEAD + 概率 Padding
```

每组记录：

- IPBytes；
- L1 WireBytes；
- 每包 crypto overhead；
- PaddingBytes；
- 最终 frame bytes；
- 包长分布；
- 延迟。

## 8. 当前结论

- 最大浪费是“每包重新握手”，不是 AES-GCM 本身；
- Session AEAD 已去掉 64 B/包（去程）和 32 B/包（回程）；
- 下一步概率 Padding 才影响实际线上 1200 B；
- 不能把 L1 WireBytes 当成线上字节；
- 物理交付仍然不在优化范围内。

## 9. 已做：Session 级 AEAD 实测

- 去程 `950 → 566 B`（6 包，398 IP payload）；
- 回程 `1646 → 1454 B`（6 包，1286 IP payload）；
- 每帧 AEAD 开销 `92/60 → 28 B`；
- Session init/ack 一次性 `2400 B` 线上（194 B inner）；
- 短连接不划算，长连接会摊薄。

## 10. 已做：概率型 Padding + 可变帧

策略：

- 候选 256/512/768/1024/1200；
- 滑动窗口统计 inner 长度；
- `P(T|L) = q(T) / sum(q(T') for T' >= L)`，T < L 概率为 0；
- 平滑、更新步长上限、概率上下限；
- 默认 `crypto/rand`，测试可用 seed；
- 固定 1200 回退。

传输：

- UDP 用 datagram 长度；
- TLS 用 2 B length prefix（fixed 模式保留）；
- MAC 绑定实际 frame length，padding 必须为 0；
- 截断/追加/改 padding 都失败。

20 请求 / 120 数据帧实测：

```text
Forward fixed frame 144000 B -> probabilistic 约 52700~58700 B
每链路降低约 55~63%
Forward padding 126560 -> 41312 B
平均 forward frame 1200 -> 489.6 B
```

L1 inner bytes、receipt、auditor、settlement 不变；padding 只影响外层 frame。

## 11. 现在的结论

- 最大收益来自“每包重新握手” → Session AEAD；
- 第二收益来自“固定 1200 padding” → 概率 Padding；
- 下一步才考虑 Data Batch；
- 不能把 L1 WireBytes、frame bytes、TLS record bytes 混在一起；
- 物理交付仍不证明。

## 12. Session init/ack 的 2400 B 组成

2400 B 不是 X25519 本身，而是两个固定 1200 B 控制帧：

```text
session-init 1200
session-ack  1200
```

每个 1200 B：

```text
51 B   认证头/帧头/MAC
97 B   inner（init/ack）
1052 B padding
```

其中 X25519 只贡献计算和 32 B 公钥/32 B nonce/32 B proof 等字段；2400 B 主要是
控制帧固定长度 + padding。后续可把 init/ack 改为短控制帧/变长，能把 2400 B 降到
几百 B。

## 13. 身份解耦与定时轮换（设计，未实现）

更新时间：2026-12-14。本节只记录设计方向，当前 P1 仍由编排脚本把
`grant-*.json` 分发给节点；下面的 payload 内交换是后续替换方案。

### 13.1 两类身份

- **网络身份**：链路 X25519 临时公钥、`prev/next` 地址、按位置派生的
  per-link MAC key。普通 relay 只需要自己的和相邻节点的网络身份。
- **链上身份**：节点注册时使用的长期 Ed25519 公钥（relay 用 receipt pub，
  exit 用 X25519 exit pub）、client 的签名公钥、budget subject。它只用于
  grant/claim/report/settlement 的绑定。

两者不必相同，也不需要在每个 relay 处合并成一张全局表。普通 relay 只知道
“我这个位置的链上身份 + 我这条 grant”，不需要知道整条路径所有节点的链上
身份；链上身份的全集只需要注册节点（chaind registry）和付款方（client）
知道。

### 13.2 一次交换，后续复用

目标流程：

1. Session 建立阶段，client 在加密 payload 里加入自己的链上身份信息
   （签名公钥、budget subject、grant/付款意图）；该记录用 session AEAD
   加密，AAD 绑定 `session/epoch/direction`，nonce 防重放。
2. 各节点在 reverse 方向把自己的链上身份（node id + receipt pub）和已接受
   的 grant hash 传回 client。reverse 记录同样受 AEAD/MAC 保护，并绑定
   对应的 forward grant。
3. 双方只需交换一次；后续帧可以用短 handle（如 `node_slot` 或 grant hash
   前缀）引用，不再重复携带完整身份。
4. client 用收到的节点链上身份签 pre-session grant；节点在转发前校验
   grant 的 `session/node/link/direction/epoch/max_bytes/price/expiry/nonce`。

这不是“新增一个中心身份服务”：链上仍只有注册绑定，路径内只做点对点的
加密身份交换。普通 relay 不因此获得目的地址、Flow 五元组或整条路径身份表。

### 13.3 与定时换路同一套设计

定时更新身份信息应与“定时更换链路/Session 重建”共用同一套 epoch 机制：

- 在 epoch 边界前建立新身份（新 X25519/新 receipt key 或新 grant nonce），
  旧身份保留一个 overlap 窗口；
- 新 grant 使用更高的 `grant_version`，只能增大 cap / 延长 expiry，不能
  追溯缩小已接受额度；
- 旧节点在 overlap 窗口内仍可用旧 grant 结算已确认的字节，窗口结束后
  chaind 拒绝旧 grant 的新 settlement；
- 路径切换与身份切换必须一起完成，不能在旧 Session 中途只换其中一项；
- 轮换事件记录为公开摘要（旧/新 node id、生效 epoch、overlap），不上链
  任何 payload 或地址。

### 13.4 当前边界

- 本节未改数据帧格式，也未实现 payload 内身份交换；
- P1 的 grant 分发目前由 `scripts/run_matrix_dist.sh` 在 Session 前完成，
  是“client 只签一次、节点提前拿到 cap”的工程近似；
- 定时轮换仍属于优化项，不影响 P2 的 receipt 状态机。


## 14. Root / Session signing key 两层身份（设计，未实现）

### 14.1 四类 key 先分清

```text
RootSigningKey    长期，离线/钱包；只做 ClientBinding、授权 session key、撤销
SessionSigningKey 短期，签 Grant/Claim；按 Session 或 epoch 轮换
SessionAEADKey    X25519，网络会话加解密（internal/handshake）
ReceiptKey        Ed25519，BatchReceipt/Claim/NodeReport 的节点身份
```

“Session Key”不能笼统使用；前两者是签名身份，后两者分别是网络密钥和节点密钥。

### 14.2 最小结构

```text
ClientBinding  { Client, RootPub, BudgetSubject, Version, CreatedAt, RevokedAt }
SessionKeyCert { Version, Client, RootPub, SessionPub, BudgetSubject,
                 Session, Epoch, NotBefore, Expiry, Nonce, RootSig }
Grant          { ..., ClientPub = SessionPub, RootPub, SessionKeyHash }
SessionKeyRecord { CertHash, Client, SessionPub, Session, Epoch,
                   Expiry, RegisteredAt, RevokedAt }
```

`RegisterGrant` 必须校验：Grant 签名者 == cert.SessionPub；cert 的 root 签名、cert hash、scope（Client/Session/Epoch/Budget）与 Grant 一致；Grant expiry ≤ cert expiry；cert 未撤销。

### 14.3 撤销/轮换语义

- 撤销只拒绝该 SessionKey 未来签的新 Grant；已注册 Grant 和已产生证据仍按原 expiry 结算。
- SessionKey 在 epoch 边界前轮换，旧 key 保留 overlap 窗口；与定时换路共用 epoch 机制。
- 一个 Client 可以有多把 SessionPub；一把 pub 只能属于一个 Client（`PubOwners` 已实现）。
- Root 轮换需要旧 root 或治理签名；本期不实现。

### 14.4 兼容性

- 现有 Grant 没有 `RootPub/SessionKeyHash`，先保留为 legacy 单层模式；新 Session 可逐步切换。
- 不改数据帧；只改 Grant 注册、chaind 状态和 CLI。
