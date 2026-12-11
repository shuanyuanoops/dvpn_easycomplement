# 优化总表（先简版，后面慢慢加）

更新时间：2026-12-11。只记录“查到了什么、改了什么、还剩什么”。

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
