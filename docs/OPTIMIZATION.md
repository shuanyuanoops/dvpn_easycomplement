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
