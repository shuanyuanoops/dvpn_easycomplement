# usage 到底在计什么

## 1. 谁和谁说话

```text
client  --TLS 1.3 + ECH-->  matrixgate  --UDP-->  relay pos0 -> pos1 -> exit
```

- client 直接对话的是 **matrixgate**，不是 relay pos0；
- matrixgate 终止 TLS，然后把 1200 B 密文帧转成 UDP 给 pos0；
- pos0/pos1 只转发密文；
- exit 解出 IP 包，写 exit TUN。

所以 TLS 只保护 client↔gateway；gateway→relay 和 relay 之间是 UDP。

## 2. 什么是明文、什么是密文

client 侧：

1. TUN 给出一个 IP 包，这是**明文**；
2. client 用 exit 的 X25519 临时公钥加密它，得到**第一层密文**；
3. 密文前面带上 client 自己的 X25519 临时公钥；
4. 整个 1200 B 帧再被 TLS 加密一次，发给 gateway。

gateway 侧：

- 解开 TLS，拿到里面的 1200 B 帧；
- 帧里仍然是 exit 密文，gateway 解不开；
- 原样通过 UDP 发给 pos0。

relay 侧：

- pos0/pos1 只看到 exit 密文，转给下一跳；
- exit 用自己的 X25519 私钥解开，得到 IP 包明文；
- exit 把 IP 包写进 exit TUN。

回程：

- exit 用 client 的 X25519 公钥加密回复；
- pos1/pos0 只转发；
- gateway 再套 TLS；
- client 解开 TLS 和 exit 回复密文，写回 client TUN。

## 3. 有哪些 key

| key | 谁有 | 用途 |
|---|---|---|
| client X25519 临时私钥/公钥 | client | exit 回程加密给 client |
| exit X25519 临时私钥/公钥 | exit / client 只知道公钥 | client 去程加密给 exit |
| gateway TLS 私钥 + VCA leaf | gateway | TLS 1.3/ECH；client 用 leaf SHA256 pin |
| client usage Ed25519 私钥 | client | 签 grant |
| exit usage Ed25519 私钥 | exit | 签 claim |

`node` 字段是 **exit X25519 公钥的 hex 编码**：

- 它不是私钥；
- 只是把 32 字节公钥写成十六进制字符串；
- client 和 exit 都能从各自手里的 exit 公钥得到同一个 hex；
- 用来让 grant 和 claim 指向同一个 exit。

## 4. 计量规则

client：

- 从 client TUN 读出 IP 包；
- 只统计**成功交给 TLS/UDP transport 的帧**；
- 计的是 IP 包长度 `nn`，不是 TLS 开销、不是 1200 B 帧；
- 只统计去程，不统计回程。

exit：

- 解开 exit 密文后，统计解出的 payload 长度和包数；
- 也只统计去程，不统计回程；
- 不解 TLS，因为 TLS 在 gateway 终止。

所以一次 HTTP GET 的 6 个包，client grant 和 exit claim 都是 398 B / 6 包。

## 5. grant 和 claim

client 每 100ms 写一个 grant：

```text
session, client, node, epoch, bytes, packets, pub, sig
```

- grant 是“我最多认这么多”；
- 不是逐包收据；
- SIGKILL 时最后一条可能晚一个周期。

exit 每 100ms 写一个 claim：

```text
session, node, epoch, bytes, packets, pub, sig
```

- claim 是“我实际送了多少”；
- SIGTERM 会写最终 claim。

结算：

```text
paid = min(claim.bytes, grant.bytes)
amount = paid * price
```

所以：

- exit 多报被 grant 封顶；
- client 少报时 exit 也不会多拿；
- 但这不是逐包证明，无法证明某个包真的到达。

## 6. 现在的缺口

- 只结算 exit，pos0/pos1 没有 claim；
- 没有逐包 ACK/收据；
- 没有丢包/重复包的精确判定；
- client 和 exit 的计数可能因丢包不同；
- 链上只放结算结果和 grant/claim 哈希。

## 7. 链上部分

- client/exit 的原始 grant/claim 不上链；
- chaind 只存 bytes/packets/amount/hash；
- 当前 chaind 是本地模拟账本，不是共识链。
