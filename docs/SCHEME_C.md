# Scheme C 具体设计（DKG + 门限 + Neff shuffle）

目标：participant 只提交**加密的临时公钥**；AS 组 DKG 后对密文做可验证
shuffle；2-of-3 门限解密后发布矩阵。没有单一方看到“提交者 -> 临时公钥 ->
路径”的完整映射。

## 1. 曲线和编码

- 使用 kyber `edwards25519` suite。
- 临时公钥 32 B。kyber 单点 `EmbedLen()` 小于 32，所以拆成两段：
  - `chunk0 = pub[0:16]`
  - `chunk1 = pub[16:32]`
- 每段 `Point.Embed(chunk, rand)` 变成一个点；
- 解密后 `Point.Data()` 拿回 16 B 段，拼回 32 B 公钥。
- 一个 submission 对应 **2 个 ElGamal pair**，必须作为 sequence 一起
  shuffle，不能拆散。

## 2. DKG（2-of-3）

- 3 个 AS，`share/dkg/pedersen`，threshold=2；
- 每个 AS 得到 `DistKeyShare`；
- 公开：`Commits`（Feldman 承诺）和 threshold public key；
- 任意 2 个 AS 的 share 可以恢复/做门限解密；
- 单个 AS 不能。

## 3. 提交加密

client/relay 拿到 threshold public key `Y`、生成元 `G`：

```text
对于每个 chunk:
  r = random scalar
  C1 = rG
  C2 = M + rY
```

提交内容是：

```text
submission = [(C1_0,C2_0), (C1_1,C2_1)]
```

AS 只看到密文，不知道 pub。

## 4. 可验证 shuffle

- 所有 submission 的 2 个 pair 组成 `X[j][i], Y[j][i]`：
  - `j` = chunk index（0/1）
  - `i` = submission index
- 调用 kyber `shuffle.SequencesShuffle(group,G,H,X,Y,rand)`；
- 输出重随机化后的 `xBar,yBar` 和 Neff proof；
- 验证者调用对应 verifier；
- proof 失败则拒绝发布。

注意：这里 shuffle 的是 **sequence**，保证同一 submission 的两个 chunk 不被拆开。

## 5. 门限解密

对每个 shuffle 后的 pair：

```text
D_i = s_i * C1
```

任意 2 个 AS 的 `D_i` 用 Lagrange 合并：

```text
D = s*C1 = rY
M = C2 - D
```

然后 `M.Data()` 得到 16 B chunk；两段拼回 32 B pub。

单个 share 解不出。

## 6. 发布矩阵

- 解密后得到乱序的 pub 列表（带位置/角色池）；
- 按 client/relay 分开；
- 用公开 seed/排序规则生成矩阵行；
- 发布矩阵 + DKG 承诺 + shuffle proof + 解密份额证明；
- 验证者可检查：
  1. DKG 承诺和 public key；
  2. shuffle proof；
  3. 解密份额的 Lagrange 关系；
  4. 矩阵由公开规则从 pub 列表生成。

## 7. 匿名性边界

- AS 在 shuffle 前看不到 pub；
- 单个 AS 不能解密；
- 2 个 AS 合谋可以解密，这是 2-of-3 的信任假设；
- 网络层仍可能按 IP 关联提交；需要匿名通道/盲 token；
- id 不进入提交、DHT key、矩阵。

## 8. 验收

- `go test ./internal/threshold`：DKG、2-of-3 解密、1 share 失败、shuffle proof 验证/篡改失败；
- `go test ./...`；
- publish/matrix 集成测试；
- 端到端脚本仍能 TUN。

## 9. 工作量

这是真正的 Scheme C 核心；比 commit-reveal 大，但比“从零写 Neff”小，因为
kyber 提供 DKG 和 Neff shuffle。剩余工作是集成、序列化、proof 验证和
错误处理。
