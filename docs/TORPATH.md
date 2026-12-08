# 当前 TorPath 实现

更新时间：2026-12-08。旧的三层 onion/固定职责/XOR 版本已废弃。

## 1. 路径和职责

路径有三个位置：

```text
client -> pos0 -> pos1 -> pos2(exit) -> dest
```

- relay 不是固定 entry/middle/exit；
- 同一把临时公钥在矩阵某一行是 pos0，在另一行可能是 pos2；
- 运行时文件只存整数 `position`，不存 id/role 字符串；
- 本地 label 只用于文件名/日志，不进入 DHT、矩阵、提交。

## 2. payload 只加密给 exit

- client 只需要：pos0 地址、exit 临时公钥、自己的临时私钥；
- client 用 exit 公钥加密一次 payload；
- pos0/pos1 只转发 opaque 密文，不 peel；
- pos2 用 exit 私钥解密，写 exit TUN；
- exit TUN 回复用 client 公钥加密，沿 prev 返回。

不做 telescoping；以后需要逐跳控制时再加。

## 3. DKG

`internal/threshold` 使用 kyber：

- 3 个 AS，Pedersen DKG，threshold=2；
- 每个 AS 得到 `DistKeyShare`；
- `Commits[0]` 是门限公钥 Y；
- 任意 2 份 share 可做门限解密，1 份不能。

当前 `dkg.json` 是进程内模拟，包含全部 share；生产必须拆分。

## 4. 提交

participant：

1. 生成临时 X25519 密钥；
2. 把 32 B 公钥拆成两段 16 B；
3. 每段 Embed 成曲线点 M；
4. 用门限公钥 Y 做 ElGamal：
   ```text
   C1 = rG
   C2 = M + rY
   ```
5. 两段作为一个 submission 提交到 DHT：
   ```text
   subc:<random-token>  client
   subr:<random-token>  relay
   ```
6. token 本地保存；DHT key 不含 id/label。

## 5. Shuffle + 解密

- AS/publish 取回密文；
- client 批和 relay 批分别做 `SequencesShuffle`；
- 同一 submission 的两段使用同一置换，不能拆；
- Neff proof 验证通过才继续；
- 任意 2 个 AS share 做 `PartialDecryptSubmission`；
- Lagrange 合并得到 rY，`M = C2 - rY`；
- `M.Data()` 还原 16 B 段，拼回 32 B 公钥。

## 6. 矩阵

- 解密后的 pub 按 client/relay 分池；
- `BuildMatrixSeeded` 用公开 seed 配对；
- 矩阵行只有四个临时公钥；
- 矩阵写 DHT 的 `matrix` key；
- 运行时参与者按自己的 pub 找行，只解自己的 tuple。

## 7. 验证

- DKG：Feldman 承诺/share 一致性；
- shuffle：Neff proof 验证；
- 解密：至少 2 share；1 share 失败；
- 矩阵：无 id/地址/固定 role；
- 端到端：`scripts/run_matrix_dist.sh` 的 HTTP 通过；
- TLS 1.3 + ECH：client ↔ matrixgate，网关日志 `ech_accepted=true`；
- usage：client grant + exit claim，`cmd/settle` 得到 `paid_bytes>0`。

## 8. 限制

- `dkg.json` 包含全部 share（进程内模拟）；
- publish 是单进程组合者，不是独立 AS 服务；
- 矩阵配对 seed 是公开派生的，不是额外 VSS；
- token 提交没有匿名网络层；
- TLS 只到网关，网关→relay/relay 之间仍是 UDP；
- 自签证书 + `-tls-insecure`，无 PKI；
- usage 只计 exit 方向 payload，SIGKILL 可能晚一个 grant 周期；
- 真链未接。
