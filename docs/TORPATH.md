# TorPath 当前实现（以本文为准）

更新时间：2026-12-08。本文只描述主路径，旧路径在 `legacy/`。

## 1. 临时公钥是什么

`setup.New` 为每个 participant 生成一把 **X25519 临时密钥对**：

```go
priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
pub := priv.PublicKey().Bytes()
```

- 私钥：只写本地 `priv-<id>.json`，不发布。
- 公钥：写 `pub-<id>.json`，并发布到 DHT 的 `pub:<id>`。
- 生命周期：一次 setup 一次，不复用长期身份密钥。
- 用途：
  - 矩阵行里放的是 pub；
  - client 和每跳 relay 用 X25519 + HKDF 算 session key；
  - 邻居 IP 用邻居的 pub 加密成 tuple。

它不是 relay 的长期公钥，也没有证书/签名绑定。

## 2. 为什么现在仍然知道映射

这是当前实现的关键问题，不能回避：

- `init` 把公钥发布到 DHT 的 key 是 **`pub:<id>`**；
- `id` 是公开的（`client`、`entry-0`、`middle-0`、`exit-0`）；
- `publish` 用 `-ids client,entry-0,...` 从 DHT 取公钥；
- 因此，任何能看到 DHT 的人都能得到：
  `临时公钥 -> participant id`。
- relay 的 id 和地址在公开目录里可见；
- 所以如果同时拿到公开目录，就能得到：
  `临时公钥 -> id -> 地址`。

矩阵本身只写 pub，不写 id/地址；**但 DHT key 和 `-ids` 把 pub 和 id 重新绑定了**。tuple 文件里的 `owner/to` 也是 pub，但 pub 已经被上面的 key 关联。

结论：当前实现隐藏了“DHT 里的明文 IP”，但**没有做到临时公钥与身份不可关联**。要修，需要：

- 提交 key 用随机匿名 token，而不是 `pub:<id>`；
- publisher 不知道 pub 对应的 id；
- relay 的 id/地址不参与矩阵关联；
- 或者用 blind signature / anonymous credential。

## 3. 完整 setup 过程

对应命令：`scripts/run_matrix_dist.sh`。

1. 每个 participant 自己 `matrixlab init`：
   - 生成临时 X25519 密钥；
   - 私钥本地；
   - 公钥写 `pub:<id>` 到 DHT。
2. 三个 AS 各自 `matrixlab as-share`：
   - 生成一份随机 XOR share；
   - 单份不知道 seed，必须三份合并。
3. `matrixlab publish`：
   - 从 DHT 取 `pub:<id>`；
   - 合并 3 份 share 得到 seed；
   - `BuildMatrixSeeded` 把 client/entry/middle/exit 的 pub 配对成矩阵；
   - 矩阵写 DHT 的 `matrix` key。
4. 每个 participant `matrixlab tuple`：
   - 从 DHT 取矩阵；
   - 找到自己 pub 所在行；
   - 得到邻居 pub；
   - 用自己的 IP 用邻居 pub 加密，生成 `(owner_pub,to_pub,sealed_ip)` tuple。
5. 每个 participant `matrixlab resolve`：
   - 取矩阵；
   - 只解 `to_pub == 自己 pub` 的 tuple；
   - 得到自己的邻居 IP；
   - 派生 key：
     - client：自己私钥 × entry/middle/exit pub，HKDF `setup-0/1/2`；
     - relay：自己私钥 × client pub，HKDF `setup-0/1/2`；
   - 写运行时文件：
     - client：entry 地址 + 3 把 key；
     - relay：自己的 key + 上一跳/下一跳地址。
6. 运行时：
   - client TUN 读 IP 包；
   - 用三把 key 套三层 onion（`h0/h1/h2` 是本地标签，不是 relay ID）；
   - 发 UDP 给 entry；
   - entry/middle 逐层 peel，按自己 runtime 文件里的 next 地址转发；
   - exit peel 后写 exit TUN；
   - exit TUN 的回复用 exit key 加密，沿 prev 返回；
   - client 解密后写 client TUN。

## 4. 代码位置

| 内容 | 文件 |
|---|---|
| 临时密钥、视角 | `internal/setup/setup.go` |
| 矩阵/AS share | `internal/torpath/quorum.go`、`internal/torpath/xor.go` |
| DHT | `internal/dhtnet/dhtnet.go` |
| 运行时文件 | `internal/matrix/matrix.go` |
| CLI | `cmd/matrixlab/main.go` |
| 端到端 | `scripts/run_matrix_dist.sh` |

## 5. 构建和验证

```bash
go build ./...
go test ./...
bash scripts/run_matrix_dist.sh
bash scripts/run_dht.sh
```

当前结果：

- `go build ./...` 通过；
- `go test ./...` 通过；
- `run_matrix_dist.sh`：client TUN → 三跳 → exit TUN → HTTP 成功；
- DHT：3 节点 bootstrap/join put/get 成功。

## 6. 还没做

- AS 是 3-of-3 XOR，不是 2-of-3 DKG；
- pub 和 id 仍通过 DHT key 关联（见第 2 节）；
- tuple 文件仍本地收集，没有匿名通道；
- 矩阵 TUN 没接 TLS/ECH/usage；
- DHT 不是完整 Kademlia；
- 没有真链。

## 7. 当前设计的硬错误（未修）

1. **固定职责（已修）**
   relay 现在是通用 `relay` 池；矩阵位置决定它这次是 entry/middle/exit。
   同一把临时公钥在另一行可以是别的角色。

2. **pub 和 id 绑定**
   DHT key 是 `pub:<id>`，`publish -ids` 按 id 取 pub。
   这使 `临时公钥 -> id` 可查；再叠加公开的 id->地址目录，就能还原映射。
   正确做法：匿名随机提交 token，publisher 只拿 pub 列表，不知道 id。

3. **3-of-3 不是 2-of-3**
   当前 `as-share` 是 3 份 XOR，三份必须全部合并；任何一份缺失都不能发布。
   2-of-3 需要 DKG/门限，不是把 Shamir 的 `CombineSeed` 换个名字。

4. **publish 不可验证**
   `publish` 合并三份 share 后调用 `BuildMatrixSeeded` 配对 pub。
   它可以看到全部 share，也没有 VSS/Neff/commit-reveal 证明。
   正确做法：AS 组做 DKG + 可验证 shuffle + 门限解密，或至少对配对/矩阵
   做可验证承诺；否则 publisher 可以偏向、替换或隐瞒。

5. **tuple 仍是本地文件**
   `tuple-*.json` 由脚本收集，不是匿名通道；owner/to pub 仍可能和 id 关联。

6. **Matrix TUN 与 TLS/ECH 无关**
   Matrix TUN 只是 TUN 数据面；TLS/ECH 是入口网关的 TLS 层，当前没有接到
   矩阵路径。ECH 隐藏的是 TLS SNI，不是 TorPath 的临时公钥映射。


## 8. DKG 是什么，当前为什么没有

DKG（Distributed Key Generation）是多个参与方一起生成一个共享秘密/公钥：
每方贡献一个随机多项式，最后每人得到一份 share，公钥/承诺公开；没有
任何单方知道完整秘密。2-of-3 门限意味着任意两份能恢复/解密，单份不能。

“可信 dealer”是指由一个中心选秘密、切 share 再分发；dealer 知道秘密。
DKG 就是为了去掉这个 dealer。

当前实现：

- `as-share` 是 3 份独立 XOR share，三份必须全部合并；这是 3-of-3，
  不是 2-of-3 DKG；
- `publish` 是中心合并者，能看到三份 share；
- 没有 VSS 承诺，也没有门限解密/可验证 shuffle。

所以“2-of-3 DKG”还没有做，不能把 XOR 说成 DKG。
