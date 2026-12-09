# dvpn-sim

3 跳 dVPN 原型。当前主路径：

```text
client TUN
  -> 第一跳 -> 第二跳 -> 第三跳（exit）
  -> exit TUN -> HTTP
```

payload 只加密给 exit；第一/第二跳只转发密文，不 peel。职责不是身份：
矩阵位置决定这次是第一/第二/第三跳。

## 运行

```bash
bash scripts/run_matrix_dist.sh   # DKG + 加密提交 + Neff shuffle + 2-of-3 解密 + TUN
bash scripts/run_dht.sh           # 真实 UDP DHT：bootstrap/join put/get
go run ./cmd/torpathsim -clients 1000 -relays 30
```

仿真/链：

```bash
go run ./cmd/sim -scenario all
go run ./cmd/bench
go run ./cmd/chain
go test ./...
```

## 当前实现

- **DKG**：3 个 AS，Pedersen DKG，threshold=2（`internal/threshold`，kyber）。
- **提交加密**：participant 把临时 X25519 公钥拆成两段，用门限公钥做
  ElGamal 加密；DHT 里只有随机 token 和密文，没有 id。
- **Neff shuffle**：`SequencesShuffle` 对两段做同一置换，prover/verifier
  校验；证明写入 `shuffle-proofs.json`。
- **门限解密**：任意 2 个 AS share 恢复共享点，还原 32 B pub；1 份不能。
- **矩阵**：只有 client/relay 临时公钥；没有 id/地址/固定职责。
- **DHT**：`subc:<token>`/`subr:<token>` 存密文，`matrix` 存矩阵。
- **数据面**：client 用 exit 临时公钥加密一次；第一/第二跳转发 opaque 密文；
  exit 解密并写 exit TUN；回复用 client 临时公钥加密。
- **TLS/ECH + pin**：client 到 `cmd/matrixgate` 是 TLS 1.3 + ECH；VCA 签发
  leaf，client 用 `-tls-pin` 固定 leaf SHA-256；网关把固定 1200 B 帧转 UDP。
- **usage**：client 签 grant，exit 签 claim；`cmd/settle` 得到
  `paid_bytes = min(grant, claim)`。
- **本地模拟链**：`cmd/chaind` 注册 relay/质押/结算；`cmd/chainclient`
  提交注册和 usage 结算。它不是共识链，是可替换的真链适配器边界。

## 目录

```text
cmd/matrixlab/       init/publish/tuple/resolve/dkg/relay/client
cmd/dhtnode/         真实 UDP DHT 节点
internal/threshold/  DKG + 门限 ElGamal + Neff shuffle
internal/setup/      participant、tuple、resolve
internal/torpath/    矩阵/AS share 旧辅助
internal/dhtnet/     DHT 网络
internal/matrix/     运行时文件
scripts/             run_matrix_dist.sh、run_dht.sh
legacy/              旧 UDP/TUN/TLS/usage/controller 路径
```

## 已知限制

- DKG 是**进程内模拟**：`dkg.json` 里包含全部 share；生产必须每个 AS 只拿自己的一份。
- `publish` 仍在单进程里做 shuffle/解密/矩阵组装；证明已校验，但没有独立的公开 verifier 服务。
- TLS 只保护 client↔gateway；gateway→位置0、relay 之间仍是 UDP，payload 只有到 exit 的单层加密。
- VCA 是虚拟 CA；client 用 leaf pin，不是公共 PKI；无 CRL/OCSP/轮换。
- usage 只计 exit 方向 payload；SIGKILL 时最后一个 grant 可能晚一个周期。
- `chaind` 是单进程模拟账本，没有共识/出块/重组；不是真链。
- 没有真链；`internal/chain` 是模拟。
- DHT 不是完整 Kademlia；提交 token 仍可能按网络层关联。
- `cmd/torpathsim` 是早期矩阵模拟，不是当前主路径。

详细设计：

- [docs/SCHEME_C.md](docs/SCHEME_C.md)
- [docs/ROADMAP.md](docs/ROADMAP.md)
- [docs/TORPATH.md](docs/TORPATH.md)
