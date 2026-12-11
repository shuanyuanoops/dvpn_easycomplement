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
bash scripts/run_evidence_demo.sh # Evidence Collector + Observer + Auditor（非物理交付证明）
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

- **网络 DKG**：3 个 `dkgd` 进程，Pedersen 2-of-3，签名 envelope 走 HTTP；`dkgctl` 只协调，不组装 share；`dkgexport` 转成 asnode/publish 格式。
- **提交加密**：participant 把临时 X25519 公钥拆成两段，用门限公钥做
  ElGamal 加密；DHT 里只有随机 token 和密文，没有 id。
- **Neff shuffle**：`SequencesShuffle` 对两段做同一置换，prover/verifier
  校验；证明写入 `shuffle-proofs.json`。
- **门限解密**：任意 2 个 AS share 恢复共享点，还原 32 B pub；1 份不能。
- **矩阵**：只有 client/relay 临时公钥；没有 id/地址/固定职责。
- **DHT**：`subc:<token>`/`subr:<token>` 存密文，`matrix` 存矩阵。
- **数据面**：首包 session init/ack，之后 session AEAD；不再每包 X25519；
  概率 Padding + 可变帧（TLS 2 B 长度前缀）；第一/第二跳只转发。
- **TLS/ECH + pin**：client 到 `cmd/matrixgate` 是 TLS 1.3 + ECH；VCA 签发
  leaf，client 用 `-tls-pin` 固定 leaf SHA-256；网关把固定 1200 B 帧转 UDP。
- **L1 计量**：forward/reverse 独立 batch receipt、bitmap、双签、Flow/Session；
  Exit 四类计数器（AcceptedIP/Egress/Ingress）与 L1 WireBytes 分开。
- **结算**：chaind 按 direction 幂等结算；reverse 需要 client-signed ReverseGrant；
  `internal/chainadapter` 提供 tx id/status 抽象。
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

- 网络 DKG 已是 3 个 dkgd 进程；但 dkgd/asnode 无 mTLS/认证，1 个 AS 离线时 justification 的 share 可被被动协调者拼出。
- dkgd/asnode 仍是本地 HTTP，无认证/TLS；publish 不读 share，但 AS partial 依赖 DLEQ 和本地 trust。
- `verifier` 是独立进程，但 AS partial 的 2-of-3 信任假设仍是“最多一个 AS 合谋”。
- TLS 只保护 client↔gateway；gateway→位置0、relay 之间仍是 UDP，payload 只有到 exit 的单层加密。
- VCA 是虚拟 CA；client 用 leaf pin，不是公共 PKI；无 CRL/OCSP/轮换。
- L1 是 batch receipt（256 帧/100ms），不是 per-frame；ExitMeter 是 exit 自报。
- 一个进程仍一条 circuit；50% 生命周期未实现。
- 选路元数据未认证，relay 运行时拒绝/reroute 未接。
- 逐跳 MAC 已加（链路认证，不是 onion）；双向 receipt 已做，50% 重建未做。
- Session AEAD 已做；概率 Padding 已做；Data Batch 未做。
- `chaind` 是单进程模拟账本，没有共识/出块/重组；不是真链。
- DHT 不是完整 Kademlia；提交 token 仍可能按网络层关联。
- `cmd/torpathsim` 是早期矩阵模拟，不是当前主路径。

交接先读：[AGENTS.md](AGENTS.md)；完整设计与边界：[docs/DESIGN.md](docs/DESIGN.md)，交接状态：[docs/HANDOFF.md](docs/HANDOFF.md)。
