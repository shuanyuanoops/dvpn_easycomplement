# dvpn-sim

3-hop dVPN 原型（仿真 + 本机真实 UDP/TUN demo）。Go 标准库为主。

当前主路径设计（临时公钥、完整建路、映射泄漏）：[docs/TORPATH.md](docs/TORPATH.md)。

## 运行

### 最终方向：TorPath 矩阵 / DHT / TUN

```bash
bash scripts/run_matrix_dist.sh   # 各自 init -> DHT pub -> 3 AS share -> DHT 矩阵 -> tuple/resolve -> TUN
bash scripts/run_dht.sh           # 真实 UDP DHT：bootstrap/join put/get
go run ./cmd/torpathsim -clients 1000 -relays 30
```

### 仿真

```bash
go run ./cmd/sim -scenario all
go run ./cmd/bench
go run ./cmd/chain
go test ./...
```

### Legacy

旧的 UDP/TUN/TLS/usage demo 在 `legacy/`：

- `legacy/client`、`legacy/relay`、`legacy/tlsgate`、`legacy/sink`；
- `legacy/controller`、`legacy/registry`；
- `legacy/run_*.sh`。

这些不是最终路径，client 仍知道完整三跳。

## 当前模型

- 3-hop 电路：client → entry → middle → exit → destination。
- **真洋葱信元**：AES-256-GCM 逐层加密，固定 1024 B 帧；3 跳有效载荷 878 B。
- **反向路径**：per-hop tag 重写（`t0 -> t1 -> t2`）+ 上一跳表；客户端可测 RTT。
- **X25519 握手 + 身份绑定**：Ed25519 身份签 X25519 公钥；exit 回 ACK，失败重试。
- **反向加密**：exit 用握手带回的 reply key 加密回复。
- **seq 防重放**：relay 按 tag 拒绝重复/旧包。
- **交叉签 + 挑战**：相邻 hop 双签链路收据；每包 hash + 随机抽查；仿真和真传输都有。
  - 每跳只解一层，只知道下一跳；出口才知道 `dest`。
  - 交换节点看不到最终目标；只有出口看到。
- 每个包按链路延迟 + 串行化时间推进；链路有排队（`nextFree`）。
- 每个 hop 记录**有效载荷字节**，生成 Ed25519 收据 + hash chain。
- 审计按概率抽样，用 client + E/M/X 四个读数的中位数找 outlier：
  - 节点多报 → 罚没节点质押；
  - 客户端少报 → 标记客户端，不罚节点。
- DNS：
  - `-dns tunnel`（默认）：DNS 包走电路，出口解析；`dns_packets` 计数。
  - `-dns local`：模拟本地解析，`local_dns_leaks` 计数（泄漏）。
- 知识矩阵：C/E/M/X/D 各自能看到什么。

## 已知限制（当前）

- 最终矩阵路径：DHT 存 `pub:<id>` 和矩阵；AS 是 3-of-3 XOR，不是 2-of-3 DKG。
- 矩阵 TUN 还没接 TLS/ECH/usage。
- `legacy/` 里的旧 client 仍知道完整三跳；不属于最终路径。
- 链是独立模拟，没有真链。
- DHT 不是完整 Kademlia。
- 完整清单和“哪些是模拟”见 [docs/OVERVIEW.md](docs/OVERVIEW.md)。

## 目录

```
cmd/sim/           CLI 仿真
cmd/relay/         真 UDP relay（entry/middle/exit）
cmd/client/        真 UDP 客户端
cmd/sink/          接收端，统计吞吐/延迟
cmd/audit/         验签 + 字节链审计
internal/frame/    1024 B 固定帧
internal/onion/    AES-GCM 洋葱信元（build/peel）
internal/model/    Node, Circuit, Packet, Receipt
internal/sim/      事件循环、链路、计量、审计
scripts/           run_local.sh
docs/              OVERVIEW/DESIGN/PRIVACY（总览/设计/隐私边界）
STATUS.md          当前状态/指标/限制
docs/DESIGN.md     设计说明：选路/握手/sessionKey/洋葱/收据/链
docs/OVERVIEW.md   全项目总览：真实/仿真/原型/链/状态矩阵
docs/PRIVACY.md    隐私声明与边界（明确降级）
internal/chain/     模拟链（注册/质押/结算/罚没）
internal/merkle/    收据 Merkle root / proof
```
