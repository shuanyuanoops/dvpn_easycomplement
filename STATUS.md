# 项目状态（截至 v0.28.0）

## 已完成

| 版本 | 内容 | 测试 |
|---|---|---|
| v0.1 | 3-hop 事件仿真、链路延迟/带宽/队列 | `internal/sim` |
| v0.2 | AES-GCM 洋葱信元、DNS tunnel/local | `internal/onion` |
| v0.3 | 本机 UDP 3-hop 真传输、1024 B 固定帧 | 脚本 |
| v0.4 | 进程级 Ed25519 收据 + 字节链审计 | `internal/audit` |
| v0.5 | 反向路径 + RTT | 脚本 |
| v0.5.1 | per-hop tag 重写（无全局 circuit id） | `internal/circuit` |
| v0.6 | X25519 握手、逐跳会话密钥 | `internal/handshake` |
| v0.7 | 相邻交叉签 link receipt、每包 hash + 随机挑战 | `internal/link`、`internal/sim` |
| v0.8 | 可配置 hop 数/信元大小 | `TestHops234` |
| v0.9 | E+X 关联分析、cover traffic | `internal/privacy` |
| v0.10 | 随机 hop 范围、电路分散度、批量实验表 | `TestRandomHopsAndDiversity` |
| v0.11 | 模拟链：注册/质押/结算/罚没、Ed25519 交易、区块 | `internal/chain` |
| v0.12 | Merkle root/proof、链上争议验 proof、tag 过期 | `internal/merkle`、`TestExpiry` |
| v0.13 | 丢包/重复包建模、3σ 容忍判罚 | `TestHonestLossDupNoFalsePositive` |
| v0.14 | seq 防重放、握手 ACK、反向加密、身份绑定、sent/recv 双签 | `internal/identity`、`TestExpiry` |
| v0.15 | 链上 cap/leaf 验签/nonce/唯一 epoch/争议窗口；bursty loss + CI；PRIVACY.md | `internal/chain`、`cmd/bench` |
| v0.15.1 | nonce 强制；Seal 原子回滚 | `TestSealAtomicOnBadNonce` |
| v0.16 | 注册表 + controller 随机选路、routes 路由表、2×2×2 集群脚本 | `internal/registry`、`run_cluster.sh` |
| v0.17 | TUN 设备 + client/exit TUN 模式 | `internal/tun`、`TestOpenTUN` |
| v0.18 | TUN 端到端数据面（client TUN → 洋葱 → exit TUN → HTTP） | `scripts/run_tun_lab.sh` |
| v0.19 | 真传输逐链路双签 + 挑战 | `cmd/linkaudit`、`run_cluster.sh` |
| v0.20 | TLS 1.3 + ECH 入口伪装 | `cmd/tlsgate`、`run_tls_ech.sh` |
| v0.21 | TUN + TLS/ECH + 双签端到端 demo | `scripts/run_e2e.sh` |
| v0.22 | exit 按内层 IP 分流（多客户端基础） | `cmd/relay`、`run_e2e.sh` |
| v0.23 | AS 优先的随机选路 | `internal/registry`、`TestAssignPrefersDistinctAS` |
| v0.24 | 双客户端 e2e + exit 按内层 IP 分流 | `scripts/run_multi.sh` |
| v0.25 | exit NAT 出口 + 客户端签用量原语 | `scripts/run_nat.sh`、`internal/usage` |
| v0.26 | 客户端签用量接入 client/exit | `scripts/run_usage.sh` |
| v0.27 | 3 个 assignment server + 受限 client/relay 视图模拟 | `internal/assign`、`cmd/assignsim` |
| v0.28 | telescoping 模拟数据面（client 只知道 entry） | `cmd/tunnelsim` |
| v0.29 | blind pickup（board 不存 client 身份） | `internal/assign`、`TestAnonymousPickupHidesClient` |
| v0.30 | route blob + 2-of-3 门限模拟、CLI 开关 | `internal/assign/routeblob.go`、`cmd/tunnelsim` |
| v0.31 | 真实 UDP 单层 `-single` 模式（payload 只加密到 exit） | `cmd/client`、`cmd/relay`、`run_tun_lab.sh` |
| v0.32 | TorPath 矩阵/path lookup 模拟，client 只知道 entry | `internal/torpath`、`cmd/torpathsim` |
| v0.33 | 身份盲矩阵入口（只收临时公钥） | `torpath.BuildBlind`、`blind_test.go` |
| v0.34 | 删除重复原型；torpath 只走盲矩阵 | `internal/torpath`、`cmd/torpathsim` |
| v0.35 | 3 个 AS 的 seed share 配额，盲配对 | `torpath.SeedShare`、`BuildBlindSeeded` |
| v0.36 | 2-of-3 Shamir seed share | `NewSeedShares`、`CombineSeed` |
| v0.37 | AS quorum 发布矩阵，board 不再组合 seed | `ASNode`、`PublishMatrix` |
| v0.38 | 匿名临时公钥提交 + share commit 校验 | `Submission`、`PublishSubmissions` |
| v0.39 | 真实 UDP 矩阵 echo，client 只知道 entry | `cmd/matrixlab`、`run_matrix.sh` |
| v0.40 | DHT 注册表模拟；controller 移入 legacy | `internal/dht`、`legacy/` |
| v0.41 | DHT relay 目录记录 | `PutRelay`、`GetRelay` |
| v0.42 | 真实 UDP DHT 节点 put/get | `internal/dhtnet`、`run_dht.sh` |
| v0.43 | DHT Join 引导发现 | `dhtnet.Join`、`TestJoinDiscoversPeers` |
| v0.44 | DHT demo 只用 bootstrap/join | `run_dht.sh` |
| v0.45 | 主 client 删除 controller；registry 移入 legacy | `cmd/client`、`legacy/` |
| v0.46 | 真实 UDP 矩阵 TUN，无 controller | `cmd/matrixlab -tun`、`run_matrix_tun.sh` |
| v0.47 | 分散 setup：各自密钥 + AS 矩阵 + tuple path lookup | `internal/setup` |
| v0.48 | 分散 setup CLI + 矩阵 TUN，无中央 gen | `run_matrix_dist.sh` |
| v0.49 | 3 个独立 AS share 文件，publish 只合并 | `matrixlab as-share` |
| v0.50 | 矩阵经 DHT 发布/获取 | `publish/tuple/resolve -dht` |
| v0.51 | setup 的 tuple/resolve 也走 DHT | `run_matrix_dist.sh` |
| v0.52 | DHT put 校验/重试；pub 提交仍本地 | `matrixlab` |
| v0.53 | pub/matrix 全部走 DHT | `init/publish/tuple/resolve -dht` |
| v0.54 | 删除中央 gen 和旧矩阵 demo | `run_matrix_dist.sh` 唯一路径 |
| v0.55 | 旧 client/relay/TLS/脚本移入 legacy | `legacy/` |
| v0.56 | 单层 exit payload；位置化 relay；去掉运行期 id | `cmd/matrixlab`、`internal/matrix` |
| v0.57 | DKG 2-of-3 + 门限加密 + Neff shuffle + 矩阵 | `internal/threshold`、`run_matrix_dist.sh` |
| v0.58 | matrix TUN 接 TLS1.3+ECH 和 usage | `cmd/matrixgate`、`run_matrix_dist.sh` |
| v0.59 | VCA + leaf pin + chaind 注册/结算 | `cmd/vca`、`cmd/chaind`、`cmd/chainclient` |

全量：`go test ./...` 通过。

## 当前指标（40 clients × 20 packets，DNS local）

| hops | cell | cover | 延迟 | MB/s | anon | link |
|---|---|---|---|---|---|---|
| 2 | 1024 | 0 | 60 ms | 6.34 | 18.25 | 0.06 |
| 3 | 1024 | 0 | 80 ms | 5.17 | 18.25 | 0.06 |
| 4 | 1024 | 0 | 100 ms | 4.29 | 18.25 | 0.06 |
| 5 | 1024 | 0 | 120 ms | 3.61 | 18.25 | 0.06 |
| 3 | 512 | 0 | 80 ms | 2.20 | 18.25 | 0.06 |
| 3 | 1500 | 0 | 80 ms | 7.93 | 18.25 | 0.06 |
| 3 | 1024 | 100 | 80 ms | 5.17 | 25.52 | 0.04 |

完整表：`go run ./cmd/bench
go run ./cmd/chain` → `results/bench.csv`。

## 已知限制

- 真实传输 client 仍知道完整三跳；`internal/torpath` 是矩阵/path lookup 模拟。
- 链未接真实传输；controller 读本地 JSON，收据不上链。
- NAT 是假 WAN；TLS 自签 + `-tls-insecure`；无 cover/PKI/REALITY。
- `linkaudit` 精确比对，无丢包容忍。
- 完整状态矩阵见 [docs/OVERVIEW.md](docs/OVERVIEW.md)。

## 命令

```bash
go test ./...
go run ./cmd/sim -scenario all
go run ./cmd/sim -scenario honest -hops-min 3 -hops-max 5 -cover 100
go run ./cmd/bench
go run ./cmd/chain
bash scripts/run_local.sh
```

## 下一步

1. 把 TorPath 矩阵/path lookup 接进真实 UDP（client 只知道 entry）。
2. 完整 TorPath（shuffle + 门限）或链接入。
3. 真实公网出口/cover/PKI。

详见 [docs/OVERVIEW.md](docs/OVERVIEW.md)。
