# AGENTS.md

本仓库是一个 dVPN 课程原型。先读本文件，再读 `docs/HANDOFF.md` 和
`docs/DESIGN.md`。不要按旧文档或函数名猜实现。

## 1. 当前状态（2026-12-11）

主路径：

```text
client TUN
  -> TLS 1.3 + ECH + leaf pin -> matrixgate
  -> UDP -> pos0 -> pos1 -> pos2(exit)
  -> exit TUN -> HTTP
```

已完成：

- 3 个 `dkgd` 进程的 2-of-3 网络 DKG，publish 不读 share；
- AS `/partial` + DLEQ + 独立 `cmd/verifier`；
- DHT 提交/矩阵；
- session AEAD（92/60 B 降到 28 B/帧）；
- 逐跳 HMAC（不是 onion）；
- 固定/概率 Padding，可变帧，TLS 2 B 长度前缀；
- L1 forward/reverse batch receipt（bitmap、双签、Flow/Session）；
- ExitMeter 四类计数 + direction-aware settlement；
- Evidence Collector + Open/Final Manifest；
- 独立 Exit Observer（sysfs 接口计数）；
- Auditor 验 ObserverReport，advisory only；
- `audit_summary_hash` 写入 chaind settlement。

当前不是：

- 生产 dVPN；
- 匿名网络；
- 真链（chaind 是单进程模拟账本）；
- 物理交付证明。

## 2. 不可破坏的约束

- **不要 git push**，除非用户明确说“推送”。
- `publish` 不得读取 `as-shares/*`；它只能拿 public DKG。
- DLEQ/2-of-3/verifier 的信任语义不要弱化。
- L1 的 `WireBytes`、ExitMeter 的 `AcceptedIP/Egress/Ingress` 是不同口径，
  不要相加、不要 `min()`。
- Observer/Collector 数据不能改变 settlement 金额或资格。
- 文档中的 `docs/L1落地方案.md` 是当前任务规格；`docs/计量.md`、
  `docs/落地方案_gpt.md` 是用户资料，不要擅自当实现依据。
- 用户已有未跟踪文件（如 `docs/L1落地方案.md`）不要删除/覆盖。

## 3. 构建和验证

```bash
go build ./...
go test ./...
bash scripts/run_matrix_dist.sh
bash scripts/run_evidence_demo.sh
```

`run_matrix_dist.sh` 会跑：

```text
network DKG -> publish/verifier -> participants -> TLS/ECH/pin
-> L1 forward/reverse -> ExitMeter -> Observer -> Open/Final Manifest
-> Evidence Collector -> Auditor -> chaind settlement
```

固定 Padding：

```bash
PADDING_MODE=fixed bash scripts/run_matrix_dist.sh
```

概率 Padding：

```bash
PADDING_MODE=probabilistic bash scripts/run_matrix_dist.sh
```

## 4. 主要文件

| 路径 | 作用 |
|---|---|
| `internal/threshold` | 网络 DKG、DLEQ、门限解密、Neff shuffle |
| `internal/setup` | participant、tuple、resolve、selection |
| `internal/matrix` | runtime view |
| `internal/linkmeter` | 双向 batch receipt、Flow/Session、audit |
| `internal/exitmeter` | Exit 四类计数 |
| `internal/evidence` | Collector、Manifest、证据审计 |
| `internal/observer` | Observer 报告、sysfs、HTTP、存储 |
| `internal/chainstore` | chaind 状态/结算/审计 hash |
| `internal/chainadapter` | ChainAdapter 接口 + local HTTP |
| `internal/padding` | 概率 Padding |
| `internal/handshake/session.go` | session AEAD/init/ack |
| `internal/frame/auth.go` | 逐跳 MAC/可变帧 |
| `cmd/matrixlab` | init/publish/tuple/resolve/dkg/relay/client |
| `cmd/dkgd`/`dkgctl`/`dkgexport` | 网络 DKG |
| `cmd/asnode`/`verifier` | AS partial/DLEQ/独立验证 |
| `cmd/auditor` | L1/ExitMeter/Manifest/Observer 审计 |
| `cmd/observer` | 独立 Exit Observer |
| `cmd/chaind`/`chainclient` | 模拟链注册/结算 |

旧路径在 `legacy/`，不要作为主路径修改。

## 5. 已知缺口

- `dkgd`/`asnode` 无 mTLS/认证/限流；1 个 AS 离线时 justification 的
  share 可被被动协调者拼出。
- Matrix/relay 元数据是公开自述，未和 chaind registry 绑定；一个进程仍只有
  一条 circuit。
- Observer 是 sysfs 接口级计数，不是包捕获；不能关联 session/epoch；
  E2E 的 `-public lo` 没有真实公网流量。
- Open Manifest 的 grant hash 是初始 `bytes=0`；Final Manifest 才是最终值。
- Observer pin 是从签名 JSONL 推导的 first-use pin；生产应 out-of-band。
- 50% session 重建、relay 运行时拒绝/reroute、Data Batch、真 Base 链未做。
- 物理交付不能证明；所有 receipt/observer 都只是进程/接口证据。

## 6. 接手指南

1. 先跑 `go test ./...` 和 `run_matrix_dist.sh`，确认基线。
2. 改哪一块，先读对应 `internal/*` 和 `docs/HANDOFF.md`。
3. 一次只改一个阶段；每阶段都跑 build/test/script。
4. 不要用“新增一个中心服务”解决隐私问题；先看 DKG/AS/矩阵的现有分工。
5. 完成后报告：改了什么、验证命令、仍不能证明什么。
