# AGENTS.md

本仓库是一个 dVPN 课程/研究原型。先读本文件与 `README.md`，再读
`docs/STAGE4B_STAGE5_HANDOFF.md`；按任务需要读取对应 Stage 设计记录。
`docs/GPT1.md`、`docs/GPT2.md`、`docs/HANDOFF.md` 和
`docs/AUDIT_INVENTORY.md` 是较早的讨论/审查快照，不得覆盖后续阶段记录或当前源码事实。
不要按旧文档或函数名猜实现。

## 1. 当前状态（基线快照：2026-12-16；阶段细节以最新 Stage 文档为准）

主路径：

```text
client TUN
  -> TLS 1.3 + ECH + leaf pin -> matrixgate
  -> UDP -> pos0 -> pos1 -> pos2(exit)
  -> exit TUN -> HTTP
```

问责路径：

```text
client TCP flow tracker
  -> candidate set + Merkle commitment (client-signed)
  -> public seed -> selected samples + inclusion proofs
  -> auditor audit-samples
  -> NORMAL / WATCH / RESTRICTED
```

已完成：

- 3 个 `dkgd` 进程的 2-of-3 网络 DKG，publish 不读 share；
- AS `/partial` + DLEQ + 独立 `cmd/verifier`；
- DHT 提交/矩阵；
- session AEAD（92/60 B 降到 28 B/帧）；
- 逐跳 HMAC（不是 onion）；
- 固定/概率 Padding，可变帧，TLS 2 B 长度前缀；
- L1 forward/reverse batch receipt（bitmap、双签、Flow/Session）；
- 客户端真实 TCP Flow 抽样 + Merkle 承诺 + audit-samples；
- 三档服务等级 + Wilson 判定 + NORMAL/WATCH/RESTRICTED；
- client 准入 gate（RESTRICTED/低 tier 拒绝新 Session）+ publish 过滤；
- Evidence Collector + Open/Final Manifest；
- Auditor 验 Receipt/Manifest，advisory evidence audit；
- `audit_summary_hash` 写入 chaind settlement；
- Evidence Coverage（`internal/coverage`）+ per-node 结算（`internal/nodesettle`、chaind `NodeReport` 分支）；
- P1 Grant 事前授权：`usage.Grant` v3（direction/link/price/expiry/nonce/client pub 进入签名域）、chaind `/grant` 注册 + ClientBinding、不可追溯缩小、relay 额度耗尽前拒绝、`settle-node -permissionless`；
- P2 Receipt 拒签状态机：`internal/receiptstate` 六态、`auditor receipt-state`、receiver 半签 receipt JSONL（`OpenHalfLedger`）、node report/settlement 的 HELD 字段（不付不退）。
- Stage 4A：Settlement 已按 Link scope 独立结算；Stage 4A-R：Coverage v2 provenance 与 NodeReport Builder 精确证据绑定已完成。
- Stage 4B：全局 Link identity / Direction 语义统一尚未实施；Stage 5：仅有提案与交接设计，尚未批准实施。

已删除：

- `internal/observer`、`internal/exitmeter`、`cmd/observer`；
- Auditor 的 `-observer-report`、`-observer-pub`、`-exit-meter`。

当前不是：

- 生产 dVPN；
- 匿名网络；
- 真链（chaind 是单进程模拟账本）；
- 物理交付证明；
- 自动罚没系统（没有扣质押/链上 slash/申诉）；
- operator 身份绑定（`operator_id` 仍是自述）；
- 按需矩阵（当前 per-epoch 预计算）。

## 2. 不可破坏的约束

- **不要 git push**，除非用户明确说“推送”。
- `publish` 不得读取 `as-shares/*`；它只能拿 public DKG。
- DLEQ/2-of-3/verifier 的信任语义不要弱化。
- L1 的 `WireBytes` 是传输费口径，不是 IP payload，也不是交付证明。
- 不要重新引入 Observer/ExitMeter 作为罚没或结算输入。
- 抽样候选记录不得包含 payload、URL、明文目的地址；FlowID 只做伪名。
- Commitment 只约束已登记候选集合；不要声称它证明集合完整。
- 单次抽样失败不罚没；`RESTRICTED` 不是金额输入，`SLASHED` 只能走治理。
- 矩阵是 per-client 分配，不是覆盖所有 relay 的对象：一个 relay 可 0..reuse-cap
  次；verifier 只要求行内 pub 来自 decrypted 集合、client 恰好一次、行内不重复。
  受限/低 tier relay 在 `publish` 前过滤。
- 准入是 client 侧策略（`-admission-status-file`/`-required-tier`），不是金额输入。
- 当前项目概览以 `README.md` 为入口；Stage 4B/5 状态以
  `docs/STAGE4B_STAGE5_HANDOFF.md` 为准；Stage 4A/4A-R、Stage 3、Stage 2
  分别以对应的 `docs/STAGE4*`、`docs/STAGE3_SETTLEMENT_ALIGNMENT_DESIGN.md`、
  `docs/STAGE2_QUOTA_DESIGN.md` 实现记录为准。
- `docs/AUDIT_INVENTORY.md` 是 2026-12-13 盘点快照；`docs/GPT1.md`、
  `docs/GPT2.md`、`docs/HANDOFF.md`、`docs/OPTIMIZATION.md` 是历史审查/
  讨论资料，引用前必须对照最新阶段文档和源码。
- 用户已有未跟踪文件不要删除/覆盖，除非用户明确要求。

## 3. 构建和验证

```bash
go build ./...
go test ./...
bash scripts/run_matrix_dist.sh
AUDIT_ENABLED=1 bash scripts/run_matrix_dist.sh
bash scripts/run_sampling_demo.sh
bash scripts/run_admission_demo.sh
bash scripts/run_evidence_demo.sh
```

`run_matrix_dist.sh` 会跑：

```text
network DKG -> publish/verifier -> participants -> TLS/ECH/pin
-> L1 forward/reverse -> Open/Final Manifest -> Evidence Collector
-> Auditor -> chaind settlement
```

`AUDIT_ENABLED=1` 额外让 client 写 `audit-candidates.json` /
`audit-commitment.json`，并让 auditor 跑 `audit-samples`。

固定/概率 Padding：

```bash
PADDING_MODE=fixed bash scripts/run_matrix_dist.sh
PADDING_MODE=probabilistic bash scripts/run_matrix_dist.sh
```

## 4. 主要文件

| 路径 | 作用 |
|---|---|
| `internal/threshold` | 网络 DKG、DLEQ、门限解密、Neff shuffle |
| `internal/setup` | participant、tuple、resolve、selection |
| `internal/matrix` | runtime view |
| `internal/linkmeter` | 双向 batch receipt、Flow/Session、审计 |
| `internal/sampling` | 客户端抽样、Merkle、Select、Reveal、Stats |
| `internal/reputation` | 服务等级、Wilson、渐进状态机 |
| `internal/evidence` | Collector、Manifest、Receipt/事件审计 |
| `internal/chainstore` | chaind 状态/结算/审计 hash、grant 注册与 ClientBinding |
| `internal/chainadapter` | ChainAdapter 接口 + local HTTP |
| `internal/receiptstate` | Receipt 六态状态机（EXPECTED/CONFIRMED/...） |
| `internal/padding` | 概率 Padding |
| `internal/handshake/session.go` | session AEAD/init/ack |
| `internal/frame/auth.go` | 逐跳 MAC/可变帧 |
| `cmd/matrixlab` | init/publish/tuple/resolve/dkg/relay/client |
| `cmd/matrixlab/flowaudit.go` | 客户端 TCP 流跟踪与候选/承诺输出 |
| `cmd/matrixlab/admission.go` | 准入状态/tier 检查 |
| `cmd/matrixlab/admit.go` | `matrixlab admit` 策略检查 CLI |
| `cmd/dkgd`/`dkgctl`/`dkgexport` | 网络 DKG |
| `cmd/asnode`/`verifier` | AS partial/DLEQ/独立验证 |
| `cmd/auditor` | L1/evidence/sampling 审计 |
| `cmd/samplinglab` | 抽样策略仿真/演示数据生成 |
| `cmd/chaind`/`chainclient` | 模拟链注册/结算 |

旧路径在 `legacy/`，不要作为主路径修改。

## 5. 已知缺口

- `dkgd`/`asnode` 无 mTLS/认证/限流；1 个 AS 离线时 justification 的
  share 可被被动协调者拼出。
- Matrix/relay 元数据是公开自述，未和 chaind registry 绑定；一个进程仍只有
  一条 circuit。
- 随机抽样只覆盖 IPv4/TCP 双向流；UDP/单向流/QUIC 是低可审计性。
- 抽样假定 client 诚实登记/分类；commitment 不能证明候选集合完整。
- seed 目前由 auditor/公开输入提供；生产需要公开信标/VRF。
- `RESTRICTED` 已接入 client 准入与 publish 过滤；尚未接入运行时 reroute；
  没有自动罚没/申诉/质押扣减。
- `operator_id` 是公开自述，未和 chaind registry 绑定；跨 epoch 信誉仍不是强身份。
- Open Manifest 现在记录 6 条 pre-session grant ref；exit 仍走旧路径级
  `checkAudit` + client 二次签名，permissionless 只覆盖 node report 分支。
- 半签 receipt 目前只落本地 JSONL（`OpenHalfLedger`），尚未接入 Evidence
  Collector 上传面；`HELD` 只是记账标记，不是 escrow。
- 两层身份未实现：当前只有一层 `ClientBinding`（Client→单 pub/budget），没有 Root→Session 委托/撤销；设计见 `docs/OPTIMIZATION.md` §14。
- `PubOwners`（一 pub 一 client）与拒绝 superseded grant 结算已修；P0 结算正确性已修：Session 全局唯一 + 结算幂等键含 Client、Grant 过期按 `SettlementGrace`、结算按 Grant 锁定价；Stage 4A 后当前 `StateVersion=5`（v4→v5 迁移见 Stage 4A 文档）。
- payload 内链上身份交换、定时身份轮换未实现，设计见 `docs/OPTIMIZATION.md` §13。
- 50% session 重建、relay 运行时拒绝/reroute、Data Batch 未做。
- 物理交付不能证明；receipt 和抽样都只是概率性问责。

## 6. 接手指南

最新阶段进度以 `docs/STAGE4B_STAGE5_HANDOFF.md` 为准；Stage 4A/4A-R、Stage 3、Stage 2 分别查对应实现记录。`docs/AUDIT_INVENTORY.md`、`docs/GPT1.md`、`docs/GPT2.md`、`docs/HANDOFF.md` 与 `docs/OPTIMIZATION.md` 均是历史盘点/讨论快照，不是当前任务清单。

1. 先跑 `go test ./...` 和 `run_matrix_dist.sh`，确认基线。
2. 改哪一块，先读对应 `internal/*` 和 `docs/STAGE4B_STAGE5_HANDOFF.md`；需要历史设计背景时再查旧 `docs/HANDOFF.md`。
3. 一次只改一个阶段；每阶段都跑 build/test/script。
4. 不要用“新增一个中心服务”解决隐私问题；先看 DKG/AS/矩阵的现有分工。
5. 不要把“抽样异常”直接写成“罚没”；保持 WATCH/RESTRICTED 的可申诉性。
6. 完成后报告：改了什么、验证命令、仍不能证明什么。
