# 审计/计量能力盘点（Phase 0）

盘点时间：2026-12-13（历史快照，非当前状态总表）。以当时**工作区代码**为准，不照抄 `docs/GPT1.md` 的结论。

> **文档时效说明（2026-12-16）**：本文保留 Phase 0/1/2 的逐项调查过程与当时源码依据；Stage 3、Stage 4A、Stage 4A-R 及后续改动已经推进，本文部分状态、路径/行号和“未实现”结论可能过期。当前阶段状态请先读 `docs/STAGE4B_STAGE5_HANDOFF.md`，再读对应 Stage 设计/实现记录。不要把本文当作现行项目简介或最新 TODO 清单。
本文件最初覆盖盘点 + Evidence Coverage（Phase 1），第 6 节补记 Phase 2
（node-scoped 结算报告 + chaind 新分支）。未改抽样 Direction 语义、未引入
Observer/ExitMeter；exit 的旧结算路径未改。

## 0. 状态口径

- **已实现**：主路径跑通、有签名/校验、有测试或脚本断言。
- **部分实现**：原语存在，但端到端闭环或某一侧缺失。
- **未实现**：没有对应代码，或只有保留字段/状态常量。

## 1. 结论表（精简版）

| 能力 | 状态 | 代码位置（工作区行号） | 说明 / 缺口 | 本次修改 |
|---|---|---|---|---|
| 三链路 Receipt（L0/L1/L2，双向） | **已实现** | `internal/linkmeter/batch.go:84`（BatchReceipt）、`:260`（receiver 签名）、`:281`（sender 反签）、`:336`（双签校验）；`internal/linkmeter/verify.go:56`（逐行校验）；`cmd/matrixlab/main.go:144-145`（relay 正/反向 ledger）、`:840`（client L0） | 3 跳 = 6 条有向链路；每帧接收方签名 + 发送方反签；bitmap/byte 算术和 epoch 绑定在 `Validate` 里 | 否 |
| forward/reverse 独立计量 | **已实现** | `internal/linkmeter/linkmeter.go:44-78`（Direction、LinkID、ReverseLinkID）、`:174-217`（每方向独立 Counters）；`internal/linkmeter/sender.go` / `receiver.go` | 独立 seq/batch/receipt/ledger；方向是 link 身份的一部分，不能从一个字节计数器推断 | 否 |
| metercheck 双向校验 | **已实现** | `cmd/metercheck/main.go:35`（main）、`:185`（reverse 独立段）、`:266`（reverse 汇总）、`:272`（forward 锚定 grant/claim） | 正向锚 client grant / exit claim；反向锚 claim 的 exit key / grant 的 client key，两方向各自对账 | 否 |
| usage grant / claim | **已实现** | `internal/usage/usage.go:18`（Grant）、`:63`（Claim）、`:118`（Settle） | `Settle` 本身仍是 `min(grant,claim)`；authority 边界在 auditor 要求两者完全相等（`cmd/auditor/main.go:135-137`） | 否 |
| chaind per-node settle | **已实现（链层原语 + node report 分支）** | `internal/chainstore/chainstore.go:454`（Settle）、`:484-488`（`(session,node,epoch,direction)` 幂等）、`:495`（`amount == bytes*node.Price`）、`:228`（SettleRequest.NodeReport）、`:801`（checkNodeReport）；`internal/nodesettle/` | chaind 对任意已注册 node 都能结算；Phase 2 新增 node-scoped report 分支，exit 的 `checkAudit` 不变 | 是（Phase 2） |
| 多节点付款（端到端） | **已实现（Phase 2）** | `internal/nodesettle/report.go:67`（Report）、`build.go:47`（Build）；`cmd/auditor/node_settle.go:33`（CLI）；`cmd/chainclient/main.go:501/532`（grant / settle-node）；`cmd/matrixlab/main.go:139-140`（relay claims）；`scripts/run_matrix_dist.sh:789-830`（register pos0/pos1 + 4 settlements） | client 为每个 relay 签 `usage.Grant`，relay 用自己的 receipt key 签 `usage.Claim`，auditor 出 node report，chaind 新分支结算；exit 旧路径一行未改 | 是（Phase 2） |
| OpenManifest | **已实现** | `internal/evidence/manifest.go:80`（Manifest 结构）、`:139`（ExpectedPairs）、`:382`（Verify）；`cmd/matrixlab/evidence_manifest.go:63`（open/final 生成）；`scripts/run_matrix_dist.sh:323`（发数据前登记） | 登记 expected nodes/links/directions/mapping/deadline；**故意不含批次数** | 否 |
| FinalManifest / actual_ranges | **已实现** | `internal/evidence/manifest.go:67`（EvidenceRange）、`:296-311`（open 不得带 range、range 校验）；`cmd/matrixlab/evidence_manifest.go:346`（manifestRanges）；`scripts/run_matrix_dist.sh:534-540` | range 由发送方 ledger 的 min(FirstSeq)..max(LastSeq) 得到；单条 ledger 的 range 不区分 batch 边界 | 否（新增 coverage 消费它） |
| Evidence Collector 上传面 | **已实现** | `internal/evidence/server.go:19-25`（3 个 POST 路径）、`:199`（handlePost）；`internal/evidence/client.go:148`（Enqueue）、`:194`（UploadNow）；`internal/evidence/request.go:105`（Registry）；`cmd/evidence-uploader/main.go:168`（upload）、`:461`（registry） | 应用层 Ed25519 请求签名、nonce/timestamp、RequestID 幂等、注册节点校验、JSONL 持久化 | 否 |
| relay receipt 上传接线 | **已实现（本次核验确认）** | `scripts/run_matrix_dist.sh:218-222`（registry 含 client + relay-a/b + exit）、`:553-560`（4 个参与者各自 `upload -kind receipt`）；participant 文件带 `receipt_priv`（脚本 `:184-190` 断言） | **GPT1 §0.1 的“只上传 client / relay receipt 未接”与工作区不符**：relay receipt 已上传；本次只补 coverage 调用和“4 个不同 source node”断言 | 是（见第 3 节） |
| Evidence Coverage（node × link × direction） | **未实现 → 本次新增** | `internal/coverage/coverage.go:272`（Compute）、`:63`（Policy）、`:176`（Report）；`cmd/auditor/coverage.go:51`（CLI）；`cmd/auditor/main.go:54`（子命令分发）；`scripts/run_matrix_dist.sh:568` | 分母 = 双方登记 range 并集；状态含 EVIDENCE_COMPLETE / EVIDENCE_PENDING / MISSING_EVIDENCE / INVALID_EVIDENCE / INSUFFICIENT_COVERAGE / AUDIT_INCOMPLETE（方向无链路时 NOT_APPLICABLE）；每节点 forward/reverse 独立 VerifiedServiceVolume；低 coverage 不输出 slashing 结论 | **是（新增）** |
| Batch 事前承诺 | **未实现** | `internal/linkmeter/batch.go:21-27` 明确写着 sender 反签发生在接收之后，**不是 pre-send commitment**；`:281` SignBatchSender | 没有 BatchCommit/BatchManifest；同一节点签两份矛盾 batch 不能形成“承诺冲突”证据 | 否 |
| sampling 方向（只 FORWARD） | **部分实现** | `internal/sampling/sampling.go:59-62`（唯一 `DirectionForward`）、`:171`（Validate 只放 FORWARD）；`internal/sampling/commitment.go:20`（Commitment 无 direction 字段）；`cmd/matrixlab/flowaudit.go:35`（client 侧 TCP tracker）；`cmd/auditor/sampling_audit.go:304`（写死 FORWARD） | forward 抽样闭环已实现；reverse 抽样缺失，且加 reverse 需要改 commitment/签名域（schema 变更），本次按要求不动 | 否 |
| reputation / Wilson | **已实现** | `internal/reputation/window.go:35`（EvaluateWindow）、`:123`（WilsonInterval）；`internal/reputation/transition.go:28`（Next）；`internal/reputation/reputation.go:38`（Params）、`:46`（MaxSlashBps 预留=0） | Wilson 下界 + 最小样本；NORMAL→WATCH→RESTRICTED，恢复条件明确；`SLASHED` 只能外部治理设置 | 否 |
| admission gate | **已实现** | `cmd/matrixlab/admission.go:27`（loadAdmissionStatus）、`:62`（checkExitAdmission）；`cmd/matrixlab/admit.go:16`（CLI） | RESTRICTED/SUSPENDED/SLASHED 拒绝新 Session；WATCH 允许但应提高抽样率；是 client 侧策略 | 否 |
| publish 过滤 | **已实现** | `cmd/matrixlab/publish_scheme_c.go:353`（loadStatusFile）、`:368`（受限集合）、`:212`（SelectionConstraints）；`internal/torpath/selection.go:208`（约束建矩阵） | RESTRICTED/低 tier relay 在 publish 前过滤；矩阵是 per-client 分配，不要求覆盖所有 relay | 否 |
| AuditCase / Slash | **未实现** | 没有 `AuditCase`/`SlashPreview` 类型；`internal/reputation/reputation.go:46`（MaxSlashBps 仅预留 0）；`internal/reputation/transition.go:26-28`（永不进入 SLASHED）；`internal/torpath/status.go:13`（SLASHED 只是准入状态） | 没有案件状态机、裁决者池、证据包、申诉、质押扣减、链上 slash；`SLASHED` 只作为治理写入的外部状态 | 否 |
| 离线证据复核 | **部分实现** | `cmd/auditor/evidence_audit.go:40`（runEvidenceAuditCore）；`internal/evidence/audit.go:139`（RunAudit）；`internal/evidence/manifest.go:382`（manifest Verify）；`cmd/auditor/coverage.go:51`（本次新增） | 已能离线验 manifest/receipt/事件并出签名报告；缺可导出的完整 Evidence Package（case 元数据 + Merkle proof 包 + 报告打包）。coverage 补上了离线 per-node 覆盖率，但仍不是争议案件包 | **是（coverage CLI）** |
| Client / Exit Flow 记录 | **部分实现** | client：`cmd/matrixlab/flowaudit.go:35`（flowTracker）、`:135`/`:168`（正/反向观察）、`:210`（Candidates）；exit：无对应实现（evidence 类型只有 BatchReceipt/SessionEvent/SessionManifest，`internal/evidence/types.go:21-28`） | 只有 client 侧 TCP 流记录；exit 没有独立 Flow Tracker，因此做不了 §6.2 的端点交叉审计 | 否 |
| `audit_summary_hash` 上链 | **已实现** | `cmd/chainclient/main.go:75-101`（summary 参数/校验）；`internal/chainstore/chainstore.go:267-270`（Settlement 字段）；`scripts/run_matrix_dist.sh:599`（生成）、`:733-735` / `:756-758`（随 settle 提交） | 只是客户端签名的摘要绑定，不替代 mandatory audit report；原始证据不上链 | 否 |

## 2. 逐项核验方式（不是照抄文档）

- 用 `grep -n` 找到每个结构的定义、签名函数、验证函数和 CLI 调用点；
- 用 `scripts/run_matrix_dist.sh` 的实际调用顺序确认“谁在什么时候写/读/上传”；
- 用 `go test ./internal/linkmeter ./internal/evidence ./internal/chainstore ./internal/usage`
  确认现有原语的单测；
- 对“未实现”项（BatchCommit、AuditCase/Slash、reverse sampling、exit Flow）
  直接搜类型/函数名，确认不存在，而不是凭文档推断。

## 3. 本次实际改动（与盘点的对应关系）

1. `internal/coverage/`（新包）：纯函数、确定性、可单测的覆盖率测量；
   - 分母取**所有** FinalManifest `actual_ranges` 的并集（注释说明：单方缩小登记范围即可抬高自身 coverage）；
   - valid 需同时满足结构/双签/绑定/未重复/未重复序列/在 deadline(+grace) 内/在并集范围内；
   - 每 (node,link,direction) 输出 Expected/Valid/Missing/Invalid/Pending/Late/CoverageBPS/Status；
   - 每 node 每方向输出 `VerifiedServiceVolume`（forward/reverse 独立，含 volume_basis）；
   - 低 coverage 只测不判：`Scope`/`Limits` 明确写“不是 slashing 结论、不是结算金额”。
2. `cmd/auditor coverage`（新离线 CLI）：只读本地 manifest/JSONL/policy，
   输出结构化 JSON + 一行摘要；支持 `-session`/`-epoch` 过滤、`-client-pub` 钉生产者、
   `-now` 复算。
3. `scripts/run_matrix_dist.sh`：
   - 在 final manifest 之后调用 `bin/auditor coverage`，用 6 条本地 ledger 生成
     `$EVIDENCE_DIR/coverage.json` 并断言全绿；
   - 在 collector 查询里断言 receipt 来自 **4 个不同 source node**，显式证明 relay 上传面生效。
   - **未改**任何 relay 上传命令，因为工作区已经具备（见上表）。

### 3.1 Coverage CLI 示例

```bash
bin/auditor coverage \
  -open-manifest  evidence/open-manifest.json \
  -final-manifest evidence/final-manifest.json \
  -ledger   receipts-client.jsonl \
  -ledger   receipts-relay-a.jsonl \
  -ledger   receipts-relay-b.jsonl \
  -ledger   receipts-relay-a-rev.jsonl \
  -ledger   receipts-relay-b-rev.jsonl \
  -ledger   receipts-exit-rev.jsonl \
  -session matrix -epoch 1 \
  -out evidence/coverage.json
```

- `-final-manifest` 可重复；同一 `(link,direction)` 的 range 取并集。
- `-ledger` 可重复；每条 receipt 的 direction 来自 receipt 自身，
  因此也可把反向文件写成 `-ledger-rev`（同义别名）。
- `-policy` 可选：`{"min_coverage_bps":10000,"grace_seconds":0,"require_final":false}`；
  省略时 `min_coverage_bps=10000`（全量覆盖）.
- `-client-pub` 可钉住 OpenManifest 的 producer；省略时只做自签名校验并在
  `manifest_trust` 标 `self-signed-unpinned`。
- `-now` 可复算历史时刻；默认当前时间。

输出 JSON 顶层：`overall`（去重后的 pair 级汇总）、`cells`（node×link×direction）、
`nodes`（每节点 forward/reverse 的 `verified_service_volume`）、`notes`、`limits`。
`status` 是测量结论，不是裁决；报告里明确写了低 coverage 不能当 slashing 依据。

## 4. GPT1.md 与代码不符之处（明确列出）

> 编号说明：以下 `§0.1` / `§3.3.1` / `§4.2` / `§9.2` / `§6.2` 引用的是
> 2026-12-13 版 `docs/GPT1.md`。当前 `docs/GPT1.md` 已重写为“P1/P2 完成后的
> 安全审查与后续工程任务”（章节从“一、二、……”开始），这些旧编号不再对应；
> 本节保留为历史差异记录，当前任务书以 `docs/GPT1.md` 现文为准。

1. **旧 §0.1 “中间节点证据上报 未接：脚本只上传 client 的 manifest/event，relay receipt 留在本地 JSONL”**
   —— 与工作区不符。`scripts/run_matrix_dist.sh:218-222` 的 registry 已包含 2 个 relay + exit，
   `:553-560` 已分别上传 pos0/pos1/exit 的 forward/reverse receipt，`-require-all` 失败即退出。
   该结论可能对应旧版本；当前树不需要“补最小 registry/参数”。
2. **§0.1 “本轮真正的缺口只有四个”**
   —— 就本工作区而言，“中间节点证据上报”不是缺口；真正的缺口是
   端到端 per-node 付款流程、reverse 抽样、Coverage（本次补测量层）、可复核争议/AuditCase。
   另外“中间节点付款”应写成**部分实现**：chaind 的 per-node `/settle` 原语已存在，
   缺的是每 relay 的 grant/claim/report 生产与脚本接线，而不是链上接口。
3. **§3.3.1 步骤 2 “relay 提交 usage.Claim，bytes 不得超过下游对该节点签署的有效 Receipt 之和”**
   —— `usage.Claim` 本身仍只描述 `(session,node,epoch,bytes,packets,receipt_pub)`，
   不引用 receipt/批次；Phase 2 由 `nodesettle.Build` 对照 coverage/ledger 校验
   “claim ≥ coverage volume”，再由 chaind 的 `checkNodeReport` 绑定 verified bytes 与
   `audit_hash`。这仍是链下 auditor 的测量 + 链上报告校验，不是 claim 内嵌 receipt 证明。
4. **§4.2 “ExpectedEvidence 数量从 FinalManifest actual_ranges 取”**
   —— 代码里 `actual_ranges` 是**序列范围**（FirstSeq..LastSeq），不是 batch 数；
   `ledgerRange`（`cmd/matrixlab/evidence_manifest.go:371-413`）只取 min/max，
   不保留 batch 边界。因此 coverage 以“一个序列 = 一个 expected 单元”计量，
   而不是把 range 当成 batch 数。这是对 §4.2 的必要修正，已写在 `internal/coverage/doc.go`。
5. **§9.2 “现有 chainstore.Settlement 已含 node / direction / bytes / packets / amount /
   grant_hash / claim_hash / audit_hash，直接复用即可”**
   —— 基本正确；实际还多了 `audit_summary_hash` 和 `reverse_grant_hash`
   （`internal/chainstore/chainstore.go:255-274`）。`NodeSettlementEntry` 不应再落第二份账本，
   本次也未新增。
6. **§6.2 “Flow 级审计只审 Client 与 Exit”**
   —— 当前只有 client Flow Tracker；exit 侧没有 Flow 证据类型/实现
   （`internal/evidence/types.go:21-28`）。所以这一条应标为“部分实现/未实现 exit 侧”，
   不是“已有能力”。

## 5. 本次验证

```text
go build ./...        PASS
go vet ./...          PASS
go test ./...         PASS（含新增 internal/coverage + cmd/auditor coverage 测试）
bash -n scripts/run_matrix_dist.sh   PASS（语法）
```

`run_matrix_dist.sh` 需要 root/TUN/netns；当前会话 uid=1000，按任务约束**未运行**，
因此 E2E 覆盖率断言（`coverage.json` 全绿、4 个 source node）未在本机实测。

## 6. Phase 2：node-scoped 结算（本次补记）

### 6.1 报告绑定字段

`internal/nodesettle.Report` 除任务要求的
`Version/Session/Client/Node/Epoch/Direction/VerifiedBytes/VerifiedPackets/LinkIDs/ReceiptHashes/CoverageBPS/CreatedAt/AuditorPub/Sig`
外，还带：

- `GrantHash` / `ClaimHash`：把报告绑定到 client-signed grant 与 relay-signed claim，
  防止同一个 node report 被换一套授权/声明使用；
- `Role` + `Links[]`：`Links` 记录每条 link 的 sender/receiver 公钥、
  accepted_bytes/accepted_frames 和 receipt hashes，使
  “node 必须是 sender/receiver”“VerifiedBytes ≤ 相关 receipt accepted bytes 之和”
  能在只有报告、没有 ledger 的 chaind 侧真正校验；
- `Scope`：说明只测下游确认的服务量，不对目的端是否收到数据作任何断言。

签名域：`dvpn-node-settlement-report-v1\n` + 去掉 Sig 的规范 JSON；
receipt hash 的域是 `dvpn-node-receipt-v1\0` + 规范 JSON。
不复用 linkmeter 的 audit 域。

### 6.2 fail-closed 点

- `nodesettle.Build`：grant/claim 签名、session/node/epoch 匹配、claim.receipt_pub == node、
  grant.receipt_pub == coverage 的 client key、coverage 状态非 pending/incomplete、
  ledger 重算的 accepted bytes/frames 必须等于 coverage volume/valid count、
  claim/grant 的 bytes/packets 不得低于 verified volume、conflicting batch id 直接报错。
- `nodesettle.CheckConsistency`：version、身份字段、direction/role、link id 形态、
  node 在每条 link 上的角色、per-link receipt hash 有序唯一、
  verified ≤ accepted、grant/claim hash 形态、timestamp、auditor pub 长度。
- `chainstore.checkNodeReport`：auditor pin 签名、报告一致性、
  session/client/node/epoch/direction、grant/claim hash、bytes/packets 与请求一致、
  `audit_hash`（客户端签名的报告 hash）一致、报告单次使用；拒绝 Audit+NodeReport 同时出现，
  拒绝 node report 携带 reverse authorization。
- `chainclient settle-node`：重新验证报告 pin、grant/claim 签名与 cap、方向、
  grant/claim hash、amount == bytes * price 溢出检查；`SettleRequest.NodeReport` 与
  `AuditHash` 一起被 client 签名（`AuditHash` 进入 `SettleMessage`）。

### 6.3 与 exit 旧路径的隔离

- `SettleRequest` 只新增可选 `NodeReport` 字段；`Audit` 字段、`checkAudit` 函数、
  `paid == totals`、forward 恰好 3 条 link 的 `linkmeter.CheckConsistency` 均未改。
- `Settle` 仅在 `req.NodeReport != nil` 时走 `checkNodeReport`，否则仍调用原 `checkAudit`。
- `Settlement.AuditHash` 继续只存报告 hash：exit 报告或 node report 二选一，
  原始报告不落链。
- `matrixlab relay` 新增 `-node-claim-out` / `-node-claim-out-rev`；exit 的
  `-claim-out` 逻辑未改。relay claim 用 participant JSON 里的 `receipt_priv`
  （relay 自己的 receipt key）签名，node id = hex(receipt_pub)，不复用 client key。
- 新 CLI 失败时不会伪造报告：`Build` 在 ledger 无法复现 coverage volume 时直接退出。

### 6.4 Phase 2 验证

```text
go build ./...        PASS
go vet ./...          PASS
go test ./...         PASS（42 packages ok, 0 FAIL）
go test ./internal/nodesettle/ ./internal/chainstore/ ./cmd/auditor/ ./cmd/chainclient/ ./cmd/matrixlab/  PASS
bash -n scripts/run_matrix_dist.sh   PASS（语法）
```

非 TUN 的手工集成（本机 uid=1000，可运行）：
chaind + chainclient register/grant/settle-node + auditor node-settle-report 成功；
settlement amount == bytes*price；重复提交返回 409 `auditor report already used`。

`run_matrix_dist.sh` 的完整 TUN/netns E2E 仍需 root/TUN，本次未运行；因此
relay `-node-claim-out*` 的最终值、脚本 4 条 relay settlement 断言未在完整链路实测。

## 7. P1/P2：Grant 事前授权 + Receipt 拒签状态机（2026-12-14）

### 7.1 P1 改动

| 能力 | 位置 | 说明 |
|---|---|---|
| Grant v3 签名域 | `internal/usage/usage.go` | 新增 `Version/GrantVersion/Link/Direction/MaxBytes/MaxPackets/Price/Expiry/Nonce/BudgetSubject/ClientPub`；canonical JSON + 域分隔；`VerifyGrantAt` 校验 expiry |
| Claim v2 | 同上 | `Link/Direction/GrantHash` 进入签名域；旧 claim 签名不再接受 |
| Grant 注册 | `internal/chainstore/chainstore.go` `RegisterGrant` | 校验 grant 签名/节点价格/expiry；`ClientBinding` 绑定 client→签名公钥+budget subject；同 lineage 替换必须升版本且不缩容 |
| 持久化 | `internal/chainstore/persist.go` | `StateVersion=4`（P1 时为 3）；`Grants/GrantKeys/ClientBindings/PubOwners/SessionOwners` 从 grant 记录重建，结算仍只存 hashes |
| Permissionless 结算 | `chainstore.Settle` + `SettleRequest.Permissionless` | node report 分支必须引用已注册 grant；校验 cap/expiry/direction/link/price，不要求 client 二次签名；exit 旧 `checkAudit` 未改 |
| HTTP | `POST /grant`（`cmd/chaind/server.go`） | grant 注册；错误映射 400/401/409 |
| CLI | `cmd/chainclient` | `grant` 生成 v3；`grant-register` 注册；`settle-node -permissionless` 无 client key |
| 节点前置拒绝 | `cmd/matrixlab relay -grant-fwd/-grant-rev` | 在接收/转发前检查 cap；超限 drop，不签 receipt、不计数 |
| OpenManifest | `internal/evidence/manifest.go` + `evidence-manifest -grant-ref` | `GrantRefs` 记录每条 pre-session grant |

### 7.2 P2 改动

| 能力 | 位置 | 说明 |
|---|---|---|
| 半签 receipt 落盘 | `internal/linkmeter/receiver.go` `OpenHalfLedger` | receiver 签名后写 JSONL；无 sender 反签；`Close` 关闭 |
| 状态机 | `internal/receiptstate` | `EXPECTED/CONFIRMED/MISSING_RECEIVER/UNCOUNTERSIGNED/CONFLICT/LATE`；同一序列只进入一个状态；`CONFLICT` 优先；缺失零 verified bytes |
| Auditor CLI | `cmd/auditor/receipt_state.go` | `auditor receipt-state` 读 open/final manifest + dual/half ledgers |
| HELD | `internal/nodesettle/report.go` + `chainstore.Settlement` | `HeldBytes/HeldPackets/HeldReason`；只记录不付不退，不是 escrow |
| 脚本 | `scripts/run_matrix_dist.sh` | 预签/注册 6 条 grant；relay/client 写 half ledger；receipt-state 断言全 CONFIRMED |

### 7.3 验证

```text
go build ./...        PASS
go vet ./...          PASS
go test ./...         PASS
bash -n scripts/run_matrix_dist.sh  PASS（语法；TUN E2E 需 root，本机 uid=1000 未跑）
```

新增测试重点：

- `internal/usage`：direction/link 进入签名域、expiry、client_pub 绑定、claim→grant hash 绑定；
- `internal/chainstore/grant_test.go`：permissionless、cap、不可缩小、版本、client binding、expiry、direction mismatch；
- `cmd/chaind/grant_test.go`：`POST /grant` + permissionless `/settle` 的 HTTP 闭环；
- `internal/nodesettle`：claim/grant link+direction、held 字段；
- `internal/receiptstate` + `cmd/auditor/receipt_state_test.go`：六态、冲突优先级、late/grace、half vs missing；
- `internal/linkmeter/receiver_half_test.go`：半签 receipt 落盘、单批次一行、不是双签；
- `cmd/matrixlab/grant_test.go`：quota 前置拒绝、grant link 绑定。

### 7.4 仍不能证明 / 未做

- exit 仍走旧路径级 `checkAudit` 和 client 二次签名；P1 的 permissionless 只覆盖
  node report 分支；
- grant 的 cap 是链上记录，不是真实付款方扣款/escrow；`Earned` 只是记账；
- 半签 receipt 只是本地 JSONL 证据，尚未接入 Evidence Collector 的上传面；
- payload 内链上身份交换、定时身份轮换未实现（见 `docs/OPTIMIZATION.md` §13）；
- TUN E2E 脚本的 relay grant quota、half ledger、receipt-state 断言未在本机实测。


## 8. 身份审查与最小修复（2026-12-14）

### 8.1 当前实现

- `ClientBinding` 只存 `Client -> Pub + BudgetSubject + BoundAt`；由第一次 `RegisterGrant` 创建，后续同 Client 换 pub/budget 会被拒绝。
- `Grant.ClientPub` 就是 Grant 签名者；没有 Root Identity、Session/Epoch Key 或 root→session 授权凭证。
- 没有 ClientBinding 的版本、撤销、轮换接口；budget subject 是首次 Grant 自选字符串。
- `Session` 是 Grant/Claim/Report/Manifest 的签名字段，但没有 session key 注册表去约束“谁可以创建这个 Session”。

### 8.2 已修问题

- `PubOwners`：新增 pub→Client 反向索引，一个签名 key 只能属于一个 Client；持久化并在 `normalize` 重建。
- `ErrGrantSuperseded`：同一 Grant lineage 注册新版本后，旧 grant hash 不再允许结算，避免“旧 cap + 新 cap”累计超限。
- P0 结算正确性（2026-12-14）：
  - `grantKey` 和结算幂等键加入 Client；新增 `SessionOwners`（session→client）强制 Session 全局唯一，第二个 Client 复用同一 Session 返回 `ErrSessionOwned`。
  - `Options.SettlementGrace` + chaind `-settlement-grace`（默认 24h）：Grant `Expiry` 只限制新服务，服务发生在 Expiry 前、结算在 Expiry 后仍可结算；无 grace 时仍拒绝。
  - 结算金额使用注册 Grant 锁定的 `Price`，legacy 无 Grant 路径才用 `node.Price`；`Settlement.Price` 记录实际使用价格。
  - `StateVersion=4`，v3 状态在 `normalize` 中重建新索引；旧 Settlement 的 `Price=0` 按 `node.Price` 迁移。
- 新增测试：`TestSupersededGrantCannotSettle`、`TestOnePubCannotOwnMultipleClients`、`TestGrantUsageSurvivesRestart`、`TestTwoClientsSameSessionDoNotCollide`、`TestGrantSettlementGrace`、`TestSettlementUsesGrantPrice`、`TestV3StateUpgradesToV4`；`StateVersion=4`。

### 8.3 未做

- Root/Session 两层身份、SessionKeyCert、撤销/轮换均未实现；设计见 `docs/OPTIMIZATION.md` §14。
- 根身份认证仍是自证：新建 Client ID 可以用自己的 key 自证；原型接受这一点，生产需要预算锁定/治理/旧 root 轮换签名等外部锚。
