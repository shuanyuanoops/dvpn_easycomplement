# Stage 3：Settlement Evidence Alignment 设计稿

状态：**REVISED（已自审并采纳独立 Agent review）— Stage 3 已实现**
日期：2026-12-15
范围：`dvpn-sim` Stage 3（Grant/Claim/Coverage/NodeReport/Settlement 证据对齐、Exit 身份统一、旧结算路径防绕过）。

> 本阶段不新增链上状态、数据库、外部服务或信任主体；不修改 Grant/Claim/Settlement/Report/Receipt/Manifest 的签名域与 JSON schema。
> 工作区存在大量既有未提交修改；本阶段只改必要文件，不覆盖无关 dirty changes。
>
> **Stage 4A 后续修订（2026-12-15）**：本文中“Settlement 无 Link 字段、`StateVersion` 保持 4、同一 Node/Direction/Epoch 只能有一个 Link settlement、同节点多 link cells 整单拒绝”的 Stage 3 v1 临时限制已被 Stage 4A 取代：Settlement 现已新增 `Link` 字段并升级 `StateVersion=5`（v4 迁移），不同 Link 可独立结算；每个 Grant/Claim/NodeReport 仍保持单 Link scope；`nodesettle.Build` 改为按 Grant.Link 选择 Cell。历史 review 记录保留原文以反映 Stage 3 当时决策，当前实现以 `docs/STAGE4_SETTLEMENT_LINK_SCOPE.md` 为准。

## 1. 已证实事实（以当前工作区代码为准）

### 1.1 Grant / Claim / NodeReport / Settlement 现有绑定链

1. **Grant v3**（`internal/usage/usage.go`）签名域包含：
   `Session, Client, BudgetSubject, Node, Link, Direction, Epoch, MaxBytes, MaxPackets, Price, Expiry, Nonce, ReceiptPub, ClientPub/Pub`。
   `VerifyGrantAt` 严格按 `now.Unix() > Expiry`；`VerifyGrantForSettlementAt` 只用于结算 grace。
2. **Claim v2**（`internal/usage/usage.go`）包含：
   `Session, Node, Link, Direction, Epoch, Bytes, Packets, GrantHash, ReceiptPub, Pub, Sig`。
   `VerifyClaim` 校验签名、方向、link、cap 非负、GrantHash 形态；**不要求 `Pub == ReceiptPub`**，也不要求 `Node == hex(ReceiptPub)`（由上层校验）。
3. **Grant 注册**（`internal/chainstore/chainstore.go` `RegisterGrant`）：
   - 校验 Grant v3 签名/expiry、注册 node active、`Grant.Price == Node.Price`；
   - `ClientBinding`/`PubOwners`/`SessionOwners` 绑定；
   - `GrantKeys` lineage key = `client/session/node/epoch/link/direction`，替换必须升 `GrantVersion`、不缩 cap、不降 expiry、不改 price；
   - 持久化 `GrantRecord.UsedBytes/UsedPackets`；同 GrantHash 重复注册幂等返回既有记录。
4. **NodeReport Builder**（`internal/nodesettle/build.go`）：
   - `validateGrantClaim` 校验 Grant/Claim 签名、settlement grace、Grant 的 Session/Epoch/Node 与 coverage/输入一致、方向/link 一致、Claim.GrantHash==GrantHash、Claim.Session/Epoch/Node==coverage/input.Node、`hex(Claim.ReceiptPub)==in.Node`、Grant.ReceiptPub==coverage client node pub；
   - coverage 状态只允许 `COMPLETE/INSUFFICIENT/INVALID/MISSING`（Pending/Incomplete 拒绝）；`VerifiedServiceVolume` 必须 >0，且 `scanReceipts` 从原始双签 receipts 独立重算并要求 acceptedBytes==coverage verified volume、acceptedFrames==coverage valid count；
   - 约束 `Claim.Bytes/Packets >= Verified`、`Claim <= Grant cap`、`Grant cap >= Verified`；`Held = Claim - Verified`，`HeldReason="UNCONFIRMED_RECEIPTS"`；超过 Grant cap 整单拒绝，不 clamp；输出 `Report.Verified/ClaimHash/GrantHash/Links/Role/CoverageBPS`。
5. **NodeReport 签名/一致性**（`internal/nodesettle/report.go`）：
   - `CheckConsistency` 要求 `Node` 是 32 字节 Ed25519 key hex，并必须是 report Role 对应所有 `Links` 的 sender 或 receiver；要求每个 link id 是 session 的 3 个位置之一、receipt hashes 有序唯一、per-link accepted bytes/frames 重建 verified <= accepted、verified+held 不溢出；
   - 目前**允许多个 `Links`**（只要求每个 link 的 endpoint 都匹配 Node），未强制 one Grant ↔ one Link。
6. **chainstore NodeReport 结算**（`internal/chainstore/chainstore.go`）：
   - `Settle` 先 `checkNodeReport`：pinned auditor 验签、report consistency、Session/Client/Node/Epoch/Direction 与请求一致、GrantHash/ClaimHash 与请求一致、`report.VerifiedBytes/Packets == req.Bytes/Packets`、AuditHash 匹配、report hash 同方向不可重用；`Audit` 与 `NodeReport` 互斥；NodeReport 不能带 ReverseGrant；
   - 然后 `grantForSettlement(..., require=true)`：要求已注册 Grant、scope 匹配、expiry+grace、remaining cap（安全减法）、非 superseded、client binding、`report.LinkIDs` 包含 Grant.Link；**只检查包含关系，不检查 report 是否混入其它 link**；
   - **未检查隐含 Claim = Verified + Held 是否超过 Grant cap**：直连 `POST /settle` 可提交 Verified<=cap 但 Held 巨大、总 Claim>cap 的 report 并结算 Verified，违反“Claim>cap 整单拒绝”；
   - 金额使用 `GrantRecord.Price`（locked price），`Amount == Bytes*Price`（溢出检查）；更新 `GrantRecord.UsedBytes/UsedPackets`、`Node.Earned`、`State.Paid`，写入 Settlement（Held 仅记录，不支付不退款）。
7. **chainclient settle-node**（`cmd/chainclient/main.go`）：
   - 校验 pinned auditor report、Grant/Claim 签名/expiry grace、Grant/Claim/Report 的 Session/Client/Node/Epoch/Direction/Link 关系、GrantHash/ClaimHash 与文档一致、报告 link 在 report.LinkIDs 中、`validateSettlementCaps`（Verified<=Claim<=cap）、金额溢出；
   - 目前**未显式校验 `Claim.Pub == Claim.ReceiptPub == report.Node`、`len(report.Links)==1 && report.Links[0].LinkID==g.Link`、`Held == Claim - Verified`**（依赖 Builder/Report 一致性）。
8. **Coverage**（`internal/coverage/coverage.go`）：
   - 只接受结构有效且 `VerifyBatchBoth` 通过的双签 BatchReceipt；重复 batch/重叠 sequence/冲突 batch/超时/越界 receipt 被 invalid/忽略；
   - `NodeCoverage.Forward/Reverse.VerifiedServiceVolume` 按角色选取 valid receipts 的 sender accepted bytes（若节点是 sender）或否则 terminal receiver accepted bytes，不是两者相加；`SenderVerifiedBytes/ReceiverVerifiedBytes` 各自记录；`CoverageBPS/Status` 独立计算；
   - `StatusInvalid/Missing/Insufficient` 下只要存在 valid receipts，`VerifiedServiceVolume` 仍可非零；`StatusPending/Incomplete` 不允许 Build。
9. **Half Receipt**：`internal/linkmeter/receiver.go` 的 half ledger 只含 receiver 签名（`SenderSignature` 为空），`VerifyBatchBoth` 会失败；coverage/`nodesettle.scanReceipts` 不会把它计入 Verified；证据 Collector 的 BatchReceipt `ParseEvidence` 也调用 `VerifyBatchBoth`。本阶段需用测试固定该行为，不将其接入 Verified。

### 1.2 身份关系现状与已证实冲突

| 身份位置 | 当前实际值（生产脚本） | 绑定/校验 |
|---|---|---|
| Exit chain Node ID（chaind registry） | `hex(ExitPub X25519)`（`scripts/run_matrix_dist.sh` `EXIT_NODE`） | 节点注册签名只证明运营 key，不要求 Node 字符串等于 key |
| Exit `Grant.Node` | `$EXIT_NODE`（X25519 hex，`make_grant`） | `RegisterGrant` 要求注册 node 存在且 `Grant.Price==Node.Price`；数据面 `relayChainNodeID` 对 exit 也返回 X25519 hex |
| Exit pre-session `Grant.ReceiptPub` | 客户端 Ed25519 receipt pub (`CLIENT_RECEIPT_PUB`) | `nodesettle.validateGrantClaim` 要求等于 coverage client node pub |
| Exit receipt signer（L2 receipt/Duplicate/Claim.ReceiptPub） | Exit 的 Ed25519 receipt key (`r.ReceiptPub`) | 双签 receipts/Manifest mapping 使用该 key |
| Exit legacy `Claim.Node` | `hex(ExitPub X25519)`（`cmd/matrixlab/main.go` exit claim） | 与 Grant.Node 字符串相等 |
| Exit legacy `Claim.Pub`（签名 key） | exit 进程临时生成的新 Ed25519 key，不等于 `ReceiptPub` | `VerifyClaim` 只验签，不要求 Pub==ReceiptPub |
| OpenManifest exit node / coverage exit NodeID | `hex(Exit receipt Ed25519 pub)`（`evidence_manifest.go`） | Manifest `NodeRef.Pub` 与 mapping 的 sender/receiver key 都是 receipt key |
| NodeReport `Node`（新路径） | 被 `nodesettle`/`Report.CheckConsistency` 要求为 Ed25519 key hex，且等于 link sender/receiver key | 因此当前 X25519 的 chain/exit Grant Node **无法**生成/提交 Exit NodeReport |
| chainstore scope | key = `Client/Session/Node/Epoch/Link/Direction`；NodeReport 归属由 `req.Node/GrantHash/report.Node` 绑定 | 目前 NodeReport 可含多 link，且 legacy Audit 路径在 GrantRecord 缺失时回退 `node.Price` |

**结论**：Exit 目前存在身份分裂：chain 注册/Grant/legacy Claim 使用 X25519 ExitPub，而 receipts/manifest/coverage/NodeReport 使用 Ed25519 receipt key；同时 legacy claim 签名 key 与 receipt key 分离，且 `Manifest.GrantRefs` 未校验 `ref.Node` 是 expected node。该分裂使 Exit 无法走 NodeReport 新路径，旧路径依赖未注册动态 grant 和 `node.Price`。

### 1.3 旧结算路径与覆盖缺口

1. **Legacy Exit Audit 路径**：
   - `cmd/matrixlab` client `-usage-out` 生成动态 `grant.json`（MaxBytes/Packets 随用量更新，未注册 chaind）；
   - exit `-claim-out` 生成 legacy claim（当前无 GrantHash、Node=X25519、Pub=临时 key）；
   - `cmd/auditor` + `linkmeter.VerifyLedgers` 锚定 grant.ReceiptPub=L0 sender、claim.ReceiptPub=L2 receiver，要求三条 forward link 总量相等且等于 grant/claim paid；`grant.MaxBytes == claim.Bytes` 严格相等（cap 不能大于 claim）；
   - `cmd/chainclient settle` 提交 Audit 报告；`chainstore.checkAudit` 验证 report 身份/hashes/totals；`grantForSettlement(require=false)`：
     * 有已注册 Grant 时校验 scope/expiry/remaining cap/price/binding；
     * **找不到 GrantRecord 时返回 hasGrant=false，`Settle` 使用 `node.Price`**（禁止的 fallback）；
     * legacy report 不检查 Grant.Link 与 report link 的绑定；
     * legacy chainclient reverse 分支未重新 `VerifyGrant/VerifyClaim`（只 hash 绑定），也未检查 expiry。
2. **覆盖缺口清单**（对应冻结语义）：
   - Exit NodeID / receipt signer / Grant Node / NodeReport Node / chainstore scope 不一致（见 §1.2）；
   - `nodesettle.Build`/`Report.CheckConsistency`/chainclient/chainstore 未禁止 NodeReport 混入多个 links（one Grant=one Link 不成立）；
   - Claim signer `Pub` 未与 `ReceiptPub`/Node 绑定；
   - chainclient settle-node 未校验 Held=Claim-Verified 与 report 单 link/grant link；
   - legacy 路径可 fallback `node.Price`、可引用未注册 GrantHash、未绑定 Grant.Link、legacy reverse 缺 grant/claim 签名/expiry 校验；
   - `Manifest.GrantRefs` 未校验 ref.Node 属于 expected nodes；
   - 缺少明确测试：low Coverage + valid Verified、Coverage 高不自动认可 Claim、Half Receipt 不计入 Verified、duplicate grant/report/idempotency、旧路径不能绕过 Grant、Exit identity/signer/scope mismatch。

## 2. 冻结语义与本次对齐口径

1. **授权 scope**：一个 Grant 只绑定一个 `(Node, Link, Direction, Epoch, Session, Client)`；不能跨 node/link/direction/epoch 混用。不同 node/direction/epoch/session 的授权 scope 分别 claim/settle。**v1 拓扑约束**：当前 Settlement 幂等/状态键为 `(Client, Session, Node, Epoch, Direction)` 且无 Link 字段；因此同一 Session/Epoch/Node/Direction 只允许一个 link/scope，若 coverage/report 出现多个 link 则整单拒绝（不聚合、不隐式拆分）；不为多 link 同节点/方向修改 Settlement 状态/schema（该扩展需单独批准）。
2. **NodeReport 单 scope**：每个 NodeReport 只能包含 Grant 指定的唯一 link；`report.Node == Grant.Node == Claim.Node == Claim.Pub == Claim.ReceiptPub == link 对应端 receipt key`，且 `report.Session/Client/Epoch/Direction == Grant`；`report.GrantHash == usage.GrantHash(Grant)`；`report.ClaimHash == usage.ClaimHash(Claim)`。
3. **数量口径**：
   - `CoverageBPS/Status` 只描述证据覆盖，不直接增减金额；低 coverage 不清零由有效收据独立重算的 `Verified`；高 coverage 不自动认可 Claim。
   - `VerifiedBytes/Packets = coverage VerifiedServiceVolume` 且必须由原始双签 receipts 独立重算复现；Half Receipt 不进入 Verified。
   - `Claim` 是节点声明量；`Claim < Verified` 拒绝；`Claim > Grant cap` 整单拒绝不 clamp；`Verified <= Claim <= Grant cap` 才可结算。
   - `Held = Claim - Verified` 仅是未确认差额/差异记账，不支付、不退款、不是 escrow；结算金额只按 `Verified * locked price`。
4. **Grant expiry/grace**：数据面严格 expiry；结算 grace 只允许迟到提交证据；数据面不使用 grace。
5. **旧路径**：保留 Legacy `AuditReport` 结算代码路径（新路径完全验证前兼容旧报告/CLI），但必须：
   - 引用已注册 GrantRecord；缺失 → 拒绝（`ErrGrantRequired`），不使用 `node.Price` fallback；
   - 使用 GrantRecord 锁定 price、cap、expiry+grace、superseded、client binding；
   - Grant.Link 必须在 Legacy report 对应方向的三个 link 中；
   - Legacy 报告仍经 pinned auditor 验签、单次使用、client hash 绑定；不再作为绕过新 Grant 约束的入口。
6. **不修改协议**：不改 Grant v3/Claim v2/Receipt/AuditReport/NodeReport/Settlement 的 JSON schema 或签名域；不新增链上状态/DB/外部服务/信任主体。仅允许 runtime config（`ClientFile.exit_receipt_pub`）和 CLI 输出扩展。

## 3. 最小修改方案

### 3.1 Exit 身份统一（runtime/config + 本地流程，不改协议字段）

1. `internal/matrix/matrix.go`：`ClientFile` 增加 `ExitReceiptPub []byte json:"exit_receipt_pub,omitempty"`（runtime-only）；`ReadClient` 校验若非空则 32 字节。
2. `internal/setup/setup.go`：`Resolve` 为 client runtime 填入 `ExitReceiptPub`（从 matrix `receipt_pub(row.ExitPub)`）。
3. `cmd/matrixlab/main.go`：
   - `relayChainNodeID` 对所有位置（含 exit）返回 `hex(r.ReceiptPub)`；X25519 ExitPub 只保留为网络加密公钥；
   - exit legacy claim：`Node = hex(r.ReceiptPub)`；用 receipt key 本身签 Claim（`Pub = ReceiptPub = r.ReceiptPub`），不再用临时 key；forward claim 写 `GrantHash = grantFwdHash`（如有），reverse claim 写 `GrantHash = grantRevHash`；
   - **复用既有 `-node-claim-out-rev`**：exit 的 reverse claim 使用现有 `writeNodeClaim(Reverse)`（`inRevSend.Status()` 的已确认双签 bytes/frames、Node=receipt pub、GrantHash=grantRevHash、签字 key=receipt key），不新增 TUN 计数或 claim 文件格式；脚本为 exit 传入 `-node-claim-out-rev "$TMP/claim-rev.json"`；保留 forward `-claim-out`（更新 Node/signer/GrantHash）；
   - client 动态 legacy `grant.json` 的 `Node = hex(c.ExitReceiptPub)`（缺失则报错，提示重新 resolve）；这样动态 legacy seed、claim、pre-session grant、manifest/coverage 全部使用 receipt pub。
4. `scripts/run_matrix_dist.sh`：`EXIT_NODE` 改为 exit receipt pub（从 `$TMP/$EXIT_LABEL.json` 或 matrix `receipt_pubs` 映射读取）；注册 exit node、生成 exit grants、reverse-grant、manifest 等随之统一；legacy audit/metercheck 使用 registered `GRANT_EXIT_FWD` 与 forward claim（不再用动态 `grant.json` 做结算授权）；Exit reverse 改走 NodeReport 新路径（见 §3.4）。保留动态 `grant.json` 仅作为客户端声明/兼容演示与脚本等待一致性的观测。
5. `internal/nodesettle/build.go` / `cmd/chainclient/main.go` / `internal/chainstore/chainstore.go` 增加身份一致性检查：
   - `validateGrantClaim`：要求 `bytes.Equal(c.Pub, c.ReceiptPub)`、`hex(c.ReceiptPub)==in.Node`、`hex(g.ReceiptPub)==coverage client pub`、`c.GrantHash==GrantHash(g)` 等；
   - chainclient settle-node：要求 `hex(c.Pub)==report.Node` 且 `bytes.Equal(c.Pub,c.ReceiptPub)`；
   - legacy auditor/chainclient 边界：验签 Grant/Claim 后要求 `hex(claim.ReceiptPub)==grant.Node` 且 `claim.Pub==claim.ReceiptPub`，并保留 `VerifyLedgers` 对 L0 grant.ReceiptPub / L2 claim.ReceiptPub 的锚定（测试 fixture 与脚本同步使用 receipt-pub NodeID）；
   - chainstore 新路径由 `Report.CheckConsistency` + `grantForSettlement` 保证 `report.Node==req.Node==grant.Node`、link endpoint==node receipt key；legacy 路径保持旧 `AuditReport` 格式与旧 node 标签兼容（chainstore 看不到原始 claim，依赖 pinned auditor 验签 + client 签名），但要求 registered Grant 的 scope/price/cap/expiry/link 与 report 对应方向 links 一致。

### 3.2 Grant/NodeReport/Link/Direction/Epoch/GrantHash 绑定强化

1. `internal/nodesettle/build.go`：
   - 在 `contributingCells` 后强制：所有 contributing cells 的 `LinkID == in.Grant.Link`，且 `len(linkSet)==1`；否则整单拒绝（mixed links/scope mismatch）；不再把多 link 聚合到一个 report。
   - `validateGrantClaim` 保持/补强：Grant/Claim 的 Session/Epoch/Node/Link/Direction 与 coverage/input 一致；Claim.GrantHash 绑定；Claim signer 绑定；Grant link 必须出现在最终 `links`。
2. `internal/nodesettle/report.go` `CheckConsistency`：
   - 要求 `len(Links)==1 && len(LinkIDs)==1`（一个 NodeReport 一个授权 link scope）；
   - 保留现有 verified<=sum accepted、receipt hashes union、held reason/overflow 检查；Node 必须等于该唯一 link 的 sender/receiver（按 Role）。
3. `internal/chainstore/chainstore.go` `checkNodeReport`/`grantForSettlement`：
   - NodeReport 路径校验 report 单 link 且 `rec.Link == report.LinkIDs[0]`；
   - 校验 `report.Node == req.Node == rec.Node`（已有 scope 检查）、`rec.Direction==dir`、`rec.Epoch==req.Epoch`、`rec.Session/Client`；
   - `req.Bytes/Packets == report.Verified`；cap remaining；Held 仅记录（不进入 Amount）；
   - **隐含 Claim cap 检查**：对 NodeReport 计算 `claimedBytes = VerifiedBytes + HeldBytes`、`claimedPackets = VerifiedPackets + HeldPackets`（uint64/int64 溢出安全），要求 `claimedBytes/Packets <= rec.MaxBytes - rec.UsedBytes / rec.MaxPackets - rec.UsedPackets`，超限返回 `ErrGrantCap`，整单拒绝不 clamp；`HeldReason` 仅作为 discrepancy 标记，不计入 Amount。
4. `cmd/chainclient/main.go` settle-node：
   - 校验 `len(report.Links)==1` 且 `report.Links[0].LinkID == g.Link`；
   - 校验 `Claim.Pub == Claim.ReceiptPub == report.Node`；
   - 校验 `report.HeldBytes/Packets == uint64(c.Bytes-verified)` / `uint64(c.Packets-verified)`（在 Claim>=Verified 前提下；HeldReason 与 held 一致性由 report.CheckConsistency）；
   - 保持 `validateSettlementCaps`（Verified<=Claim<=cap、claim 超 cap 整单拒绝）与金额溢出检查；不 clamp。

### 3.3 Claim/Verified/Coverage/Held 口径

- 不改变 coverage 算法，也不把 CoverageBPS 当乘数；保留 `StatusInsufficient/Missing/Invalid` + 正 `Verified` 可 Build 的现有规则（低 Coverage 不清零 Verified），PENDING/INCOMPLETE 仍拒绝。
- Build 继续按 `Held=Claim-Verified` 记账；chainstore 只按 `report.Verified*price` 结算，held 不支付。
- 新增测试固定：低 Coverage + valid Verified 仍可生成正确 report；高 Coverage + Claim>Verified 时不按 Claim 支付、Held 正确；Half Receipt 不增加 Verified；Claim<Verified / Claim>cap 整单拒绝。

### 3.4 旧结算路径防绕过与脚本对齐

1. `internal/chainstore/chainstore.go`：
   - 删除 `node.Price` fallback；所有 settlement（NodeReport 与 legacy Audit）必须找到 registered `GrantRecord`，否则 `ErrGrantRequired`；
   - `grantForSettlement` 统一校验 scope/expiry+grace/safe remaining cap/superseded/binding；增加 link 绑定：
     * NodeReport：单一 link == rec.Link；
     * Legacy Audit（仅 exit 兼容路径）：forward 要求 `rec.Link == LinkID(session, 2)`（L2），reverse 要求 `rec.Link == ReverseLinkID(session, 2)`（L2/reverse）；不接受 3 条路径中任意 link（避免 grant 绑定到 L0/L1 却结算 L2 exit 的绕过）。Legacy chainstore 不持有原始 Claim/Grant 文档，Claim signer/Claim bytes 一致性由 pinned auditor + legacy auditor/chainclient 边界保证并在文档中明确；
   - `Settle` 只用 `grantRec.Price`（locked），移除 `price := node.Price` 分支；`Amount == req.Bytes * price`、溢出检查不变。
2. `cmd/auditor/main.go` Legacy 审计：
   - 保留 Grant/Claim 签名校验（`usage.Settle`）；新增 `claim.GrantHash` 非空且等于 `GrantHash(g)`、`claim.Bytes <= grant.MaxBytes && claim.Packets <= grant.MaxPackets`（Claim 超 cap 拒绝，不 clamp）、`claim.Pub==claim.ReceiptPub` 且 `hex(claim.ReceiptPub)==grant.Node` 的语义校验；`VerifyLedgers` 仍独立验证三条 forward/reverse 批次链；common-prefix truncation 测试仍应 FAIL（ledger totals 与 paid 不符）；
   - 为保持既有“anchors 不匹配仍写 signed FAIL report”测试语义，claim `ReceiptPub`/anchor 校验仍通过 `VerifyLedgers` 产出 signed FAIL；签名身份/scope 约束以 signed FAIL report + 非零退出拒绝，不生成 PASS。
3. `cmd/chainclient/main.go` Legacy settle：
   - 显式 `VerifyGrant`/`VerifyClaim`（含 reverse 分支）、settlement grace expiry 检查、`claim.GrantHash` 非空等于 `GrantHash(g)`、`claim.Pub==claim.ReceiptPub` 且 `hex(claim.ReceiptPub)==grant.Node`、Grant/Claim Session/Node/Epoch/Direction/Link 一致；
   - 改为 `claim <= grant cap` 整单拒绝（不要求 cap==claim；不 clamp）；forward paid=claim 且 report paid/totals 匹配；reverse 要求 `ReverseTotals <= claim` 且 `claim <= Grant cap`，并保留 `ReverseTotals <= ReverseGrant cap` 既有检查；不 clamp；
   - 保留 report pinned auditor、单次报告、hash、identity 校验。
4. Script：`EXIT_NODE` 改为 exit receipt pub；exit 使用 receipt seed 注册 chain node（与 pos0/pos1 一致）；Exit forward legacy 结算使用 pre-session registered `GRANT_EXIT_FWD` + forward claim（Node receipt pub, GrantHash bound）；Exit reverse 使用已注册 `GRANT_EXIT_REV` + exit `-node-claim-out-rev` claim 走 NodeReport (`auditor node-settle-report` + `chainclient settle-node -permissionless`，仅传存在的 exit reverse ledger `receipts-$EXIT_LABEL-rev.jsonl`）；移除旧 legacy reverse-grant/legacy reverse settle 提交（保留 reverse noauth 测试用 registered grant 退出码 3 或等价验证）；`settle-node` 支持可选 `-audit-summary*` 以保持 exit summary 断言；open/final manifest、legacy auditor、metercheck、`cmd/settle` 统一使用 `GRANT_EXIT_FWD` + forward claim；动态 `grant.json` 仅用于客户端声明生成与 `claim==grant` 等待断言，不参与结算/审计；证据 disabled 分支离线仍生成 manifest/coverage 以支持 exit reverse NodeReport（若必要）。若脚本无法在无 TUN 环境实测，至少 `bash -n` 与代码级测试覆盖。
5. Legcay tests fixtures：为既有 chainstore/chaind legacy success/amount tests 注册匹配的 GrantRecord（保持原断言强度；新增 missing grant 拒绝测试），明确区分旧报告兼容与 Grant 授权约束。

### 3.5 Manifest 绑定补强

- `internal/evidence/manifest.go` `validateStatic`：`GrantRefs[i].Node` 必须是 `ExpectedNodes` 中存在的 NodeID；保证 exit grant_ref（receipt pub）与 expected exit node 对齐。
- `cmd/matrixlab/evidence_manifest.go`：现有 `node` 使用 grant.Node；身份统一后自然匹配 expected node；如有单一 legacy grant `-grant` 也检查其 Node 与 expected exit/relay? `loadManifestGrant` 当前不检查 Node vs expected；final manifest singular GrantHash legacy exit; add check that `grant.ReceiptPub==clientID` (already), and if singular grant direction FORWARD link session/2 ensure Node matches exitID when exit ID known? Could check `grant.Node == exitID` for legacy exit grant; but for relay grants passed as `-grant`? CLI doc says legacy exit grant; tests use Node "exit" matching fixture exit expected? In manifestCLIFixture grant.Node="exit", expected exit Key=exitKey.Pub hex, mismatch; test would fail. Don't add that to manifest producer unless update test fixture; maybe skip; GrantRefs Node validation + script alignment enough. New NodeReport validates grant.Node==coverage node. Keep minimal.

## 4. 测试矩阵（Stage 3 新增/补强）

| 类别 | 用例 | 预期 |
|---|---|---|
| Missing/expired Grant | chainstore legacy/NodeReport 缺失 GrantRecord；过期 Grant（含 grace 内/外）；chainclient 过期 | 拒绝；无 node.Price fallback；无 state 变化 |
| Scope mismatch | Grant/Claim/Report 的 Node/Link/Direction/Epoch/Session/Client 分别不匹配 | Build/chainclient/chainstore 整单拒绝 |
| GrantHash mismatch | Claim.GrantHash != GrantHash；Report.GrantHash/ClaimHash != docs；注册替换/过期 | 拒绝 |
| Mixed links | coverage/grant 单一 link 但 node 在多个 link 有 cells/receipts；Report 含多个 links | Build/CheckConsistency/chainclient/chainstore 拒绝整个 report，不聚合 |
| Claim<Verified | Builder、chainclient、chainstore（via report bytes） | 拒绝 |
| Claim>cap | Builder/stage2、chainclient、chainstore Legacy/NodeReport | 拒绝不 clamp；Held 不变成付费 |
| Valid Verified | exact 边界 Verified<=Claim<=cap | 成功结算 Amount=Verified*price |
| Coverage/Verified | low coverage (Insufficient/Missing/Invalid) + valid Verified；高 coverage + Claim>Verified | low coverage 不清零 Verified；Held=Claim-Verified；只按 Verified 付；high coverage 不自动认可 Claim |
| Duplicate/idempotency | 重复注册相同 GrantHash；重复 NodeReport/Audit hash；重复 settlement key；不同 scope 独立结算 | 幂等或拒绝重复；不改账；不同 scope 不互串 |
| Half Receipt | receiver-only half receipt 进入 coverage/nodesettle | 不计入 Verified/不生成可结算报告；不误当双签 |
| Old path bypass | legacy Audit 缺注册 Grant、Grant scope/link/price/cap/expiry 不匹配、claim>cap | 全部拒绝；无 node.Price；仍保留合法已注册 Grant 的 legacy 兼容路径 |
| Exit identity/signer/scope | exit NodeID=receipt pub；claim signer != ReceiptPub；Grant.Node/Report.Node/Link endpoint 不一致；exit runtime exit_receipt_pub | 拒绝；合法 exit NodeReport 全链路可构建/校验/结算 |
| Script | `bash -n scripts/run_matrix_dist.sh`；exit identity/manifest ordering assertions | 语法 PASS；本机无 /dev/net/tun 时如实标 E2E NOT RUN |
| 集成 | `go test ./...`、关键包 `-race`、`go build ./...`、`go vet ./...` | 全部 PASS（环境相关项单列） |

## 5. 明确拒绝采用的方案

- 不新增 NodeID 注册表/链上身份映射状态；不新增 DB/外部服务/信任主体；不改 Grant/Claim/Report/Receipt/Manifest 字段与签名域。
- 不通过在新路径保留 X25519 Exit NodeID 并放宽 Report.Node 校验来绕过身份冲突（那会破坏“report.Node==receipt signer”的可验证性）。
- 不让 legacy Audit 路径继续使用 `node.Price` 或未注册 GrantHash；不把 legacy 报告转换成新的授权凭证。
- 不按 CoverageBPS 折减/清零 Verified，不把 Held 当 escrow/支付，不用 Half Receipt 增加 Verified。
- 不在每个数据帧/结算时查询外部服务；不引入自动 Slash/复杂 escrow/身份两层级（超出 Stage 3）。
- 不修改/删除既有无关 dirty files；不 commit/push。

## 6. 兼容性、迁移与回滚

- **协议兼容**：Grant v3/Claim v2/AuditReport v4/NodeReport v1/Receipt v1/Manifest v1 字段与签名域不变；旧状态/旧 Grant/旧 receipts 可解析。Stage 3 时 `StateVersion` 不变（4）；Stage 4A 已升级为 5 并提供 v4→v5 Settlement.Link 迁移（见顶部说明与 `docs/STAGE4_SETTLEMENT_LINK_SCOPE.md`）。
- **Exit NodeID 变更**：生产脚本和 runtime 统一到 receipt pub；旧 X25519 节点注册/旧 Grant 不再适用于新 NodeReport 路径。旧 legacy Audit 报告如引用已注册 Grant 仍可验证；未注册动态 grant 不再可结算（有意消除 fallback）。
- **Runtime config**：`ClientFile.exit_receipt_pub` 为新增 runtime 字段；旧 client runtime 若缺失，动态 legacy grant 生成报错提示重新 resolve；不写入任何签名文档。
- **Legacy 兼容**：旧 `AuditReport` 解析/验证保留；要求 registered Grant 与 link scope，价格锁定；不静默回退 node.Price。
- **回滚**：本阶段无链上 schema 迁移；回滚代码不影响已持久化 Settlement/Receipt/Manifest。已创建的 receipt-pub Exit Grant 仍被新/旧代码读取；需注意旧二进制期望 X25519 Node ID 的脚本不兼容。
- **测试环境**：本机 `/dev/net/tun` 不存在、uid=1000，TUN/netns E2E 无法运行；仅做 Go tests/race/build/vet 与脚本语法检查，如实报告。

## 7. 自审与独立 Review 记录

### 7.1 自审发现（2026-12-15，已修订本文）

1. **Legacy 路径身份校验落点**：chainstore 的 legacy Arbiter 只接收 GrantHash/ClaimHash 与 signed AuditReport，不接收原始 Grant/Claim 文档，因此无法在 chainstore 直接校验 claim signer/nonce 字段；身份一致性必须由 legacy auditor（离线验 Grant/Claim）和 chainclient（提交前验 Grant/Claim）强制，chainstore 负责 registered GrantRecord scope/price/cap/expiry/link/auditor hash/单次使用。新 NodeReport 路径则在 Builder/Report/chainclient/chainstore 全线强制 `Node==Claim.Pub==Claim.ReceiptPub==link endpoint`。已修正 §3.1/§3.4 表述。
2. **Legacy tests 与脚本的 Grant 注册**：删除 `node.Price` fallback 后，既有 chainstore/chaind legacy 成功/金额测试引用的任意 GrantHash 必须注册匹配 GrantRecord；已纳入实现计划（保持断言强度，新增 missing-grant 拒绝测试）。脚本 exit forward legacy 结算改用已注册预置 `GRANT_EXIT_FWD` + forward claim；exit reverse 因 legacy report 的 forward/反向量纲冲突（PaidBytes 锚定 forward totals，但 reverse settlement 的 GrantRecord 必须 direction=REVERSE）改用 NodeReport 新路径，并新增 exit reverse claim（由 exit 在 reverse TUN `Reserve/Commit` 成功后计数并签名）。避免在 legacy 反向路径上伪造/放宽协议。
3. **Manifest/Evidence GrantHash 对齐**：脚本若把证据 manifest 的 singular `-grant` 仍指向动态未注册 `grant.json`，而 auditor/evidence audit 使用预置退出 Grant，会导致 `manifest_grant_mismatch`；因此脚本 open/final manifest、legacy auditor、metercheck、cmd/settle 统一改用已注册 `GRANT_EXIT_FWD` + forward claim；动态 `grant.json` 仅保留为客户端声明与 `claim==grant` 观测，不再作为结算授权。
4. **`exit_receipt_pub` 是 runtime-only 字段**：不进入任何签名文档；`ReadClient` 仅在字段非空时校验 32 字节，旧 runtime 在需要生成动态 legacy grant 时显式报错要求重新 resolve，不静默回退到 X25519，避免重新引入身份分裂。
5. **单 link 限制的影响面**：现有 coverage/Build/Report/chainstore tests 均按单 link 构造；`Report.CheckConsistency` 收紧为 `len(Links)==1 && len(LinkIDs)==1` 可拒绝 mixed-links，同时保留所有既有合法测试。若 coverage 中同节点/方向存在多个 link cell，Build 整单拒绝（不隐式过滤/聚合），不同 scope 必须分别取单 link Grant/Claim 构建 report。
6. **Legacy reverse 校验补漏**：原 `verifyAuditForSettlementDirection` reverse 分支未调用 `usage.Settle`，因此未验证 Grant/Claim 签名与 expiry；实现中在分支前统一 `VerifyGrant/VerifyClaim` 与 settlement grace 检查，并在 forward/reverse 都执行 `Claim<=Grant cap` 整单拒绝。
7. **Coverage/Verified/Held 边界**：既有 Coverage 已满足“低 Coverage 不清零 valid Verified / 高 Coverage 不自动认可 Claim”，本阶段不改算法，只补测试锁定并补 chainclient 的 `Held == Claim - Verified` 一致性检查；Half Receipt 依赖 `VerifyBatchBoth` 失败被排除，补真实 half ledger 测试防止未来误接。
8. **依赖/环境假设**：本机无 `/dev/net/tun` 且 uid=1000，脚本 TUN E2E 不可运行；脚本仅做 `bash -n` 与静态对齐，Go 单测/race/build/vet 必须通过。

### 7.2 独立 Agent review（2026-12-15，已采纳修订）

独立 reviewer 对照工作区源码确认了 Grant/Claim/Report/Coverage/Half Receipt/legacy 现状，并提出以下修订，均已纳入本文/实现计划：

**采纳 must-fix：**
1. **chainstore NodeReport 隐含 Claim cap 检查**：Report 的 `Claim = Verified + Held`；必须在 chainstore 直接用溢出安全加法校验 `Verified+Held <= Grant remaining cap`（bytes/packets），超限整单拒绝 `ErrGrantCap`，不能只校验 `req.Bytes=Verified`。已加入 §3.2 与测试矩阵，并增加 HTTP 级测试。
2. **多 link 同节点/方向与 Settlement 键冲突**：当前 Settlement/idempotency/status/state 无 Link 字段且 `StateVersion=4`；不修改 schema。已将冻结语义收窄为 v1 拓扑约束：同一 `(Session,Epoch,Node,Direction)` 仅一个 link/scope；多 link report/混合 cells 一律拒绝；不同 node/direction/epoch/session 独立结算。若未来需要同节点同方向多 link 独立结算，必须单独批准 Settlement 键/状态迁移（本阶段不做）。
3. **Legacy link binding 不能只做“属于 3 条 links”**：改为严格绑定 exit L2：forward `rec.Link==LinkID(session,2)`，reverse `rec.Link==ReverseLinkID(session,2)`。Legacy chainstore 无原始 Claim 文档，claim signer/bytes 强约束落在 pinned auditor + legacy auditor/chainclient 边界并在文档明确；不再接受任意 L0/L1 link 授权。
4. **Legacy auditor/chainclient 补齐身份/cap/relation**：两方向均显式 VerifyGrant/VerifyClaim、settlement grace、`claim.GrantHash` 非空等于 GrantHash、`claim.Pub==claim.ReceiptPub`、`hex(claim.ReceiptPub)==grant.Node`、Grant/Claim Session/Node/Epoch/Direction/Link 一致、`Claim<=Grant cap` 不 clamp；legacy auditor 继续对 anchor 不匹配产出 signed FAIL report；chainclient legacy reverse 检查 `ReverseTotals<=Claim<=Grant cap` 与 ReverseGrant cap。
5. **Exit reverse 不新增计数器/claim 格式**：复用既有 `-node-claim-out-rev` / `writeNodeClaim(Reverse)` / `inRevSend.Status()`（已确认双签 bytes/frames），避免 best-effort UDP 发送量虚高 Claim 甚至触发超 cap；脚本给 exit 传 `-node-claim-out-rev`。
6. **脚本修正**：exit 用 receipt seed 注册 chain node；exit forward ledger 缺失问题（exit reverse 只用存在的 `receipts-$EXIT_LABEL-rev.jsonl`）；移除 legacy reverse success 提交并用 exit reverse NodeReport；`settle-node` 支持 audit summary 保持断言；manifest/auditor/metercheck/cmd settle 统一 `GRANT_EXIT_FWD` + forward claim；动态 `grant.json` 仅作客户端声明/等待观测；考虑 evidence disabled 分支离线生成 manifest/coverage。
7. **测试/夹具范围扩大**：加入 chaind HTTP implied-Claim cap、legacy wrong/link/node/identity、Claim signer/Node mismatch、Held mismatch、exit runtime/exit reverse NodeReport、coverage low/high + half receipt、mixed links、manifest GrantRefs 负例；同时更新 chainstore/chaind legacy 夹具与 auditor/chainclient fixture Node/signer，保持除有意语义外的断言强度。

**明确驳回/延后（非阻塞）：**
- 不为多 link 同节点/方向新增 Settlement `Link` 字段或修改 StateVersion/idempotency/status（需协议/状态变更与用户批准；当前按 v1 单 link-on-node 拓扑 fail-closed）。
- 不在 chainstore legacy 侧重新解析 Grant/Claim 原文或新增 schema 字段来校验 Claim signer/bytes；legacy 依赖 pinned auditor 验签 + client 签名 + auditor/chainclient 前置身份校验，新 NodeReport 路径全链强校验；这是已记录的 legacy 安全边界。
- 不要求/不实现 Manifest `GrantRefs` 与链上 Grant 注册表的全量交叉查询（需外部/链状态查询）；本阶段只校验 `ref.Node ∈ ExpectedNodes` + 脚本/证据审计 singular GrantHash 对齐。
- Exit NodeID 采用 receipt pub 是用户 Stage 3 冻结语义要求的身份统一约定；不新增 X25519↔receipt 链上注册表/attestation（需新链上状态/信任主体）；旧 X25519 node/grant 不再能结算新 NodeReport/legacy claim（已记录兼容性破坏）。

### 7.3 实现与验证状态（2026-12-15）

- 已按上述修订实现 Exit receipt-pub 身份统一、Claim signer/Held/单 link 检查、chainstore Gate（不再 node.Price fallback、node report 隐含 Claim cap、legacy L2 link 绑定）、legacy auditor/chainclient 校验、Manifest GrantRefs Node 校验、脚本对齐（含 exit reverse NodeReport 与 evidence-disabled 离线 manifest/coverage）。
- 已新增/补强测试覆盖：missing/expired Grant、Node/Link/Direction/Epoch/Session/GrantHash mismatch、mixed links、Claim<Verified、Claim>cap、合法 Verified、low Coverage + valid Verified、high Coverage + Claim>Verified/Held、duplicate grant/report/idempotency、legacy 无 Grant/错误 link/signer/cap、Half Receipt 不计入 Verified、Exit identity/signer/scope、chaind HTTP implied-Claim cap 与 legacy bypass。
- 验证结果：`go test ./...`（umask 0022）、相关包 `-race`、`go build ./...`、`go vet ./...`、`bash -n scripts/run_matrix_dist.sh` 通过；本机无 `/dev/net/tun`，TUN/netns E2E 未运行（如实标注）。
