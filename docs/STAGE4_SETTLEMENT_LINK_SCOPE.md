# Stage 4A：Settlement Link Scope 设计稿

状态：**IMPLEMENTED（Stage 4A，已自审/测试）**

范围：`dvpn-sim` Stage 4A（Settlement 增加 Link scope、StateVersion v4→v5、NodeReport Builder 按 Grant.Link 隔离、方向/Link/Receipt 语义注释澄清与测试）。不新增数据库、链上状态类别、外部服务或信任主体；不改变 Grant/Claim/Receipt/Manifest/Audit/NodeReport 的签名域、MAC context 或 wire schema。

> 当前工作区存在大量既有未提交修改；本阶段只修改必要文件，不覆盖其他改动。
>
> **Stage 4A-R 后续修订（2026-12-15）**：Coverage 已升级为 schema v2，新增 pair-level `Report.Provenance`（canonical receipt hashes、expected sender/receiver identity、merged registered ranges、per-receipt TimeSource/SubmittedAt），`nodesettle.Build` 改为精确消费 provenance 并对输入 ledger/time metadata fail-closed；`-evidence-dir` 可读取 Collector Record ReceivedAt。详见 `docs/STAGE4A_R_EVIDENCE_PROVENANCE.md`。本文件的 Settlement Link scope / StateVersion=5 语义不变。

## 1. 已核查的字段与当前身份键

- `internal/usage/usage.go`
  - `Grant` v3 字段：`Session, Client, BudgetSubject, Node, Link, Direction, Epoch, MaxBytes, MaxPackets, Price, Expiry, Nonce, ReceiptPub, ClientPub/Pub, Sig`；一个 Grant 对应一个 `Client/Session/Node/Link/Direction/Epoch` scope。
  - `Claim` v2 字段：`Session, Node, Link, Direction, Epoch, Bytes, Packets, GrantHash, ReceiptPub, Pub, Sig`；一个 Claim 也必须对应一个 Link/Direction scope。
  - `DirectionForward = "FORWARD"`，`DirectionReverse = "REVERSE"`。
- `internal/linkmeter/linkmeter.go` / `internal/frame/auth.go`
  - `BatchReceipt` 是 receiver 签名接受声明 + sender countersign；Half Receipt 无 sender countersign，不能满足 `VerifyBatchBoth`。
  - `LinkID(session, position) = session/position`，`ReverseLinkID = session/position/reverse`；当前 `Position` 为 0..2 的旧 3-hop path-local 下标，不是全局 L0/L1/L2 编号，LinkID 字符串本身也不包含端点 key 或全局唯一路径标识。
  - `FORWARD` 业务方向固定为 Client -> Destination；`REVERSE` 是既有 wire 名，业务含义为 Destination -> Client（概念上的 Backward），绝不表示当前节点本地发送/接收方向。
- `internal/chainstore/chainstore.go`
  - `GrantRecord` lineage key 已包含 Link：`client/session/node/epoch/link/direction`（`grantKey`）。
  - 修改前 `Settlement` 无 Link 字段，幂等键和状态查询键为 `(Client, Session, Node, Epoch, Direction)`；这导致同一 Node/Direction/Epoch 的多个不同 Link 无法独立结算。
  - `SettleMessage` 签名域包含 session/client/node/epoch/bytes/packets/amount/grant_hash/claim_hash/pub/direction/audit 等；Stage 4A 不把 Link 加入该签名域，而是从已验证的 GrantRecord/NodeReport/legacy Grant 认证地派生 Link 后存储。
- `internal/nodesettle/report.go`
  - 每个 `NodeReport` 继续要求 `len(Links)==1 && len(LinkIDs)==1`；这是 per-Grant/per-Report scope 约束，保留。
  - `nodesettle.Build` 修改前用 `NodeCoverage.Forward/Reverse`（node-direction 聚合）决定状态、`VolumeBasis`（角色）和 `VerifiedServiceVolume`，并拒绝同 node/direction 出现其他 link cells；这会使其他 Link 的状态/字节污染当前 Grant，且无法按 Link 独立结算。

## 2. Stage 4A 语义口径

1. **一个 Grant 一个 scope**：`(Client, Session, Node, Link, Direction, Epoch)`；Grant/Claim/NodeReport 不跨 Link/Direction/Node/Epoch/Session/Client 混算。
2. **每个 NodeReport 仍只对应一个 Grant/一个 Link**。不删除 `Report.CheckConsistency` 单 Link 约束、`Build` 只能生成 Grant.Link 单 Link report、chainclient/chainstore `report.Link == Grant.Link` 约束。
3. **Settlement 可以每个 Link 一条**：同一 `(Client, Session, Node, Epoch, Direction)` 下不同 Link 的 NodeReport 分别结算；Settlement identity 增加 Link：
   `(Client, Session, Node, Epoch, Direction, Link)`。
4. **不信任请求方传入 Link**：`SettleRequest` 不新增可信 Link 字段，也不修改 `SettleMessage`；chainstore 在授信校验后从 `GrantRecord.Link` 派生 Link，并要求它与已有认证数据一致：
   - NodeReport 路径：`report.Links[0].LinkID == GrantRecord.Link`；`checkNodeReport` 已验证 report 签名、scope、GrantHash/ClaimHash；
   - Legacy Audit 路径：`GrantRecord.Link` 必须等于已绑定的 exit L2 forward/reverse link；legacy AuditReport 仍是 exit 3-hop 兼容格式。
5. **方向与 Link 注释**：不修改 wire 值、`frame.Context` MAC 字节、Receipt wire 字段、Manifest/Audit 版本；只修正文档/注释歧义并补充 helper/invariant 测试。
6. **Receipt/Verified/Half Receipt 边界保持**：Receipt 仍是 receiver 接受声明 + sender countersign；Half Receipt 不增加 Verified；Exit forward 的确认点仍是本地 TUN 完整写入（或测试 echo），不是公网目的地接收。
7. **Grant expiry/cap 语义保持**：数据面严格 expiry；settlement grace 只允许迟到证据结算；`Claim < Verified` 拒绝；`Claim > Grant cap` 整单拒绝不 clamp；`Verified <= Claim <= cap`；`Held = Claim - Verified` 只是差异记账；Coverage 与 Verified 分离；无 `node.Price` fallback。

## 3. StateVersion v4 -> v5 迁移规则

`StateVersion` 从 4 升为 5；`Settlement` 增加 `Link string json:"link,omitempty"`。`persist.normalize` 在加载时确定性迁移，重复加载结果一致：

1. 已有 `Settlement.Link` 非空：
   - 若 `GrantHash` 在 `State.Grants` 找到对应 `GrantRecord`，要求 `settlement.Link == grantRec.Link`（并校验 scope 关系），不一致则 fail-closed 拒绝加载；
   - 若找不到 GrantRecord，只有满足“可证明的旧 legacy exit L2 记录”条件时才允许保留；否则拒绝加载。
2. `Settlement.Link` 为空：
   - 优先通过 `GrantHash` 查找已注册 `GrantRecord`，使用 `grantRec.Link`（并校验 session/client/node/epoch/direction 与 GrantRecord 一致）；
   - 若无法关联 Grant，只有同时满足旧 legacy 记录证据时才推断退出 L2：`ClientPub == "" && BudgetSubject == "" && GrantVersion == 0 && !Permissionless`（这是旧版 `Settlement` schema 才可能出现的字段组合；Stage3 之后所有 settlement 都要求 registered Grant，NodeReport 授权也会带 ClientPub/BudgetSubject/GrantVersion 或 Permissionless，缺失 GrantRecord 视为损坏/不支持状态而拒绝）；
     - FORWARD -> `linkmeter.LinkID(session, 2)`
     - REVERSE -> `linkmeter.ReverseLinkID(session, 2)`
   - 其他情况（包括无法关联 Grant 且非 legacy schema 证据、未知 Link 等）返回错误，fail-closed，不猜测。
3. 校验 `Link` 非空；迁移后 `settlementKey` 包含 `Link`，重复键检测与状态查询使用相同 scope。
4. normalizer 对 v5 状态继续执行相同校验（幂等）；`Version > 5` 拒绝；`Version < 5` 加载时升级到 v5（内存快照/persist 写入后为 v5）。
5. **回滚限制**：v5 state 不能被旧版 v4 binary 读取（旧代码会因 `state version > supported` 拒绝加载）；部署回滚必须使用备份/迁移前状态文件，不能直接让旧 binary 加载 v5 文件。旧 v4 state 可被新代码单向上移；迁移不会丢失旧 Settlement/Grant/Node 数据，但无法证明 legacy 的未知记录会 fail-closed 而不是被猜测。

## 4. NodeReport Build 按 Grant.Link 隔离

- 使用 `Grant.Node + Grant.Direction + Grant.Link` 在 `Coverage.Cells` 中查找对应 cell（`NodeID/Direction/LinkID`）；不按 `NodeCoverage.Forward/Reverse` 聚合值筛选角色/状态/字节。
- 必须恰好一个匹配 cell；若同一 `(Node, Link, Direction)` 存在多个 cell（即使 role 相同/不同）或角色不是 sender/receiver，整单拒绝（fail-closed，不猜角色）。
- 选中 cell 的 Role 决定 RoleSender/RoleReceiver；其他 Link 的 cells/receipts 被忽略，不污染本 Grant。
- 用选中 cell 的 Status 做门禁（允许 COMPLETE/INSUFFICIENT/INVALID/MISSING 且 ValidCount>0；Pending/Incomplete/NotApplicable 等拒绝），用 cell.ExpectedCount/ValidCount 核对；`scanReceipts` 只扫描 `Grant.Link` 的双签 receipts，独立重算 accepted bytes/frames，并校验 `acceptedFrames == cell.ValidCount`。
- 保留 Claim/Grant scope、hash、签名、expiry/grace、Verified<=Claim<=Grant cap、Held、GrantHash/ClaimHash 绑定、单 Link NodeReport 等既有门禁。
- Stage 4A 当时不在本阶段修改 `coverage.Coverage` JSON schema；后续 Stage 4A-R 已升级为 Coverage v2（pair-level provenance，见 `docs/STAGE4A_R_EVIDENCE_PROVENANCE.md`），仍不新增 Cell 字节字段，Verified 继续由双签 receipts 独立重算；`NodeCoverage` 仍仅保留为 node-direction 汇总展示，不作为 per-Link settlement 输入。

## 5. 反例自审（实施前）

1. **v4 migration 误判**：若任意未知 GrantHash 都 fallback exit L2，会把损坏/非 legacy state 静默接受。修订：必须同时具备旧 schema 证据字段条件；Stage3 后记录缺 GrantRecord 或 Link mismatch 均拒绝。
2. **重复结算错误优先级**：若先做完整 `grantForSettlement`（含 cap remaining 检查）再做 duplicate，第一笔用完 cap 后第二笔同 scope 可能变成 `ErrGrantCap` 而非 `ErrDuplicateEpoch`。修订：先验证/派生 Link（GrantRecord/NodeReport/legacy link 校验，不做 remaining cap），再做 Link-aware duplicate 检查，再执行完整 `grantForSettlement`。
3. **多 Link 查询歧义**：旧查询不带 Link 时若同 node/direction/epoch 两个 Link 都存在，不能返回任意一条；修订：保留唯一匹配兼容，多匹配返回 `ErrInvalidRequest` ambiguous；带 Link 精确匹配。
4. **Coverage Cell role 猜测**：同一 Node+Link+Direction 多个 cells 时若简单取第一个可能选错 role；修订：len>1 直接拒绝。
5. **其他 Link 状态污染**：不能继续使用 NodeCoverage 聚合状态或 `VolumeBasis`；修订：只用选中 Cell 的 Role/Status/Counts + 本 Link receipts。
6. **cross-link 计入**：scanReceipts 只接受 Grant.Link receipts，并新增同 Link 内 seq 跨 batch 重叠检测，避免重复计数；acceptedFrames 必须等于 cell.ValidCount。
7. **旧测试误导**：原 `TestBuildRejectsMixedLinksForOneGrant` 固定了错误的 node-wide 限制；更新为验证选择 Grant.Link、其他 Link 不参与；保留并新增多 Link 独立结算、同 Link duplicate、migration、ambiguous status 测试。
8. **签名域边界**：不把 Link 加入 `SettleMessage`，不修改 Grant/Claim/Report/Receipt/Manifest wire 字段或 MAC context；Link 从已认证 GrantReport/GrantRecord 派生。

## 6. Stage 4A 边界与 Stage 4B 未做项

Stage 4A 做：
- Settlement.Link + StateVersion 5 + 迁移/持久化/状态查询/HTTP/adapter；
- NodeReport Build 按 Grant.Link 隔离；
- 文档/注释方向与 path-local Link 语义修正；
- 相关测试与 race/build/vet。

Stage 4A 不做（需要单独决策）：
- 不把 wire 名 `REVERSE` 改为 `BACKWARD`；
- 不修改 LinkID 格式、`frame.Context` MAC 输入、Receipt/Manifest/Audit wire schema/版本；
- 不做全局 LinkID/任意多跳/多路径拓扑重设计；旧 `session/position[/reverse]` 仍是 3-hop path-local 编码，不声称全局唯一；
- 不支持 legacy AuditReport 多 Link 扩展（legacy 仍仅 exit L2 兼容路径）；
- 不引入新数据库、外部服务、链上状态类别或信任主体；
- 不改 `usage.Settle` 公开 min/clamp primitive 的既有行为（生产 settlement 路径仍在前置严格拒绝；是否新增 strict helper 留待后续决策）；
- 不宣称同一 3-hop row 内同 Node 多 Link 的完整数据面 E2E 已存在（当前 matrix/torpath 行内 relay 去重、每进程单 circuit）；Stage 4A 通过 chainstore/nodesettle/coverage/receipt 级构造验证多 Link scope 隔离，完整多路径拓扑属于 Stage 4B。

## 7. 测试矩阵

- 多 Link 独立结算：同 Client/Session/Node/Epoch/Direction 下不同 Link（Grant/Report 分别绑定）各自成功；Used/Earned/Paid 正确；
- 同 Link duplicate：fresh report 同 Link 仍 `ErrDuplicateEpoch`；exact replay 仍 `ErrAuditReused`；
- migration：v4 state 有 GrantRecord Link 迁移；legacy pre-GrantRecord schema 推断 exit L2 forward/reverse；缺 Grant 且非 legacy 证据拒绝；Link mismatch 拒绝；保存重载幂等；
- status query：带 Link 精确；不带 Link 唯一兼容/多匹配 ambiguous；
- Build 隔离：同 node/direction 两 Link cells，Grant.L1 只计量 L1、其他 Link pending/incomplete/invalid/额外 receipt 不影响；缺失 Link、多 cells ambiguous、错误 role、Claim scope/cap、Half Receipt、过期、无 Grant 等负例；
- 回归：Stage 3 既有 low coverage+valid Verified、high coverage+Held、Half Receipt、expiry、no Grant、Claim<Verified、Claim>cap、legacy exit L2 测试保留通过。

## 8. 实际改动文件

- `internal/chainstore/chainstore.go`：`StateVersion=5`、`Settlement.Link`、Link-aware duplicate/idempotency/status (`SettlementStatusForScope`)、从已验证 GrantRecord/NodeReport/legacy Grant 派生 Link（不改 `SettleMessage` 签名域）。
- `internal/chainstore/persist.go`：v4→v5 确定性迁移、GrantRecord.Link 优先、可证明 legacy exit L2 fallback、fail-closed、duplicate key 含 Link。
- `internal/chainadapter/chainadapter.go`、`cmd/chaind/server.go`：`SettlementKey.Link` / `/settlement?link=` 可选查询与 ambiguous 语义。
- `internal/nodesettle/build.go`：按 `(Grant.Node, Grant.Direction, Grant.Link)` 选择唯一 Coverage Cell，按 cell.Role 定角色，只扫描 Grant.Link 双签 receipts，重算 Verified，核对 cell expected/valid counts，增加同 Link 跨 batch seq 重叠拒绝；保留 Report 单 Link、Claim/Grant cap、Held、expiry/grace 等门禁。
- `internal/frame/auth.go`、`internal/linkmeter/linkmeter.go`、`internal/usage/usage.go`、`internal/coverage/coverage.go`、`internal/coverage/doc.go`、`cmd/matrixlab/main.go`、`internal/evidence/manifest.go`：方向与 path-local Link 语义注释澄清（无 wire/MAC/schema 改动）。
- `internal/nodesettle/build_test.go`、`internal/nodesettle/stage3_alignment_test.go`、`internal/chainstore/p0_test.go`：跟随新语义更新既有断言/fixture（mixed-link 旧限制改为按 Grant.Link 隔离；v4 legacy fixture 版本）。
- 新增测试：`internal/chainstore/stage4_link_scope_test.go`、`internal/nodesettle/stage4_link_scope_test.go`、`cmd/chaind/stage4_link_scope_test.go`、`internal/chainadapter/stage4_settlement_key_test.go`。
- 文档：`docs/HANDOFF.md`、`docs/STAGE3_SETTLEMENT_ALIGNMENT_DESIGN.md` 增加 Stage 4A 准确修订说明；新增本文件。

## 9. 验证记录

在 `/home/520zyp/Downloads/network_project/dvpn-sim` 执行：

- `gofmt -l <Stage 4A changed Go files>`：无输出（格式 clean）。
- `go test ./internal/chainstore ./internal/nodesettle ./internal/coverage ./internal/chainadapter ./cmd/chaind ./cmd/chainclient ./cmd/auditor ./cmd/matrixlab ./internal/evidence`：全部 PASS。
- `go test -race ./internal/chainstore ./internal/nodesettle ./internal/coverage ./internal/chainadapter ./cmd/chaind ./cmd/chainclient ./cmd/auditor`：全部 PASS。
- `umask 0022; go test ./...`：全部 PASS（包括 Stage 3 既有 low coverage+valid Verified、high coverage+Held、Half Receipt、expiry/grace、无 Grant、Claim<Verified、Claim>cap、legacy exit L2 测试；本环境默认 `umask 0077` 下既有无关 `cmd/dkgd` mode 0600 测试问题仍按之前说明规避）。
- `go build ./...`、`go vet ./...`：PASS。
- `bash -n scripts/run_matrix_dist.sh`、`bash -n scripts/run_evidence_demo.sh`：PASS。
- `git diff --check`（Stage 4A 相关文件）：仅报告既有 `docs/HANDOFF.md` 第 3/4 行尾随空格（非本阶段引入，按要求未清理全局 whitespace）；本阶段新增/修改未引入新的 diff-check 错误。
- 本轮未运行 TUN/netns E2E；之前环境无 `/dev/net/tun`，脚本只做语法/静态与 Go 级验证，不声称完整 E2E 通过。未执行 commit/push/reset/clean/checkout/stash/rebase，未清理任何既有 dirty/untracked 文件。
