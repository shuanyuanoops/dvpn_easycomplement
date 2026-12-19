# Stage 4A-R：Evidence Provenance 设计与实现记录

状态：**IMPLEMENTED（Stage 4A-R）**

范围：修复 Coverage 与 NodeReport Builder 之间的证据集合绑定；不改变 Receipt wire schema、Grant/Claim 签名域、MAC context、Settlement v5 / StateVersion=5 或 Link identity semantics，不新增数据库/链上状态类别/外部服务/信任主体。

## 1. 问题事实

修改前：

- `internal/coverage.Compute` 按 Open/Final Manifest 的 mapping、registered sequence ranges、deadline、conflict/overlap 验证 receipt（`coverage.go` Compute 主流程），但输出的 `coverage.Cell` 只有 `ExpectedCount/ValidCount/...` 等计数，没有记录实际被接受的 receipt 集合。
- `internal/nodesettle.Build` 通过 `scanReceipts` 重新扫描另一份 `[]linkmeter.BatchReceipt`，只用 `acceptedFrames == cell.ValidCount` 对账并重算 bytes/frames；它不知道 Coverage 当时验证的:
  - 每一个 receipt 的 hash；
  - Manifest 预期的 sender/receiver 两端 Ed25519 key/NodeID；
  - 合并后的 registered sequence ranges；
  - Receipt 的有效时间来源（Collector `SubmittedAt` 还是签名 `CreatedAt`）。
- 因此存在：
  - 相同 frames/bytes 的不同 receipt 替换；
  - wrong peer（当前 Builder 只校验当前节点是 sender 或 receiver，未校验另一端 peer）；
  - registered range 外 sequence 被 Builder 接受；
  - Coverage 用 Collector `SubmittedAt` 判 deadline，而 Builder 仅用 `Receipt.CreatedAt`，两者结论不一致；
  - half receipt/多 link receipt 可能被另一份 ledger 影响。
- 另外原实现存在三套 receipt hash：
  - `nodesettle.ReceiptHash`：`sha256("dvpn-node-receipt-v1" + NUL + json.Marshal(typed BatchReceipt))`；
  - `coverage.receiptBodyHash`：无 domain 的 `sha256(json.Marshal(BatchReceipt))`（仅内部 conflict/dedupe）；
  - `evidence.Record.BodyHash`：无 domain 的 normalized body SHA-256（Collector 索引使用）。

## 2. 修复方案

### 2.1 统一 canonical receipt hash

- 在 `internal/linkmeter/receipt_hash.go` 新增共享的 `ReceiptHash(r BatchReceipt)` 和 `ReceiptHashDomain = "dvpn-node-receipt-v1"`。
- 算法精确保留既有 NodeReport hash：对 **typed struct** 做 `json.Marshal`，然后 `SHA-256(domain + 0x00 + JSON)`；不 hash 原始 JSONL 行（字段顺序/空白/未知字段不进入签名/哈希，typed 解码后重新 marshal 归一）。
- `nodesettle.ReceiptHash` 保留导出 API/`ReceiptDomain` 兼容，委托共享函数；`coverage.Compute` 的冲突检测/去重/provenance 使用同一函数。
- `evidence.Record.BodyHash` 继续是 Collector 自己的无 domain body hash，不用于 provenance，不混用。

### 2.2 Coverage v2 pair-level provenance

`internal/coverage` 的 `Version` 从 1 升为 2，新增：

```go
type SeqRange struct {
    First uint64 `json:"first_seq"`
    Last  uint64 `json:"last_seq"`
}

type ReceiptProvenance struct {
    Hash        string `json:"hash"`                  // canonical linkmeter.ReceiptHash
    TimeSource  string `json:"time_source"`           // receipt_created_at | collector_received_at
    SubmittedAt string `json:"submitted_at,omitempty"` // RFC3339Nano; set only for collector_received_at
}

type PairProvenance struct {
    LinkID         string              `json:"link_id"`
    Direction      string              `json:"direction"`
    SenderNodeID   string              `json:"sender_node_id"`
    SenderPub      string              `json:"sender_pub"`
    ReceiverNodeID string              `json:"receiver_node_id"`
    ReceiverPub    string              `json:"receiver_pub"`
    ExpectedRanges []SeqRange          `json:"expected_ranges"`
    ExpectedCount  int                 `json:"expected_count"`
    Receipts       []ReceiptProvenance `json:"receipts"`
}

type Report struct {
    // existing fields unchanged...
    Provenance []PairProvenance `json:"provenance,omitempty"`
}
```

- 每个 `(LinkID,Direction)` pair 只在 `Report.Provenance` 中保存 **一份** provenance；sender/receiver 两个 `Cell` 仍表示同一 pair 两端责任视图，但不再各存一份 receipt 列表。
- `ExpectedRanges` 是 `mergeIntervals` 之后的确定性并集；`ExpectedCount` 等于其总长度；不输出原始重复 ranges。
- `Receipts` 仅包含 Coverage 已完成结构、双签、session/flow/epoch、mapping 两端 key、deadline、registered interval、conflict/overlap 验证的 receipt。
- 每个 receipt 记录 Coverage 实际使用的时间依据：
  - `collector_received_at` + `SubmittedAt`（Collector Record 的 `received_at`/`Submission.SubmittedAt`）；
  - `receipt_created_at`（无 SubmittedAt，使用签名 `Receipt.CreatedAt`）。
- `Receipts` 按 canonical hash 排序且唯一；provenance 按 `(LinkID,Direction)` 排序；输出确定性（`TestDeterministicOutput` 保持）。
- 明确限制（超限 fail closed，不截断）：
  - `MaxCoverageScan = 1<<20`：单 pair expected sequence 上限（既有）；
  - `MaxCoverageProvenancePairs = 256`；
  - `MaxCoverageProvenanceRanges = 65536`；
  - `MaxCoverageProvenanceReceipts = 65536`；
  - `MaxCoverageProvenanceBytes = 8 MiB`。
  超限时 Coverage 报告 `AUDIT_INCOMPLETE`/notes，并清空 provenance；Builder 拒绝缺失 provenance。
- Coverage v1 报告没有 provenance，无法从中恢复 receipt 集合、expected identity、registered ranges 或时间来源；必须重新运行 `auditor coverage` 生成 v2。不是“兼容旧 coverage 文件”。

### 2.3 NodeReport Builder 精确消费 provenance

`internal/nodesettle.Build`：

1. 要求 `cov.Version == 2`、非空 deadline、非负 grace、完整且唯一的 pair provenance，并调用 `coverage.ValidateProvenanceLimits`。
2. 按 `Grant.Node + Grant.Direction + Grant.Link` 选唯一 Cell 和唯一 `PairProvenance`；校验：
   - Cell `NodeID/NodePub/Role` 与 pair 的预期 sender/receiver 对应；
   - `pair.ExpectedCount == cell.ExpectedCount`；
   - expected ranges 非空、严格有序且已合并、单 pair 总数不超过 `MaxCoverageScan`、总长度等于 `ExpectedCount`；
   - expected sender/receiver NodeID 与 Pub 完整且 key 合法，pair 不映射到自身；
   - receipt hashes 为 64 位小写 hex，严格递增唯一；`SubmittedAt`/`TimeSource` 自洽。
3. 对输入 receipts ledger 计算 canonical hash 次数：
   - provenance 中每个 hash 在输入 ledgers（`BuildInput.Receipts`）中必须 **恰好出现一次**；0 次或 >1 次整单拒绝；
   - 只消费 provenance 列出的 receipts；未列入的其他 link/direction/invalid/late receipt 不贡献 Verified；
   - 同 batch_id 的输入 ledger 中若存在不同 signed body，且与 listed receipt 冲突，拒绝。
4. 对每个 listed receipt 重新执行：
   - `BatchReceipt.Validate()` + `linkmeter.VerifyBatchBoth`（Half Receipt 不能通过）；
   - Session/FlowID/Epoch/LinkID/Direction 匹配 Coverage/Report；
   - `Sender`/`Receiver` 同时匹配 pair 预期两端 pub（不再只检查当前 node 一端）；
   - 每个 accepted sequence 必须位于 `pair.ExpectedRanges` 内；
   - `TimeSource=collector_received_at` 时用 `SubmittedAt`，`receipt_created_at` 时用签名 `CreatedAt`；必须 `effectiveAt <= deadline + grace`；不再用 raw `CreatedAt` 覆盖 Collector 时间；
   - 若 `BuildInput.Submissions` 提供（CLI 路径），交叉核对每个 listed hash 的输入 metadata：
     - raw ledger（SubmittedAt 为空）只能匹配 `receipt_created_at` provenance；
     - collector record（SubmittedAt=ReceivedAt）只能匹配 `collector_received_at` provenance，且时间必须相等；
     - 不匹配 fail closed。
5. 仅对 listed receipts 重算 accepted bytes/frames、唯一 sequence 与 batch/sequence overlap，结果必须复现 `cell.ValidCount`；保留 Claim/Grant 验签、expiry/grace、Claim>=Verified、Claim<=Grant cap、Held、int64 overflow、coverage status、Report `ReceiptHashes` 等全部既有门禁。
6. `Report.ReceiptHashes` 使用同一 canonical hash 排序去重；Settlement v5、Link scope、StateVersion=5 未改变。

### 2.4 CLI / ledger 输入语义

`cmd/auditor/coverage.go` 与 `cmd/auditor/node_settle.go` 现在明确区分两种输入，并支持新增 Collector store 输入：

- `-ledger` / `-ledger-rev`：raw sender/receiver JSONL `BatchReceipt`，没有 Collector `received_at`；`SubmittedAt` 为零，provenance 为 `receipt_created_at`，Builder 使用签名 `CreatedAt`。
- `-evidence-dir`（`coverage` 和 `node-settle-report` 都支持）：Collector evidence store 目录；通过 `evidence.OpenStore`/`Store.Records` 读取 `TypeBatchReceipt` 的 `Record`，验证 `Record.Body`/`BodyHash`，用 `Record.ReceivedAt` 填充 `coverage.Submission.SubmittedAt`，provenance 为 `collector_received_at`。
- `node-settle-report` 不再只传 receipts 而丢弃时间：它把同源 `[]coverage.Submission` 传给 `BuildInput.Submissions` 做交叉校验。
- 对 collector_received_at provenance，如果只给 raw `-ledger` 而拿不到 ReceivedAt，Builder 会因 time source mismatch 拒绝，而不是偷偷用 `CreatedAt`；若要结算该 provenance，必须提供匹配的 `-evidence-dir` 记录。
- v1/无 provenance coverage 在 CLI 立即拒绝并提示重新生成；`nodesettle.Build` 也独立拒绝，不依赖 CLI。
- `scripts/run_matrix_dist.sh` 现有 raw ledger 调用不变，继续走 `receipt_created_at` provenance；本轮不改脚本协议/参数语义。

## 3. 信任边界与诚实限制

- Coverage report 是本地 auditor 生成的 JSON 文件（未链上签名）；canonical hash + ranges + endpoint identity + per-receipt time 让 Builder 能验证“输入 ledger 与被 Coverage 验证的 receipt 集合一致”，但不会把 Coverage 本地生成过程本身变成密码学证明。最终信任仍是 auditor 签名 NodeReport。
- `submitted_at` 来自 Collector `Record.ReceivedAt` 时，CLI 同源读取 Collector store 并交叉校验；若直接调用 `nodesettle.Build` 且不提供 `Submissions`，Builder 只能使用 provenance 自带的 `SubmittedAt`，此时信任 Coverage 时间字段；CLI 路径提供 Submission metadata 做独立一致性检查。
- Receipt 仍是 receiver 接受声明 + sender countersign；Exit forward 的确认点仍是完整成功写入本地 TUN（或测试 echo），不是公网 Destination 收到；Coverage/NodeReport 不证明物理交付。
- 未改变 Receipt wire schema、Grant/Claim 签名域、MAC context、Manifest/Audit 版本、Settlement v5 / StateVersion=5 或 Link identity 语义。
- 未实现 Stage 4B：wire 名仍是 `FORWARD`/`REVERSE`，LinkID 仍是旧 session/position[/reverse] path-local 格式，不做全局多路径/多跳拓扑。

## 4. 主要修改文件

- `internal/linkmeter/receipt_hash.go`（新增）
- `internal/linkmeter/receipt_hash_test.go`（新增）
- `internal/coverage/coverage.go`
- `internal/coverage/stage4ar_provenance_test.go`（新增）
- `internal/nodesettle/build.go`
- `internal/nodesettle/report.go`（`ReceiptHash` 委托共享实现）
- `internal/nodesettle/stage4ar_provenance_test.go`（新增）
- `internal/nodesettle/stage4ar_hash_test.go`（新增）
- `internal/nodesettle/build_test.go`、`stage3_alignment_test.go`、`stage4_link_scope_test.go`（fixture 更新为 v2 provenance）
- `cmd/auditor/coverage.go`、`cmd/auditor/node_settle.go`、`cmd/auditor/stage4ar_test.go`（新增）
- `cmd/auditor/node_settle_test.go`（fixture 更新）
- 文档：本文件、`docs/STAGE4_SETTLEMENT_LINK_SCOPE.md`、`docs/HANDOFF.md`

## 5. 测试覆盖

新增/覆盖测试包括：

- canonical receipt hash：domain-separated、typed JSON canonicalization（重排/空白/未知字段）、签名字段/签名变化、half receipt 与 dual receipt hash 不同、`nodesettle.ReceiptHash` 与共享实现输出一致且不等于 raw body hash；
- pair-level provenance：每个 pair 一份、sender/receiver Cell 共享同一 pair；expected sender/receiver NodeID+Pub；merged ranges（union 测试）；expected count；deterministic 输出；
- time provenance：Collector ReceivedAt 在 deadline 内、CreatedAt 超 deadline 仍接受；ReceivedAt 超 deadline、CreatedAt 在 deadline 内排除且不进入 provenance；raw `receipt_created_at` 路径；BuildInput.Submissions 与 provenance time_source/SubmittedAt 交叉校验；
- Builder exact consumption：
  - 相同 counts/bytes 不同 receipt 替换 → missing hash 拒绝；
  - 同时存在 listed 与 unlisted receipt → 只计 listed；
  - wrong peer → endpoint mismatch 拒绝；
  - out-of-range sequence → registered range 拒绝；
  - provenance hash 缺失/重复、ledger 同一 hash 0/1/2 次、provenance 乱序、expected_count 不一致、half receipt、endpoint identity 不一致 → 全部拒绝；
  - Coverage v1/无 provenance → fail closed；
  - Claim/Grant cap 与 Held 语义仍生效；
- CLI：raw ledger 产 v2 provenance（receipt_created_at）；`-evidence-dir` Collector record 产 collector_received_at；Collector ReceivedAt 晚于 deadline 时 Coverage 排除；node-settle-report raw ledger 对 collector provenance fail closed，跨 `-evidence-dir` 同源校验成功；v1 coverage 明确拒绝；
- 限制：pair/range/receipt/byte 上限 fail closed；Coverage pair limit 返回 AUDIT_INCOMPLETE 且无 provenance；
- 既有 Stage2/3/4 测试保留并通过（含多 Link independent settlement、low coverage + valid Verified、high coverage + Held、Half Receipt 不计入 Verified、legacy exit L2、expiry/grace、direction）。

## 6. 独立验收后的修复（2026-12-15）

针对独立只读验收发现的问题，补充以下 Stage 4A-R 修复：

1. **不完整 pair 不再输出 provenance**
   - `internal/coverage/coverage.go` 的 provenance 构造只输出可测量 pair：`ps.incomplete == ""`、sender/receiver NodeID/Pub 完整、merged ranges 非空且与 `ExpectedCount` 一致。
   - incomplete pair（self-link、endpoint mapping 不可解析、无 registered range、range 合并失败等）不写入 `Report.Provenance`，也不再输出未合并的原始 intervals 或 `ExpectedCount=0` 的坏 provenance。
   - Cell 仍保留 `AUDIT_INCOMPLETE`，若该 Link 被 Grant 选中，`nodesettle.Build` 的 `grantCell` fail closed；其他 Link 的 incomplete 不再阻断完整 Link 的 Builder。
   - 新增测试：`TestComputeProvenanceExcludesIncompletePairs`（self-link + registered range、no registered range 两种）和 `TestBuildIncompleteOtherLinkDoesNotBlockCompleteGrant`（同 Open/Final Manifest 两 Link，A Build 成功、B fail closed，provenance 只含 A）。

2. **冲突检测按 Session/Flow/Epoch 隔离**
   - `internal/nodesettle/build.go` 的 `ledgerBatchKey` 扩展为 `(Session, FlowID, Epoch, LinkID, Direction, BatchID)`；foreign session/flow 的未列 receipt 不再污染当前 listed receipt 的 batch conflict 判定。同 Session/Flow/Epoch/Link/Direction/BatchID 的不同 signed body 仍拒绝。
   - `internal/coverage/coverage.go` 的 `conflictingBatches` prepass 显式限定 `Session == manifest.SessionID`、`FlowID == manifest.FlowID`、`Epoch == manifest.Epoch`；同 session 错误 FlowID 的 receipt 不再被计入 conflict，仍在主 pass 的 binding 检查中归为 invalid。
   - 新增测试：`TestConflictingBatchesScopedBySessionFlowEpoch`、`TestBuildConflictScopeIsolation`。

3. **provenance 超限后的 Report/Cell/Node 状态一致**
   - `internal/coverage/coverage.go` 新增 `failProvenanceLimit`：pair/range/receipt/byte 上限触发时统一设置 `Report.Status` 与 `Overall.Status` 为 `AUDIT_INCOMPLETE`、清空 `Provenance`、追加 note，并把已生成的 Cells 和 Nodes.Forward/Reverse 的 Metrics.Status 同步标为 `AUDIT_INCOMPLETE`；早期上限返回路径尚无 Cells/Nodes，保持空集合与 provenance nil。
   - 新增测试：`TestFailProvenanceLimitMarksReportIncomplete`。

## 7. 实际验证记录（本机，2026-12-15）

已实际执行：

- `gofmt -l`（本阶段修改/新增 Go 文件）：无输出。
- `go test ./internal/linkmeter ./internal/coverage ./internal/nodesettle ./cmd/auditor ./internal/chainstore ./internal/chainadapter ./cmd/chaind ./cmd/chainclient ./cmd/matrixlab ./internal/evidence`：全部 PASS（验收修复后复跑定向包与全量见最终报告）。
- `go test -race ./internal/linkmeter ./internal/coverage ./internal/nodesettle ./cmd/auditor ./internal/evidence ./internal/chainstore ./internal/chainadapter ./cmd/chaind ./cmd/chainclient`：全部 PASS。
- `umask 0022; go test ./...`：最终 PASS。一次全量运行曾遇到与本任务无关的既有随机 flaky `internal/torpath TestBlindBuildHasOnlyPublicKeys`（测试检查随机 base64 字符串不包含子串 `"AS"`，本次随机密钥恰好命中）；该文件群未由本任务修改，单独重跑与后续全量 `go test ./...` 均 PASS。
- `go build ./...`、`go vet ./...`：PASS。
- `bash -n scripts/run_matrix_dist.sh`、`bash -n scripts/run_evidence_demo.sh`：PASS。
- `git diff --check`（本阶段相关文件）：未引入新的 whitespace 错误；既有 `docs/HANDOFF.md` 第 3/4 行 trailing whitespace 为历史内容，按要求未清理。
- 未运行 TUN/netns E2E：当前环境无 `/dev/net/tun`，脚本仅做语法/静态与 Go 级验证；不声称完整 E2E 通过。未执行 commit/push/reset/clean/checkout/stash/rebase。
