# Stage 4B / Stage 5 交接文档（供下一对话继续推进）

**文档状态：** HANDOFF / 调查与规划文档，不是实现完成报告，也不是正式 Stage 5 规范。<br>
**最近更新：** 2026-12-16（初稿创建于 2026-12-15）<br>
**项目根目录：** `/home/520zyp/Downloads/network_project/dvpn-sim`<br>
**核对基线：** `main` / `705a812`；工作区含大量既有 dirty changes，接手时必须重新核对。<br>
**文档性质：** 当前 Stage 4B / Stage 5 的调查与规划交接，不是实现完成报告，也不是正式 Stage 5 规范。

> 标记约定：
> - **[已确认]**：由当前基线/既有实现或已完成复核确认的事实。
> - **[工作流事实]**：当前脚本/CLI 流程如此运行，但不能自动当成协议强制不变量。
> - **[待核验]**：下一轮必须先读代码确认，不得直接当事实引用。
> - **[PROPOSED]**：建议方案，尚未获批，不代表 Stage 5 正式规范。
> - **[未实现]**：当前没有对应实现，不能写成已有能力。
> - **[需用户批准]**：涉及冻结协议、签名域、wire、隐私、状态迁移或分母经济语义，必须先审批。

## 0. 快速术语与阶段状态（先读这一节）

### 0.1 常用术语速查

| 术语 | 一句话解释 |
|---|---|
| Forward / 转发 | 节点收到数据后，把数据送往下一跳；Entry、Middle、Exit 都会转发。 |
| Exit Forward | **仅指 Exit 出口节点**把解封装后的 IP 包发往公网的转发路径。 |
| Quota | 流量额度/上限，通常按 Grant scope 限制 bytes、packets。 |
| Quota Ledger | 本地持久化额度账本；记录某份 Grant lineage 已占用的额度，防止重启或多实例重复使用。它不是链上 Settlement 账本。 |
| Reserve | 预留额度：先占住额度，防止并发请求超卖；此时不代表服务已成功。 |
| Commit | 确认额度：服务达到规定成功边界后，把预留量转成已用量。 |
| Release | 释放额度：失败、取消或未被接受时，归还尚未确认的预留量。 |
| Lease | 独占锁租约：当前通过文件 `flock(LOCK_EX|LOCK_NB)` 锁住一份 Grant ledger，并在进程持有期间阻止第二实例同时使用；不是用户额度，也不是链上租约。 |
| Grant | 事前授权凭证：绑定 Client、Node、Session、Link、Direction、Epoch，并规定额度上限、价格、有效期等。 |
| Claim | 节点事后提交的服务声明：声称自己提供了多少服务，并绑定相关授权/证据；不是最终认可量。 |
| NodeReport | 节点级、单个授权 Link scope 的报告，包含证据重算的 Verified 等结算输入；不是 Claim，也不是最终 Settlement。 |
| Settlement | 结算结果：验证授权、身份、证据、额度和价格后，记录最终认可的服务量/金额。 |
| Verified | 从有效双签 Receipt 等证据独立重算出的认可服务量；不是节点自己声称的 Claim 数字。 |
| Held | Claim 与 Verified 的差额/待解释差异记录；当前不支付，不等于 escrow。 |
| Receipt / BatchReceipt | 链路收据；当前用于证明一批数据被链路两端确认。双签 BatchReceipt 才进入当前 Verified 口径。 |
| Half Receipt | Receiver 单边签署的收据；是较低信任级别的辅助证据，不等于双签 Receipt，不能直接增加 Verified 或计费。 |
| Manifest | 证据清单；OpenManifest 描述会话/预期参与方等，FinalManifest 描述结束时提交的范围/声明，不是发送量预测。 |
| Coverage | 证据覆盖情况/范围核验结果；用于描述证据完整性，不直接乘算结算金额。 |
| EvidencePackage | 计划中的离线证据封装与验证入口；当前尚未实现。 |
| Cross-Hop Audit | 跨多个相邻 Link 对流量关联/核验；当前完整逐帧跨跳证明尚未实现。 |

**Exit Forward 的当前成功边界：** Exit 对 TUN 的完整写入成功（`err == nil && n == len(pkt)`）才进入接受/Receipt/Commit；写失败、短写、drop、重复包不计为新成功交付。它证明本机 TUN 写入成功，不证明公网目标已经收到数据。非 TUN 测试 echo 路径按 echo 成功判断。

**Quota 生命周期速记：** `Reserve → 实际交付/接受 → Commit`；失败或取消走 `Release`。当前持久化 ledger 在 Reserve 时保守落盘占用；进程在 Commit 前崩溃，未释放的占用会在重启后继续计入，避免额度被重置。Lease 由进程持有，关闭时释放。

### 0.2 Stage 1–5 当前进度总览

| 阶段 | 状态 | 已完成内容 / 剩余边界 |
|---|---|---|
| Stage 1 | **已完成（代码与测试层）** | Exit Forward 的 prepare/delivery/commit 确认流程、Receipt/Claim/计量衔接及失败不计量语义已有实现和定向测试；真实 TUN/netns E2E 未运行。 |
| Stage 2 | **已完成（2A/2B）** | Quota 安全生命周期、Grant cap/expiry 约束、本地持久化 Quota Ledger、独占 flock Lease、重启恢复和并发防超卖测试。它是本地数据面额度账本，不是链上结算。 |
| Stage 3 | **已完成（核心身份/额度结算路径）** | Grant、Claim、NodeReport、Settlement 的身份、scope、额度、价格/有效期等校验与对齐；保留 legacy 兼容路径。后续 4A 扩展了多 Link 结算 scope。 |
| Stage 4A | **已完成** | Settlement 按 Link scope 独立结算，StateVersion v4→v5 迁移。 |
| Stage 4A-R | **已完成** | Coverage v2 provenance、Receipt hash/来源核验及相关 fail-closed 修复；已有测试/构建/静态检查通过记录。 |
| Stage 4B | **未实施** | 统一全局相邻 Link identity、明确双向 Direction、旧 3-hop Position 兼容/迁移，以及协议全链传播；真实多路径 runtime 另设门禁。 |
| Stage 5 | **尚未批准实施；仅有提案/交接设计** | 计划包括双边发送/接受范围与 FinalManifest、Half Receipt Collector、EvidencePackage、Cross-Hop Audit、Exit legacy 结算迁移。不能写成已实现。 |

**整体未完成项：** Stage 4B；Stage 5 各子项；真实任意多跳/多路径数据面；TUN/netns 完整 E2E。Stage 5 的分母、证据等级、隐私、协议版本等方案必须先审查并经用户批准。

---

## 1. 目的与范围

本文件供下一对话直接接手 Stage 4B 与 Stage 5 的调查、规划、实现和审查，目标是避免：

- 把当前 3-hop 单路径流程误当成通用多路径数据面；
- 把 OpenManifest 误读成发送量预估或 batch 数预测；
- 把 FinalManifest 的 close-out 工作流误当成协议强制 close-time 不变量；
- 把不同 Link 的局部 sequence 误当成端到端稳定序号；
- 把未验证的 sender ledger 行或单边范围误当成已验双签分母；
- 把 Half Receipt 当成双签 Receipt，或把单边证据直接计费；
- 未经批准改动 Stage 4A/4A-R 已冻结的签名域、MAC context、wire schema 或链状态；
- 重复已经完成的 Stage 4A / 4A-R 工作；
- 将 Stage 4B / Stage 5 的规划写成“已完成”或声称 TUN E2E 已通过。

### 1.1 范围边界

- **Stage 4B（建议）：** 全局相邻 Link identity、Direction 与 Link identity 关系、任意邻接/多路径拓扑的协议与离线结算基础、兼容层；真实多路径 runtime 是单独门禁。
- **Stage 5 [PROPOSED]：** 先聚焦证据完整性/跨跳审计：
  - 双边分母（sender attempted ranges vs receiver accepted ranges）；
  - Relay FinalManifest / 多 producer FinalManifest；
  - Half Receipt Collector（独立证据类型）；
  - 统一离线 EvidencePackage/验证框架（但分别输出不同信任级别的 Coverage / NodeReport / EvidenceAudit）；
  - Cross-Hop correlation；
  - Exit legacy 结算路径的剩余迁移。
- **明确不纳入本阶段默认范围：** 真实 escrow、自动 Slash、申诉/裁决治理、重传折扣定价、ZK 匿名凭证、真实链上金融闭环。除非用户另行明确批准，不得顺手扩展。

---

## 2. 当前基线、保护约束与 4A/4A-R 状态

### 2.1 工作区与状态

- **[已确认]** 项目根目录：`/home/520zyp/Downloads/network_project/dvpn-sim`；分支 `main`；HEAD `705a812`。
- **[已确认]** 接手前现有 **135 项 dirty 状态**（包含既有修改、删除和未跟踪文件），全部受保护；不得清理、重置、覆盖、删除或格式化，也不得把它们归因于本阶段任务。
- **[已确认]** 本次仅新增 `docs/STAGE4B_STAGE5_HANDOFF.md` 这一个文件。新增后 `git status --short` 预计从 135 项变为 **136 项**；原 135 项的内容与状态必须保持不变。
- **[需注意]** 不要把“新增文档后预计 136 项”误写成“仍保持 135 项”。下一轮必须先确认 136 项由“原 135 项 + 本交接文档”构成，并检查是否只有该文件是本轮新增。
- **禁止命令：** `git commit`、`git push`、`git reset`、`git clean`、`git checkout`、`git stash`、`git rebase`，以及一切覆盖/删除/格式化无关 dirty 文件的操作。
- **[已确认]** 当前不是生产 dVPN，不是匿名网络，不是真链，不证明公网物理交付，也不是自动罚没系统。

### 2.2 Stage 4A / Stage 4A-R 状态

- **[已确认]** Stage 4A（Settlement Link scope）已实现：Grant/Claim/NodeReport 按 `(Client, Session, Node, Link, Direction, Epoch)` 组织，NodeReport 仍只覆盖单个 Link；Settlement 具备 Link-aware key、`Settlement.Link` 字段，`StateVersion=5` 及 v4→v5 迁移；旧 `LinkID` 仍是 `session/position[/reverse]` path-local 形式（position 0..2），wire direction 名仍为 `FORWARD`/`REVERSE`；4A 阶段未改 Receipt/Manifest/Audit/NodeReport 的既有签名域或 MAC context。
- **[已确认]** Stage 4A-R（Evidence Provenance）已实现：Coverage v2 pair-level provenance、canonical receipt hash（保留旧 NodeReport `ReceiptHash` 输出）、Builder 只消费 provenance listed receipts、raw ledger 与 Collector `-evidence-dir` 时间来源区分、v1 coverage fail-closed、明确 provenance limits，以及独立复核后的三项修复（incomplete pair 不输出 provenance、Builder/Coverage conflict scope 隔离、provenance 超限状态同步）。
- **[已确认]** Stage 4A-R 独立只读复核完整 task ID：`56c0b97047954c1b96dd97ccc23669f0`，状态 `completed`；复核结论为三项修复成立、未发现新的阻断问题。
- **[已确认]** workspace-write Agent 的验证报告包括：
  - 定向测试通过；
  - `umask 0022; go test ./...` 通过（若遇到历史无关 flaky，应记录并单独重跑，不修无关模块）；
  - 相关 race tests 通过；
  - `go build ./...`、`go vet ./...` 通过；
  - `gofmt` 检查通过；
  - shell syntax 检查通过；
  - `git diff --check` 相关目标检查通过（既有历史 whitespace 不属于本任务）。
- **[已确认] TUN/netns E2E 未运行**：不得声称 E2E 通过，也不得把无 `/dev/net/tun` 环境限制等价为项目测试失败。下一轮应先重新确认当前基线和环境，再决定可运行的验证。

> 只读复核 Agent 环境若无法写 `/tmp` 导致 `go test` 无法启动，那是只读环境限制，不是项目测试失败。下一轮由 workspace-write Agent 在可写环境重新运行并报告真实输出。

---

## 3. 当前架构事实（后续设计的事实基础）

### 3.1 OpenManifest 语义

- **[已确认]** `OpenManifest` 用于在 session 开始前预登记预期证据范围，包含：
  - `Session/Flow/Epoch`；
  - `ExpectedNodes`（NodeID、Role、Pub/key）；
  - `ExpectedLinks`、`ExpectedDirections`；
  - `SenderReceiverMapping`（每对 Link/Direction 的发送端和接收端 NodeID）；
  - `ExpectedEvidenceTypes`；
  - `SequencePolicy`（如 StartSeq、EpochBoundBatchIDs、RequireNoGaps）；
  - `GrantHash` / `GrantRefs`；
  - `EvidenceDeadline`；
  - `ProducerNodeID` / `ProducerPub` / 签名与 hash 约束。
- **[已确认]** OpenManifest **不预测**整个 session 的 batch 数量、总帧数或最终发送量；它不是发送量预估，也不是结算发票。
- **[待核验]** 下一轮需核对 OpenManifest 的静态/验证约束、producer pin 规则、签名/ hash 域、`GrantRefs` 校验范围、`SequencePolicy` 具体执行规则。

### 3.2 FinalManifest 与 actual_ranges

- **[工作流事实]** 当前流程中，Client 在 close-out 阶段生成 `FinalManifest.actual_ranges`；这不是协议强制 close-time 不变量。下一轮必须核对验证器实际强制哪些条件（签名、producer pin、Session/Flow/Epoch/Final/ClaimHash/CLOSE 事件、Coverage 与 Evidence audit 约束），不要把“当前脚本行为”写成“协议保证”。
- **[已确认]** `cmd/matrixlab/evidence_manifest.go` 的 `manifestRanges` / `ledgerRange`：
  - 从调用方指定的 Sender receipt ledger 取 `min(FirstSeq)..max(LastSeq)`；
  - 缺失的 ledger path 会跳过；
  - 下一轮必须逐函数核对生产端是否对每一行调用 `Validate` / `VerifyBatchBoth`，**不能写成“已经验证所有 ledger 行双签完整性”**，除非有明确代码证据。
- **[已确认] 当前分母风险：**
  - FinalManifest 当前由 Client 单方签名 producer；
  - 裁剪 ledger 文件、只提供局部子集、提供部分 link、伪造/裁剪 min/max、遗漏 link、尾部丢失、崩溃、缺少 counterparty 都可能导致 actual_ranges/分母缩水；
  - 单方缩小分母可能影响 Coverage 完整性/节点结算证据，即使 Verified 仍来自双签 receipts，也不能把 denominator 当成可靠独立事实。
- **[待核验]** Coverage 与 Evidence audit 可能在以下方面语义不同，必须列为 Stage 5 前置核对项：
  - 多个 FinalManifest 的处理（union/选取最新？）；
  - producer pin/信任锚（Client vs expected nodes）；
  - `ExpectedNodes` / mapping / expected links 一致性；
  - `ClaimHash`、`CLOSE` 事件、deadline/past-deadline 条件；
  - Evidence audit 的 manifest selection 与 Coverage 的 inputs 是否一致。
- **[重要澄清]** Coverage denominator **不能写成“只有 Client 范围”**：当前 Coverage 注释语义是 accepted FinalManifests ranges 的 union；但最终 Range 的 producer/签名/多 FinalManifest 选择仍需代码核实，不能反过来把当前 Coverage 写成已经实现了双边可信分母。

### 3.3 Receipt、Half Receipt 与 Collector

- **[已确认]** `BatchReceipt` 是 Receiver 对接受结果签名，随后 Sender 验证并 countersign；不是 pre-send commitment。它绑定：
  - Session/Flow/Epoch/LinkID/Direction/Tag；
  - Sender/Receiver 公钥；
  - FirstSeq/LastSeq、accepted bitmap、AcceptedFrames/AcceptedBytes；
  - PayloadHash、CreatedAt、双签字段。
- **[已确认]** Half Receipt 是 Receiver 单方签名的本地声明，当前可本地 JSONL 写入；它不能伪装成双签 `BatchReceipt`，不能通过 `VerifyBatchBoth`，不能增加 Verified，也不能直接计费。
- **[已确认／未实现]** Half Receipt 当前没有作为独立 EvidenceType 接入 Collector API/storage/query/uploader/audit；不能把 Half Receipt 文件直接作为现有 `TypeBatchReceipt` 上传并期待通过。
- **[待核验]** 当前 Sender/Receiver 的 batch 生成、ledger 写入时机、Half ledger 写入、Collector 上传/`-watch` 能力及数据面是否直接接入 uploader，下一轮需按代码确认并记录为证据事实。
- **[已确认]** 单边证据不可直接生成 payable Verified；Verified 需要可重算的双签 Receipt/NodeReport 证据链。

### 3.4 Sequence 语义（必须精确区分）

- **[已确认]** 每条 Link 的 LinkMeter `Sender.NextSeq` 分配本 Link 的局部 outer sequence；relay 为下游 Link 使用新的 Sender 重新分配 sequence。因此不同 Link 的 Receipt `FirstSeq/LastSeq/bitmap` 不是同一个端到端序号，不能直接按相同 seq 关联。
- **[已确认]** Session AEAD 的 inner nonce/replay sequence 由会话原点分配：
  - Forward 由 Client 分配；
  - Reverse 由 Exit 分配。
  在 origin Link 上，inner nonce/replay seq 通常与 origin 的 LinkMeter sequence 同值；relay 下游重新分配新的 LinkMeter outer sequence，并重新做 MAC/封装，不改变 inner opaque 内容。
- **[已确认]** Tag / opaque inner ciphertext / PayloadHash 仅可能提供有限的连续性/关联线索；它们**不是**正式的逐帧 cross-hop proof，也没有协议化的全局 frame identity。不要写“完全无法关联 payload”，也不要写“已有逐帧/聚合 payload hash cross-hop 核验”。
- **[待核验]** 现有 cross-hop/totals/key continuity 检查的精确代码位置与能力范围；不能声称存在“聚合 payload hash cross-hop 检查”。

### 3.5 LinkID / Direction / Position

- **[已确认]** 当前 `LinkID` 仍为 `session/position` 或 `session/position/reverse`；position 限制为 0..2 path-local，不是全局物理邻接 Link 身份。
- **[已确认]** wire direction 值仍为 `FORWARD` / `REVERSE`；语义已澄清：
  - `FORWARD` = Client -> Destination；
  - `REVERSE` = 历史 wire 名，业务上 Destination -> Client，不代表节点本地 send/receive 角色。
- **[已确认]** 当前 4A/4A-R 没有改这些旧签名域、MAC context 或 wire schema；Stage 4B 若改 Link identity，必须版本化并先审批，不能直接改旧 domain。

### 3.6 当前运行时不是任意多跳/多路径

- **[已确认]** `torpath` 每 client row 选 3 个 relay，行内 relay 去重；participant/relay process 只有单 circuit/单 path 视角；一个 relay 出现在多条 path 或拥有多个相邻 Link 时的 runtime neighbor/session/circuit state 尚未建模。
- **[已确认]** Position 0..2 限制贯穿多个层次，至少包括：
  - `internal/linkmeter` LinkSpec/LinkID；
  - `internal/frame/auth.go` 的 `frame.Context` / MAC HKDF；
  - `internal/nodesettle` LinkID 校验；
  - legacy audit / metercheck；
  - `cmd/matrixlab/evidence_manifest.go` 固定 4 节点/6 条 directed links；
  - `scripts/run_matrix_dist.sh` 固定 3 relay / 6 ledger / exit L2 legacy 路径。
- **[待核验]** 下一轮应确认 matrix/setup/runtime 中所有 3-hop/单 circuit/“第一条匹配 row”假设、`internal/circuit` 当前是否仅遗留/未使用，并写入实现计划。
- **[禁止假设]** 不能把 Stage 4A 的多 Link 结算隔离写成真实多路径数据面已实现。

### 3.7 Exit 现状

- **[已确认]** Exit 已有 Receipt key / Node identity 对齐与部分 NodeReport 相关工作（Stage 3/4A 等已有基础），但仍保留 legacy `checkAudit` + Client 二次签名结算路径。
- **[禁止假设]** 不能从零重做 Exit identity 工作，也不能假称 Exit 已全部统一到 Grant/NodeReport 新路径。Stage 5-E 应写为“现有已实现部分 + legacy exception + 迁移决策”。
- **[已确认]** Exit forward 的 TUN Write 确认点是本地内核接受点，不等于公网目的地应用收到数据；非 TUN echo 测试路径也不能当成真实公网交付证明。

### 3.8 结算/存储传播边界

- **[已确认]** Grant v3 / Claim v2 含 Link/Direction 签名绑定；NodeReport 仍保持单 Link scope；Settlement Link-aware；`StateVersion=5` 已有 v4→v5 迁移逻辑。
- **[待核验]** 新 Link identity 或新证据字段会如何影响：
  - `internal/usage` Grant/Claim 版本与签名域；
  - `internal/nodesettle` Report schema/consistency；
  - `internal/chainstore` Grant/Settlement 校验、旧 legacy exit L2 路径、持久化迁移；
  - `cmd/chaind` HTTP、`internal/chainadapter` query/key；
  - Evidence audit / Coverage / Collector / scripts。
- **[约束]** 当前任何对 Receipt wire、BatchVersion、ReceiptHash domain、Grant v3/Claim v2 签名域、Manifest schema/signature、frame.Context MAC input、NodeReport schema、Settlement/StateVersion=5 的改动，必须遵循第 7 节审批门禁。

---

## 4. Manifest 语义问题直接答复

### 4.1 Open Manifest 是否需要预估整个 Session 数据量？

**不需要。** OpenManifest 只预登记拓扑/身份/方向/mapping/ExpectedEvidenceTypes/SequencePolicy/GrantRefs/deadline/producer 等预期结构，不预测总 batch 数、总帧数或整个 session 的发送量。把 OpenManifest 误读成“预估发送量”会导致错误的发送量/分母设计。

### 4.2 流中逐批发/存证是否可行？

- **[PROPOSED/部分能力待核验]** Batch 级 Receipt 在会话中产生是可讨论/可行的方向；下一轮需先核实当前 Receiver batch close、Sender countersign + ledger 写入、Half ledger 写入、Collector uploader/`-watch` 与数据面接线，不能把“可设计”说成“当前默认链路已经强制流式上传并保证可用”。
- 即使 Receipt/证据可以流中提交，**不自动等于**分母可信：仍要区分“Sender attempted（发送侧承诺）”“Receiver accepted（接收侧双签）”“Verified（可支付）”三个不同层次。

### 4.3 真正的缺口是什么？

**真正缺口是 `sender attempted` 与 `receiver accepted` 的独立可验证分母。** 当前：

- FinalManifest/actual_ranges 由 Client 单方 producer 产生；
- Range 可能从被裁剪的本地 Sender ledger 的 min/max 推导（生产端逐行验签情况必须下一轮核实，不能写成已验所有双签行）；
- 缺失 path、局部子集、伪造 min/max、遗漏 link、崩溃/尾部丢失、缺 counterparty 都可能缩小分母；
- 单边 sender 或 receiver 证据都不能直接生成 payable Verified；
- 不能把“单边 range”当作结算金额依据；Verified 仍需双签 Receipt/正确证据链。

### 4.4 推荐最小方案候选与 tradeoff（待用户批准，不直接决定协议）

候选（均需版本化/兼容策略；不得悄悄改冻结 schema）：

1. **Sender per-link seq high-watermark + signed sent ranges / close reason**
   - 作用：约束 Sender 不能事后单方缩小已承诺的发送范围；可产生 sender conflict/anti-equivocation 证据。
   - 必须定义：gap/bitmap/range 精确定义（high-watermark 不等于完整发送集合）、重传/重复、乱序/重排、丢包、重启/崩溃恢复、session/epoch 上限、序号上限、过期/清理、存储/可用性。
   - 风险：Sender 可虚增范围、低报/漏登记、共谋伪造；不能证明 Receiver accepted 或公网交付。
2. **Receiver signed accepted ranges / accepted checkpoint**
   - 作用：独立记录 Receiver 接受范围/接受集合，与 Sender attempted 交叉检查。
   - 风险：Receiver 可低报 accepted、延迟/丢弃证据；与 Sender 共谋仍无法完全解决；需定义接受范围语义（bitmap/gaps/high-watermark/close time）。
3. **双边 ranges + 合并/冲突/缺失规则（推荐优先评估的低 wire 风险候选）**
   - 作用：要求 Sender 与 Receiver（或其他必要 endpoint）各自签范围，Coverage/Evidence audit 对双边结果做一致性检查，防止单方删除/缩分母。
   - 必须决策：union、intersection、冲突拒绝、缺失 incomplete/不可结算等规则；单方缺失/虚增/低报时的状态；哪些 endpoint 必须签名；与 FinalManifest producer/trust/多 manifest 的关系。
   - 风险：仍需定义抗虚增/低报；双方共谋仍无法靠双方签名证明；隐私/元数据仍存在。
4. **可选 Batch commitment（发送前）用于 anti-equivocation**
   - 作用：Sender 对批次/序号范围/承诺哈希预先签名，可用于冲突证据；可降低事后改口；不等同整 session 总量预测。
   - **限制：** 如果只是 optional 旁路声明，**不能作为唯一分母锚点**；Sender 可以不签或不提交。若要求强制，必须明确数据面协议是否要求 Receiver 拒绝未承诺/未登记的帧、如何处理丢失/重传/重启和承诺存储；否则只是可忽略声明。
   - 开销/风险：需要版本化 schema/domain/证据类型或帧/批次扩展；hash/signature/存储/带宽元数据开销与隐私关联；共谋边界不变。

### 4.5 不可混淆的边界

- 单边 ranges **不能直接生成 payable Verified**；Verified/NodeReport 仍应依赖双签 Receipt/正确授权与审计链。
- 不能把 Coverage 写成“结算金额”或“Slashing 结论”；Coverage 是证据完整性/覆盖测量，不是结算信任根。
- 可选 commitment 不是完整发送量预估，也不是对真实物理交付的证明。
- 共谋方伪造一致双方记录仍是现有证据模型的边界，不能宣称 Stage 4B/5 消除。

---

## 5. Stage 4B 设计问题清单（建议范围，非已完成）

### 5.1 全局相邻物理 Link identity

必须列出待决策的 tuple，**不得只写“需要全局 LinkID”**：

- 候选 tuple 组成：`(Session, Epoch, Path/CircuitID, SenderNodeID + key binding, ReceiverNodeID + key binding)`；需明确哪些字段必须进入 identity/签名，哪些是可选维度。
- 物理相邻双向关系：
  - 方案 A：同一物理相邻对只有一条 undirected physical link identity，`Direction` 是独立业务维度；
  - 方案 B：Forward/Reverse 是两个 directed Link identity（或 LinkID 本身包含 Direction）。
  - 无论选哪种，必须明确“同一物理链接两个方向”的规范关系和一致校验。
- `LinkID` 是否包含 Direction；若 LinkID 与独立 Direction 字段同时存在，重复表达不一致时必须 **fail-closed**。
- 端点 NodeID 与 key binding：NodeID 与 receipt key/共享身份关系必须完整；不能仅用一个可伪造字符串。
- 旧 `FORWARD`/`REVERSE` **不能在旧签名域下改名**；是否提供新版本别名/迁移必须单独审批。
- 同一 Node 多条相邻 Link（不同 peer、不同 direction、不同 path/circuit、同 session/epoch）必须可唯一区分，不能依赖 Position 0..2 或首个 row 匹配。
- 旧 LinkID `session/position[/reverse]` 进入过哪些签名/MAC/Manifest/Receipt/Grant/Claim/NodeReport/Settlement/脚本，兼容矩阵必须逐项列出。

### 5.2 Stage 4B 传播面与隔离

需调查/规划但不预设实现：

- Receipt：BatchReceipt schema/structure/hash/版本、Link identity 字段；
- Frame/MAC：`frame.Context` / MAC HKDF / Position 0..2 / domain version；
- Manifest：Open/Final expected pairs/mapping/Link identity；
- Grant/Claim：Link/Direction 签名域与版本；
- Coverage：pair/cell/provenance 对 Link identity 的泛化；
- NodeReport：单 Link scope、LinkID 校验、schema/版本；
- chainstore / persist / chaind / adapter：GrantRecord/Settlement.Link、旧 legacy exit L2、StateVersion=5 与迁移；
- 旧 legacy audit / metercheck / scripts：保留 legacy 3-hop 路径还是迁移；
- 测试/示例/文档同步。

### 5.3 运行时拓扑现状与单独门禁

Stage 4B 可以先完成“协议/离线结算 identity 基础”，但以下真实数据面工作必须单独门禁，不能混称已完成：

- 任意 hop count / 多路径 / 同一 Node 多相邻 Link / 同进程多 circuit；
- matrix/torpath row 从固定 Entry/Middle/Exit 到可变拓扑；
- setup resolve 多 row/多 neighbor；
- runtime 配置多路径、多 peer/session/key/circuit state 路由；
- Exit 是否多 exit/多路径目标、inner session 加密目标与路由语义；
- 真实 TUN/netns E2E（无 `/dev/net/tun` 时必须标注 NOT RUN）。

---

## 6. Stage 5 推荐范围（PROPOSED）

> **当前没有正式 Stage 5 规范；以下全部为 PROPOSED，不是已实现能力。** GPT1 Phase5 后续增强包含 Relay FinalManifest、Half Receipt Collector、Cross-Hop Audit、Exit 路径统一、端点 Flow Audit、重传定价、真实资金托管、争议治理；本文件建议 Stage 5 先只聚焦证据完整性与跨跳审计，明确不引入 escrow/slash/申诉/重传折扣/ZK。

### 6.1 Stage 5-A：双边 ranges / FinalManifest

- Sender attempted ranges/high-watermark/close reason + Receiver accepted ranges；
- 合并/冲突/缺失规则；
- Relay / expected endpoint FinalManifest 生产、签名、提交、producer 信任与授权；
- Open/Final/多 FinalManifest 一致性、ClaimHash/CLOSE/deadline 条件；
- 单边范围不能生成 payable Verified；不把可选 BatchCommit 当作唯一分母锚点；
- 定义 gap/bitmap/重试/重排/重启恢复/上限、sender 虚增/receiver 低报/双方冲突/缺失状态、共谋边界。

### 6.2 Stage 5-B：Half Receipt Collector

- 必须作为**独立 EvidenceType/API/storage/query/uploader/audit**接入；不得伪装成现有双签 `TypeBatchReceipt`。
- 明确单签证据等级（仅 Receiver 接受声明，不是双签确认），不能增加 Verified、不能直接计费、不能替代 NodeReport 的双签证据链。
- 采集/存储/查询/evidence audit 状态（如 UNCOUNTERSIGNED/MISSING_RECEIVER 等）需与现有 receipt-state 语义对齐；不得把 local JSONL 已有等同于 Collector 完成。

### 6.3 Stage 5-C：EvidencePackage / 统一离线验证框架

- 共享离线验证基础设施，但**分别输出不同信任级别/签名的结果**：
  - Coverage：证据覆盖/完整性测量，不是结算信任根；
  - NodeReport：auditor 签名的结算报告；
  - EvidenceAudit：证据审计诊断/可选审计摘要，不等同结算授权。
- 定义 package manifest 格式/版本、canonical hash/签名、包含文件/证据类型、trust anchors、隐私/脱敏、大小上限、缺失/冲突/拒绝语义、离线可复核成功/失败码。
- 不能把“same verifier output”写成“同一个未签名 Coverage 可替代 NodeReport”；输出/信任边界必须分开定义。

### 6.4 Stage 5-D：Cross-Hop Correlation

- 当前只有粗粒度 totals/key/mapping 等检查与每 Link 自身 PayloadHash；**没有正式逐帧或聚合 payload hash 的 cross-hop 核验**。不要写成已有。
- 设计逐帧/可验证 correlation commitment/token 时必须定义：
  - opaque token 不暴露 payload/hash 的隐私目标；
  - 跨 hop 转发/置换/重编号、防重放/防替换/抗关联/多路径隔离；
  - 丢包/重复/重排/替换/重启故障模型；
  - 与 local sequence、inner nonce/replay、Tag、PayloadHash、MAC version 的关系；
  - 开销/大小/Collector 存储/协议版本。
- 在 multipath runtime 未完成时只能离线/合成验证；不得以真实 multipath E2E 作为已完成声明。

### 6.5 Stage 5-E：Exit legacy 路径与身份迁移

- 写成“现有已实现部分（Receipt key/Node identity 对齐与部分 NodeReport 工作） + legacy exception（旧 `checkAudit` / Client 二次签名结算）+ 迁移决策”，不要从零重做身份工作。
- Exit 的 TUN Write 是本地内核接受点，不等于公网目的应用收到；非 TUN echo 仅测试路径。
- 是否迁移 legacy Exit forward/reverse、如何保留兼容、状态/签名域/NodeReport 影响必须列入批准决策。

### 6.6 Stage 5 明确不做（默认）

- 真实 escrow / 资金锁定 / Client 扣款；
- 自动 Slash / 自动罚没 / 申诉/裁决治理；
- TCP/应用层重传折扣定价；
- ZK 匿名凭证；
- 把 Coverage 直接当 slashing 或结算金额；
- 未经批准改变已有 `FORWARD`/`REVERSE` wire 名或旧签名域。

---

## 7. 用户必须批准的决策（集中列出，避免碎片化追问）

**原则：** 可以在一次讨论中集中列出并请求批准，避免碎片化重复追问；但以下协议/隐私/分母/状态迁移决策必须显式获批后才能实现，不得以“不要反复问用户”为由自行决定。

1. **Link identity 模型与版本：** tuple 字段、是否含 Direction/Path/CircuitID/端点 key binding、undirected physical link + Direction 还是 directed Link、旧 `session/position[/reverse]` 的 legacy 兼容/迁移。
2. **协议版本升级：** 是否升级 Receipt `BatchVersion`/hash domain、Grant v3/Claim v2 签名域、Manifest schema/signature、frame.Context MAC input、NodeReport schema、Coverage schema、Settlement `StateVersion=5`；旧 artifact 兼容/拒绝/迁移/回滚策略。
3. **Direction 命名：** 是否继续冻结旧 wire `FORWARD`/`REVERSE`（不得在旧 domain 改名）；是否需要新版本语义别名。
4. **分母方案与政策：** Sender high-watermark/sent ranges、Receiver accepted ranges、双边 FinalManifest、可选/强制 BatchCommit 的选择；union/intersection/冲突/缺失 policy；sender 虚增/receiver 低报/共谋边界；单边范围不可支付；是否成为 settlement gate（不可默认为自动 slash）。
5. **Batch commitment 是否强制：** 若强制，Receiver 是否拒绝未承诺/未登记帧；承诺存储/上传/恢复/丢包/重排/重启/上限；开销与隐私。
6. **Manifest/FinalManifest producer/多份语义：** Client/relay/expected node 的签名授权、producer trust（Coverage vs Evidence audit）、多 manifest 的 union/最新/冲突策略、Open/Final 一致性、CLOSE/ClaimHash/deadline 约束。
7. **Half Receipt Collector：** 新 EvidenceType/API/storage/query/uploader/audit 格式与版本；单签证据等级；与 receipt-state 的关系；绝不进 Verified/结算。
8. **EvidencePackage：** manifest/canonical hash/signature/trust anchors/隐私与大小限制/omit/conflict 语义；Coverage/NodeReport/EvidenceAudit 各自输出与信任边界。
9. **Cross-Hop correlation：** opaque token/commitment 设计、隐私/可关联风险、故障模型、协议/MAC/帧版本、与多路径 runtime 的关系。
10. **Exit legacy 迁移：** 保留 legacy `checkAudit` 还是迁移；旧 Client 二次签名/旧 3-hop 兼容策略；身份工作不重复。
11. **真实多路径 runtime 范围：** 任意 hop/多路径/单进程多 circuit/多邻居/多相邻 Link 是否本阶段做、是否保留 legacy 3-hop、matrix/torpath/setup/runtime 改造范围与 E2E 环境。
12. **隐私/状态：** 全局 Link/range/commitment 元数据带来关联隐私与存储开销；是否先做 per-epoch 伪名/轮换；链状态/StateVersion 迁移与回滚限制。
13. **旧 3-hop 兼容：** 哪些旧签名文档/Receipt/Manifest/Grant/Claim/NodeReport/legacy Audit/metercheck/脚本必须继续通过，哪些允许明确拒绝并提示迁移。

---

## 8. 阶段依赖、门禁与 Stop Criteria

> 原则：先决策冻结，再身份协议/离线传播，最后运行时拓扑；Stage5 证据完整性依赖 Stage4B identity 与已冻结的 Manifest/验证语义，禁止与 4B-2 重复争夺 Manifest schema 所有权。

| 阶段 | 依赖 | 必须通过的门禁 | Stop Criteria（停止条件） |
|---|---|---|---|
| 4B-0 决策冻结 | 本文、代码基线复核、用户批准 | 明确 Link identity/direction/version/分母/隐私/状态迁移决策；形成版本化方案与兼容矩阵 | 决策未批准、与 4A/4A-R 冻结约束冲突、未定义旧 artifact 策略 → 不改代码 |
| 4B-1 identity/compat | 4B-0 批准 | 只实现/验证 Link identity + legacy 兼容层；旧签名 artifact/旧 3-hop 回归；无未经批准的冻结协议修改 | identity 歧义/方向表达不一致不能 fail-closed、旧 artifact 无法验证/拒绝策略不清 → 停止传播 |
| 4B-2 协议传播（Manifest/Receipt/Grant/Claim/Coverage/NodeReport/store 等） | 4B-1 通过 | 版本化方案/迁移/回滚/测试通过；明确哪些是新增版本、哪些是 legacy；不改未批准 domain/schema/StateVersion | 触碰冻结协议但无批准/版本迁移方案、Coverage vs Evidence audit/chainstore 语义不一致、多 Link/schema 冲突未决 → 停止 |
| 4B-3 runtime topology（单独门禁） | 4B-2 + 单独用户批准 | matrix/torpath/setup/runtime 支持目标拓扑；旧 3-hop 兼容；真实 multipath 有测试/E2E 环境才可宣称完成 | 无真实多路径 runtime/无测试环境却宣称完成、仍受 Position 0..2/单 row 限制 → 标 NOT DONE/NOT RUN |
| Stage5-A 双边 ranges/FinalManifest | 4B identity/Manifest 语义 + 用户批准 | 双边 ranges/Sender high-watermark/Receiver accepted/冲突/缺失/gap/bitmap/重试/重排/重启恢复定义；producer/多 final/Evidence audit/Coverage 一致；单边不能 payable Verified；明确 Manifest schema 所有权避免与 4B-2 重复 | 单边可生成完整可支付结算、冲突/缺失策略未批准、Manifest 所有权不清 → 停止 |
| Stage5-B Half Receipt Collector | 5-A/Collector 类型决策（可并行但需独立门禁） | 独立 EvidenceType/API/storage/query/uploader/audit；单签等级；不进 Verified；与 receipt-state 对齐 | 伪装 TypeBatchReceipt/进入 Verified/双签语义被弱化 → 停止 |
| Stage5-C EvidencePackage/verifier | 5-A/5-B 数据模型 + 5-C 设计批准 | package manifest/canonical hash/signature/trust anchors/privacy/size/omit/conflict；Coverage/NodeReport/EvidenceAudit 分别输出 | 把 Coverage 当结算根、混签/混信任输出、package 无法离线验证 → 停止 |
| Stage5-D Cross-Hop correlation | 5-A/5-B/5-C + 协议/MAC/frame 版本决策 | opaque commitment/token 设计；故障模型/隐私/开销；只离线/合成验证（无 runtime 时） | 用局部 seq/Tag 冒充逐帧 proof、无 multipath runtime 却称 E2E 完成、隐私风险未批 → 停止 |
| Stage5-E Exit legacy 迁移 | 4B identity/NodeReport 决策 + 5-A/5-C 相关输出 | 明确已有身份对齐、legacy exception、迁移/回滚；不重复已做身份工作；TUN Write 不冒充公网交付 | 从零重做 Exit identity、未处理 legacy `checkAudit`/Client 二次签名边界、无兼容/迁移策略 → 停止 |

**General stop criteria：**

- 需要修改已冻结 Receipt/Grant/Claim/Manifest/MAC/NodeReport/StateVersion 但未获批准 → 停止；
- 需要修改/清理/格式化无关 dirty 文件或执行禁止 Git 命令 → 停止；
- 测试未实际执行却声称通过；无 `/dev/net/tun` 却声称 TUN E2E 通过 → 停止；
- 把 Stage4B/5 PROPOSED 写成已完成、把单边证据/单边 ranges 说成 Verified/可支付 → 停止。

---

## 9. 逐文件清单（作用、预计影响、待核验）

> 下列为调查/规划清单；下一轮必须按实际代码逐项核实/更新行号与实现边界。文件明确标注“待核验”的，不得当成已完成事实引用。

### 9.1 必须列入的逐文件清单

| 文件 | 已知作用/预计影响/待核验 |
|---|---|
| `internal/linkmeter/linkmeter.go` | Direction/LinkID/LinkSpec/Position 0..2/局部 link 身份定义；Stage4B 需设计新全局 Link identity/方向关系/兼容层；**待核验**当前全部约束与旧格式边界；禁止在旧 domain 随意改 LinkID/方向。 |
| `internal/linkmeter/sender.go` | 每 Link `NextSeq` 局部 outer sequence；Sender countersign 与 ledger 写入；Stage5 可能承载 sender sent ranges/high-watermark/commitment；**待核验**重启/重传/ledger/计时/上限行为。 |
| `internal/linkmeter/receiver.go` | Receiver batch close/签名/接受去重/Half ledger 本地写入；Stage5-B Half Receipt Collector/Receiver accepted ranges 依赖；**待核验**Half 落盘与 batch/序列边界。 |
| `internal/linkmeter/batch.go` | BatchReceipt v1 schema、字段、BatchID、bitmap、PayloadHash、双签 countersign（非 pre-send commitment）；任何 Receipt wire/version/hash domain 改动需先批准和版本方案。 |
| `internal/linkmeter/verify.go` | Batch ledger 文件验证与链接/seq/签名约束；Stage4B identity/Stage5 双边 range/cross-hop 需核对是否扩展。 |
| `internal/frame/auth.go` | frame.Context/MAC/HKDF 绑定 Session/Epoch/Position/Direction；Position 0..2 是全局多 Link identity 的关键阻塞；MAC input 改动必须版本化/批准。 |
| `internal/usage/usage.go` | Grant v3/Claim v2 字段与签名域（含 Link/Direction）；新 Link identity 若影响签名域需版本化/兼容策略/用户批准；不得弱化 cap/expiry/绑定。 |
| `internal/evidence/manifest.go` | Open/Final Manifest v1 结构、ActualRanges、签名/hash/verify、producer pin、SelectManifest；Stage4B/5 需核对 Open/Final/multi-final/producer trust/ExpectedNodes/CLOSE 约束；不得默认 close-time 是协议强制。 |
| `internal/evidence/types.go` | EvidenceType/Record/ParseEvidence/双签校验；Stage5-B 新 Half Receipt 必须独立类型，不能伪装 TypeBatchReceipt；**待核验** index/schema/存储版本影响。 |
| `internal/evidence/server.go` | Collector HTTP 上传/鉴权/Record ReceivedAt/追加存储；新增 Half Receipt/多 manifest/EvidencePackage 时需 API/版本/存储语义变更评估。 |
| `internal/evidence/client.go` | Uploader Enqueue/UploadNow/异步上传能力；Stage5 流式证据依赖；**待核验**数据面接线/队列/失败/隐私/类型支持。 |
| `internal/evidence/request.go` | 上传请求认证/nonce/path/registry 等；新 evidence type/endpoint/请求校验涉及兼容与密钥/注册约束，下一轮核对具体职责。 |
| `cmd/matrixlab/main.go` | 当前 client/relay 单路径 runtime、Sender/Receiver 创建、relay 重新分配 outer seq、Exit legacy claim 路径；多路径/多相邻 Link/runtime 改造影响巨大；Stage5-E 不得重复已有 Exit 身份工作。 |
| `cmd/matrixlab/evidence_manifest.go` | Open/Final Manifest CLI、固定 4 节点/6 directed links、Client only producer、`manifestRanges`/`ledgerRange` min/max + 缺失 path 跳过；**下一轮必须逐函数核对行验签**；Stage4B/5 涉及 Link identity/FinalManifest/双边 ranges/producer 改造。 |
| `internal/coverage/coverage.go` | Coverage v2 provenance、accepted FinalManifests ranges union、incomplete/limits/状态同步、expected pair mapping；Stage4B/5 identity/denominator/多 final 需谨慎改 schema/语义，保持 4A-R fail-closed；**待核验**producer/multi-final 约束。 |
| `internal/nodesettle/build.go` | 按 Grant `(Node,Direction,Link)` 选择 Cell/provenance、双签 receipts、时间来源、Claim/Grant cap/Held；Stage4B identity 泛化不能弱化既有门禁；Stage5 单边范围不能生成 payable Verified。 |
| `internal/nodesettle/report.go` | NodeReport v1/schema/签名、单 Link 约束、LinkID 校验（旧 0..2 限制待核验）；新 Link identity/NodeReport 版本涉及签名域/chainclient/chainstore 兼容。 |
| `cmd/auditor/coverage.go` | `auditor coverage` CLI、FinalManifest 输入（多份 union 语义待核验）、raw ledger/evidence-dir、v2 输出；Stage5 分母/多 manifest/producer pin 的 CLI 入口。 |
| `cmd/auditor/node_settle.go` | NodeReport CLI、v2 coverage input、BuildInput.Submissions/time source 校验；Stage4B identity/NodeReport 兼容与 Stage5 包验证相关。 |
| `cmd/auditor/receipt_state.go` | 双签/半签 receipt 状态（EXPECTED/CONFIRMED/UNCOUNTERSIGNED/MISSING_RECEIVER/CONFLICT/LATE 等）CLI；Stage5-B Half Receipt Collector 必须保持单签语义/不进入 Verified。 |
| `cmd/auditor/evidence_audit.go` | Evidence audit CLI、manifest 选择/producer 信任/audit 输出；Stage5-A/C 多 manifest/producer/EvidencePackage 需要统一或明确差异。 |
| `internal/chainstore/chainstore.go` | StateVersion=5、Settlement.Link、GrantRecord/NodeReport 校验、legacy Exit L2 路径；新 Link identity/分母 settlement gate 可能涉及记录校验/状态迁移；任何新字段/版本需批准。 |
| `internal/chainstore/persist.go` | StateVersion=5 持久化与 v4→v5 迁移/legacy fallback/重复键检测；未来身份/状态字段迁移、回滚限制必须明确，不能静默改旧 state。 |
| `cmd/chaind/server.go` | chaind HTTP `/grant`、`/settle` 等入口；Grant/Settlement Link/state/协议变化会影响 API/版本/错误映射，下一轮核验。 |
| `internal/chainadapter/chainadapter.go` | SettlementKey/Link 查询/提交适配；Link identity/StateVersion/HTTP query 语义变更影响点。 |
| `internal/torpath/selection.go` | 每 client row 固定 3 relay、行内去重/AS/reuse cap 约束；真实多路径/任意拓扑需改 row 模型/约束/解析，属于 Stage4B-3 单独门禁。 |
| `scripts/run_matrix_dist.sh` | 固定 3 relay/6 directed links、Open/Final、Coverage、Half ledger、evidence audit、Exit/结算流程；任何 Stage4B/5 脚本改动需批准/保留 legacy、无 TUN 时只做语法/静态不称 E2E。 |
| `docs/GPT1.md` | 主线范围/优先级/冻结合同背景；下一轮先读，不把旧建议当已实现；Stage4B/5 需遵守不扩张默认边界。 |
| `docs/GPT2.md` | 项目现有补充设计/背景文档（下一轮先确认文件存在并读）；不得当成正式 Stage5 规范或已实现代码。 |
| `docs/HANDOFF.md` | 设计背景/历史决策/已知边界（如 OpenManifest、多证据层次、避免 path quorum、不引入 Observer/ExitMeter 等）；以当前代码为准，不照抄旧设计为已实现。 |
| `docs/AUDIT_INVENTORY.md` | 逐项能力盘点/历史实现状态/已知缺口；下一轮先读并与当前代码复核，不把旧状态当当前证据。 |
| `docs/STAGE4_SETTLEMENT_LINK_SCOPE.md` | Stage4A Settlement Link scope/StateVersion=5/LinkID/direction/legacy Exit 边界；Stage4B 修改需遵守其冻结语义/兼容约束。 |
| `docs/STAGE4A_R_EVIDENCE_PROVENANCE.md` | Stage4A-R canonical receipt hash/coverage v2 provenance/Builder exact consumption/time source/limits/复核修复；Stage4B/5 不重复修复，任何 schema/provenance 变更需先核对兼容。 |

### 9.2 补充应同步检查的相关文件（非替代上述清单）

- `internal/linkmeter/receipt_hash.go`：canonical receipt hash/domain；改 Receipt 字段/版本时需兼容测试；
- `internal/torpath/torpath.go`、`internal/torpath/blind.go`：torpath row/3-hop 拓扑；
- `internal/setup/setup.go`：matrix row 解析/单路径/Position 映射；
- `internal/matrix/matrix.go`：ClientFile/RelayFile 单路径/单 position；
- `internal/circuit/state.go`：旧 tag/circuit state 是否 legacy/未使用，下一轮核验；
- `cmd/evidence-uploader/main.go`：uploader `-watch`/scan/类型解析，Half Receipt 新类型必须适配；
- `cmd/chainclient/main.go`：settle-node/report/grant/claim/cap 校验入口；
- `internal/evidence/store.go`：Collector 持久化/index/conflict/query 语义；
- `internal/linkmeter/audit.go`、`cmd/metercheck/main.go`：legacy 3-hop 路径/固定 3 link 约束；
- 其他测试/文档：下一轮按实际 grep/调用链补齐，不在本交接文档中伪造未核实行号。

---

## 10. 兼容与迁移矩阵（设计草案）

| 对象/边界 | 当前基线 | 允许的演进方式（需审批） | 迁移/拒绝/回滚要求 |
|---|---|---|---|
| Direction wire 名 | `FORWARD`/`REVERSE`，MAC/HKDF/JSON/签名域均使用 | 旧 wire 名冻结；如需 `BACKWARD` 语义只能新版本/别名，双解析兼容 | 旧签名文档继续按旧值验证；不允许旧 domain 改名；新/旧混用拒绝 |
| LinkID | `session/position[/reverse]`，Position 0..2 path-local | 新全局 Link identity 版本/新字段/编码；legacy 解析保留 | 旧 Receipt/Manifest/Grant/Claim/NodeReport/Settlement 可读；新格式与旧格式不一致 fail-closed；StateVersion=5 迁移策略明确 |
| BatchReceipt/ReceiptHash | BatchVersion=1，canonical receipt hash domain；双签 Receipt | 新字段/新版本/新 hash domain；旧 Batches 可验证 | 旧 hash/旧 NodeReport hash 输出维持；新增字段若 omitempty 需验证 canonical 序列化不变；新版本不能降级误解；需 migration/拒绝提示 |
| Manifest/Open/Final | ManifestVersion=1，domain v1；ActualRanges/Final ClaimHash；Client producer workflow | 新 Manifest v2/新 evidence type/多 producer；明确 producer trust/多 final 规则 | 旧 Open/Final 读取/验证；Final producer/CLOSE/ExpectedNodes/ClaimHash 边界明确；不把 close-out workflow 写成协议强制；迁移/拒绝策略 |
| Grant v3 / Claim v2 | Link/Direction 进入签名域；单 Link scope | 仅在版本化方案下扩展；保持 cap/expiry/price/ClientBinding/scope 检查 | 旧 Grant/Claim 仍可验证/结算按旧规则；新域/新字段不能混用；需用户批准 |
| frame.Context / MAC | Session/Epoch/Position/Direction；Position 0..2；旧 HKDF/MAC | 新 Link identity/MAC domain/version 协商；旧 3-hop context 保留 | 新旧 key/context 不混用；旧 node/peer 兼容矩阵；无版本协商不得改 MAC |
| Coverage v2 / Provenance | Coverage v2 pair provenance；accepted FinalManifests union；limits/status sync | 新 schema/版本或明确扩展；保持 v2 NodeReport 兼容/拒绝策略 | 旧 v2 必须可读或明确拒绝；超限/incomplete/v1 fail-closed 不弱化；不重复已修复问题 |
| NodeReport v1 | 单 Link/CheckConsistency/LinkID 3-hop 限制 | 新版本/新 Link identity 校验；保持单 Grant=one Link 语义（除非另批） | 旧 report 校验兼容；新 Link identity 需 auditor/chainclient/chainstore 全链支持；签名域变更需版本化 |
| StateVersion=5 / Settlement | Settlement.Link、v4→v5 迁移、legacy Exit L2 fallback | 如只 Link 字符串合法值扩展可不改字段但需明确迁移/识别；如新增字段/语义升 StateVersion 并设计迁移/回滚 | 旧 state 可读/新 state 不可降级到旧 binary；v4 legacy fallback 不能猜测未知新 Link；回滚需备份/迁移前状态 |
| Legacy Exit Audit/metercheck | 旧 3-hop/exit L2/checkAudit/Client 二次签名路径 | 明确保留 legacy exception 或单独迁移；不混入新 NodeReport 包 | 旧测试/脚本兼容；迁移前双路径隔离；不得用旧路径绕过新约束 |
| Half Receipt/Collector Evidence | 本地单签 JSONL，无独立 EvidenceType/Collector API | 新 EvidenceType/API/storage/query/uploader/audit/版本 | 不得伪装 TypeBatchReceipt；不能进 Verified；旧双签解析不变；新单签证据等级/查询过滤明确 |
| EvidencePackage | 当前无统一 package/验证框架 | 新 package manifest/canonical hash/signature/trust anchors/privacy/size/omit/conflict 规范 | 旧单独工具/输出兼容；不同信任级别分别签名/输出；Coverage 不是结算根 |

---

## 11. 测试矩阵与可验证成功标准

### 11.1 测试矩阵

| 类别 | 必要测试/负例 | 成功标准 |
|---|---|---|
| Link identity/direction | 同 Session/Epoch/Node 多相邻 Link（不同 peer/direction/path）；双向表示一致性；重复表达不一致；旧 LinkID 格式兼容/拒绝边界 | 身份唯一、方向敏感、双向关系明确；不一致 fail-closed；legacy 回归通过 |
| 版本/wire 兼容 | 旧 Receipt/Manifest/Grant/Claim/NodeReport/StateVersion=5 artifact 读取/验证；旧 ReceiptHash/NodeReport hash golden；新旧版本互不混用 | 旧 artifact 不因新版本被静默改写；新版本需明确拒绝/迁移；hash/domain 兼容测试通过 |
| Manifest/Final 分母 | Client 裁剪 ledger/行/链路；只提供局部子集；伪造 min/max；缺 path/缺 link；崩溃/尾丢失；Open/Final ExpectedNodes/mapping/deadline/ClaimHash/CLOSE 不一致；多 FinalManifest；producer 未授权 | 单方不能缩小分母或伪造完整覆盖；边界状态/冲突/缺失明确；Coverage 与 Evidence audit 语义一致或明确差异并 fail-closed |
| 双边 ranges/commitment（Stage5-A） | Sender high-watermark gap/bitmap、重试/重排/重启/上限；Sender 虚增；Receiver 低报；双方冲突/缺失；optional/强制 commitment；Receiver 是否拒未承诺帧 | 规则获批且实现一致；不能单边生成 payable Verified；冲突/缺失/越权 fail-closed；不把 commitment 当整 session 发送量预测 |
| Half Receipt / Collector | Receiver 单签 Half 上传/查询/审计；不能伪装 TypeBatchReceipt；不能进 Verified；与双签 receipt 混用/重放/缺失 | 独立类型/等级；双签检查不弱化；Half ledger 状态与 receipt-state/audit 一致；Verified 不含单签 |
| Sequence/cross-hop | origin Link inner nonce 与 LinkMeter seq 同值；relay 下游重编号；不同 Link seq 不等；Tag/inner/PayloadHash 仅有限线索；丢包/重复/重排/替换/重启；多路径 totals 不能按全方向相等检查 | 不假设端到端一致 seq；现有粗粒度检查边界写清；cross-hop 方案抗故障/隐私/版本测试；无 runtime 时只离线/合成验证 |
| Runtime topology（4B-3） | 旧 3-hop 回归；任意 hop/多个 row/同 Node 多 Link/多 circuit/多 neighbor；Position 0..2 解除后的 MAC/路由/keys/session；quota/claim 独立 | 真实 runtime 有实现+测试才通过；无 TUN 环境时 E2E NOT RUN；不把离线测试称数据面完成 |
| Exit legacy（5-E） | 现有 identity/NodeReport 工作回归；legacy `checkAudit`/Client 二次签名路径兼容；迁移/兼容策略；TUN Write 非公网交付说明 | 不重复已做身份工作；legacy 不被误删/绕过；迁移前双路径明确隔离 |
| EvidencePackage/verifier（5-C） | package manifest/canonical hash/signature/trust anchors/privacy/size/omit/conflict；Coverage/NodeReport/EvidenceAudit 分别输出 | 同一 verifier 框架下输出/签名/信任边界清楚；Coverage 不作结算信任根；离线可复核 |
| 安全负例/回归 | 未授权 producer、错 direction/peer/epoch/flow/session、重复/冲突 receipt、重放/越界/缺失、篡改 Collector record、错误 Claim/Grant cap/Held/expiry、legacy bypass、双签弱化 | 全部 fail-closed；旧 Stage2/3/4/4A/4A-R 回归测试保持语义；无静默截断/无单边付费/无自动 slashing |
| 环境/质量 | `go test ./...`、相关 `-race`、`go build ./...`、`go vet ./...`、`gofmt`、shell syntax、diff-check；TUN/netns E2E（如环境允许） | 实际运行并报告真实输出；只读环境无法写 `/tmp` 不算项目测试失败；无 `/dev/net/tun` 时明确 NOT RUN，不伪造成功 |

### 11.2 成功标准（可验证）

- **Stage4B-1 成功：** 新 Link identity 与 legacy 3-hop 在协议/离线 Coverage/NodeReport/Chainstore 层均可验证/隔离；旧签名文档和回归测试通过或明确拒绝并提示迁移；不存在同 Node 多 Link/方向/路径歧义；没有未经批准改冻结协议。
- **Stage4B-2 成功：** 版本化传播方案、旧 artifact 兼容/拒绝策略、迁移/回滚、全链路检查（Grant/Claim/Receipt/Manifest/Coverage/NodeReport/store/CLI）均有测试；StateVersion/schema/MAC 无静默破坏；不把权限/身份检查弱化。
- **Stage4B-3 成功：** 真实拓扑 runtime 支持目标多路径/任意 hop/多相邻 Link/多 circuit，旧 3-hop 兼容，测试/E2E 有环境实证；否则只能标未完成/未运行。
- **Stage5-A 成功：** 双边 ranges/commitment 规则获批且实现；sender 虚增/缩水、receiver 低报、遗漏/冲突/缺失/重启/重排/上限均有状态与负例；单边不生成 payable Verified；Coverage/Evidence audit/FinalManifest 一致；不把 optional commitment 当唯一锚点。
- **Stage5-B 成功：** Half Receipt 独立类型/API/storage/query/uploader/audit 完整；单签等级明确；绝不进入 Verified/直接计费；与 receipt-state 对齐。
- **Stage5-C 成功：** EvidencePackage manifest/canonical hash/signature/trust anchors/privacy/size/omit/conflict 可离线验证；Coverage/NodeReport/EvidenceAudit 各自输出与信任边界清晰；Coverage 不是结算根。
- **Stage5-D 成功：** （若做）逐帧/跨跳 commitment 设计满足隐私/故障模型/版本/开销并通过离线/合成测试；无 multipath runtime 不宣称真实 E2E。
- **Stage5-E 成功：** 明确现有 Exit 已实现部分、legacy 例外与迁移决策；不重复身份工作、不弱化旧约束、不把 TUN Write 当公网交付。

---

## 12. 下一对话接手指令

1. **先读文档（按顺序）：**
   - `AGENTS.md`；
   - `docs/GPT1.md`；
   - `docs/GPT2.md`（先确认存在；若缺失记录实际状态，不凭旧假设）；
   - `docs/HANDOFF.md`；
   - `docs/AUDIT_INVENTORY.md`；
   - `docs/STAGE4_SETTLEMENT_LINK_SCOPE.md`；
   - `docs/STAGE4A_R_EVIDENCE_PROVENANCE.md`；
   - 本文件 `docs/STAGE4B_STAGE5_HANDOFF.md`。
2. **只读调查由 ChatGPT 自己用 MCP 完成；不要启动 Agent 做只读盘点。** 只读调查结束后再做规划与自审；需要写代码时再交 workspace-write Agent，并逐项复核最终 diff。
3. **接手第一步先重新确认基线：**
   - `git rev-parse --short HEAD`、当前分支、`git status --short`；
   - 预期 136 项 = 原有 135 项 + 本交接文档；确认原 135 项内容未被改动/清理/覆盖；如果状态不符，先报告差异，不要擅自清理或恢复。
   - 重新确认 `/dev/net/tun`、TUN/netns E2E 能力；无环境时明确 NOT RUN，不声称通过。
4. **修改前必须先规划并审查：** 目标范围、逐文件修改、版本/兼容/迁移、测试矩阵、回滚/停止条件、未做的部分；不得顺手扩张无关范围。
5. **集中列出必须审批的决策：** 将第 7 节中的协议/签名域/MAC/wire/schema/state migration/Link identity/direction/denominator/隐私/多路径 runtime/Exit 迁移等一次性集中列出并等待明确批准；避免碎片化反复追问，但**不得因“避免反复问用户”而擅自决定协议/隐私/分母/状态迁移事项**。
6. **硬约束：**
   - 不得 `git commit/push/reset/clean/checkout/stash/rebase`；
   - 不得覆盖、删除、清理或格式化无关 dirty/untracked 文件；
   - 旧 Stage4A/4A-R 已冻结协议边界未获批准不得修改；
   - 不运行子 Agent 做只读盘点；不写不是本阶段目标的文件；
   - 测试实际执行后报告真实输出；只读环境无法写 `/tmp` 是环境限制，不是项目测试失败；不要把未运行 TUN E2E 写成通过；
   - 不得把 Stage4B/5 的 PROPOSED 方案、离线合成测试或未实现能力写成已完成。
7. **推进顺序默认遵循：** 4B-0 决策冻结 → 4B-1 identity/compat → 4B-2 协议传播 → 4B-3 runtime topology（单独门禁）→ Stage5-A 双边 ranges/FinalManifest → 5-B Half Receipt → 5-C EvidencePackage → 5-D Cross-Hop → 5-E Exit legacy 迁移；每个阶段按第 8 节门禁/停止条件执行，并明确区分“协议/离线结算层可先做”与“必须真实多路径数据面才能完成”。

---

## 13. 当前明确未完成/禁止声称清单

- **[未做]** 真实任意多跳/多路径数据面、同进程多 circuit/多相邻 Link runtime；
- **[未做]** 全局相邻物理 Link identity 及完整方向关系/版本迁移；
- **[未做]** 双边可信分母、Sender/Receiver 独立范围/commitment 协议、Relay FinalManifest 信任体系；
- **[未做]** Half Receipt 作为独立 Collector EvidenceType 的 API/storage/uploader/audit 接线；
- **[未做]** 统一 EvidencePackage 离线验证框架及跨跳逐帧 correlation；
- **[未完成]** Exit legacy `checkAudit`/Client 二次签名路径迁移（已有部分身份/NodeReport 工作，不能从零重做，也不能假称已全部统一）；
- **[未运行]** TUN/netns 完整 E2E（无环境时必须 NOT RUN）；
- **[PROPOSED only]** Stage 5 全部范围；当前没有正式 Stage 5 规范，任何设计/字段/协议均为提案，需用户审批；
- **[禁止声称]** Coverage denominator 已独立可信、ledger producer 已验所有行双签（需代码证据）、当前存在逐帧/聚合 payload hash cross-hop 核验、单边范围可支付 Verified、Half Receipt 是双签、Stage4B/5 已完成、TUN E2E 通过。
