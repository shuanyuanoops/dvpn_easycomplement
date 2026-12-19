# dVPN 问责与多节点结算：讨论交接文稿

**文档类型：新对话 / Agent 交接**  
**版本：Handoff v1.0**  
**用途：历史讨论交接快照，记录当时的项目背景、设计共识与待解决问题。**

> **时效说明（2026-12-16）**：本文顶部实施状态更新到 Stage 4A-R，但仍早于 Stage 4B/Stage 5 当前拆分；文中 Phase/P0/P1/P2 与 TODO 不应视为当前阶段计划。当前项目简介请读 `README.md`，当前阶段状态与下一步请读 `docs/STAGE4B_STAGE5_HANDOFF.md`。

> 注意：本文记录的是设计讨论结论，不代表所有机制已经在代码中实现。所有“现有能力”都必须以当前仓库、当前分支和测试结果为准重新核实。

> **实施状态（2026-12-14）**：Phase 0 盘点见 `docs/AUDIT_INVENTORY.md`；Phase 1（coverage）+ Phase 2（per-node 结算、chaind `NodeReport` 分支）已完成。
> **P1 Grant 事前授权 + P2 Receipt 拒签状态机已落地**（`docs/AUDIT_INVENTORY.md` §7、§8）；`go build/vet/test` 通过，TUN E2E 未跑。
> **P0 结算正确性已修（2026-12-14）**：Session 全局唯一 + 结算幂等键含 Client、`SettlementGrace`、结算按 Grant 锁定价；P0 时 `StateVersion=4`（见 `docs/AUDIT_INVENTORY.md` §8.2）。
> **Stage 4A（Settlement Link scope，2026-12-15）**：Settlement 新增 Link 字段并升级 `StateVersion=5`（v4 旧状态加载时确定性迁移/校验）；同一 Node/Direction/Epoch 下不同 Link 的授权 scope 可独立 Claim/Report/Settlement，但每个 Grant/Claim/NodeReport 仍只绑定一个 Link；legacy Audit 保持 exit L2 兼容路径。详见 `docs/STAGE4_SETTLEMENT_LINK_SCOPE.md`。
> **Stage 4A-R（Evidence Provenance，2026-12-15）**：Coverage schema 升级为 v2，新增 pair-level receipt provenance（canonical receipt hashes、expected sender/receiver identity、merged registered ranges、per-receipt TimeSource/SubmittedAt）；NodeReport Builder 只消费 provenance 列出的 receipts 并交叉校验时间来源，v1 coverage 无 provenance 必须重新生成；`auditor coverage`/`node-settle-report` 支持 `-evidence-dir` 读取 Collector Record ReceivedAt。详见 `docs/STAGE4A_R_EVIDENCE_PROVENANCE.md`。
> **身份审查（2026-12-14）**：当前仍是一层 `ClientBinding`（Client→单 pub/budget），没有 Root→Session 委托或撤销；已补 `PubOwners`（一 pub 一 client）和拒绝 superseded grant 结算。完整两层设计见 `docs/OPTIMIZATION.md` §14，未实现。
> 仍未做：α / escrow / 自动 Slash；exit 旧 `checkAudit` 路径与 client 二次签名保持不变。
> 本文 §4 的 P0、P1 已经落地，接手时不要重复实现。

---

## 1. 项目背景

项目是一个多跳 dVPN。当前讨论中的典型数据路径为：

```text
Client → Entry / pos0 → Middle / pos1 → Relay / pos2 → Exit → Internet
```

不同部署可能有不同数量的中间节点，实际链路应以 Session 的路径 Manifest 为准。

系统已经有或此前评审认为已经存在的基础能力包括：

- 内部链路的多段 Receipt / Batch 对账机制；
- `OpenManifest`，用于登记 Session 的预期节点和链路；
- Commitment、抽样和 Auditor 相关逻辑；
- Wilson 统计、QoS 分级，以及部分 Admission / Routing 过滤；
- JSONL 或类似形式的审计证据记录。

此前评审还指出 `sampling.go` 可能只覆盖 `FORWARD` 方向，并引用过 `internal/evidence/manifest.go` 中 expected nodes / links 的登记逻辑。**这些路径和行为必须在当前仓库中重新确认，不能只根据旧评审推断。**

项目不希望为了审计而引入过重的基础设施，也不计划在当前阶段部署 Observer、Egress Witness 或要求公网目的站点安装插件。

---

## 2. 已达成的核心设计共识

### 2.1 最高原则

**每个节点只对自己能够观察到的事实负责；获得服务报酬的节点，应履行与其服务相对应的证据提交义务。**

这条原则决定了证据粒度：

- Client 和 Exit 能观察业务 IP/TCP Flow，可以做 Flow 级记录；
- 中间 Relay 主要观察 dVPN 内部帧和批次，只做 Batch / Link 级举证；
- 不要求中间 Relay 识别明文五元组，也不为此修改数据帧、泄露目的地址；
- Exit 的本机 Socket 或网络栈记录，不等于公网目的端已经收到数据。

### 2.2 中间节点也必须获得报酬

原先主要由 Exit 获得结算、其他节点承担转发和 Receipt 成本的模式，缺少可持续激励。

目标应调整为：Client 支付一条路径的费用，Entry、中间 Relay、Exit 按预先约定的报价或分配规则分别获得报酬。每个节点拥有独立的应付金额和结算状态。

不要求立即确定固定分账比例。费率应考虑节点报价、带宽成本、QoS、出口风险和网络供需。建议按 Epoch 聚合结算，不逐包上链。

结算原则：

- 内部中间节点的可确认转发量，主要依据相邻内部链路的 Manifest / Receipt 对账；
- Exit 没有公网下游 Receipt，必须使用独立的出口计量和服务质量规则，不能伪造公网签收证明；
- 证据不足或存在争议时，优先暂缓相关争议金额，而不是冻结整条路径所有节点的收入；
- 服务报酬、暂缓结算和 Slash 是三种不同概念，不能混为一谈。

### 2.3 证据只保留两个业务层次

**A. Batch / Link Evidence（逐跳批次证据）**

适用 Client、所有中间 Relay 和 Exit 之间的内部链路。沿用现有 Receipt 体系，核对批次、方向、序号、摘要、接收帧数和字节数等。

它回答：某条内部链路上的节点承诺了什么、下游确认接收了什么、该节点是否履行了 Receipt 提交义务？

**B. Flow Evidence（端点业务流证据）**

只由 Client 与 Exit 参与。双方各自记录 FlowID、收发量、TCP 状态、连接结果和时间窗口等，然后由 Auditor 抽样交叉核对。

它回答：Client 和 Exit 对同一业务流的观察是否一致？不一致不自动说明哪一方作恶。

不采用“四角色统一 FlowEvidence”，因为中间 Relay 看不到明文 TCP Flow。

### 2.4 Coverage：应报未报要单独处理

利用 `OpenManifest` 中预先登记的 expected nodes / links，计算每个节点在规定窗口内应提交和实际提交的有效证据比例：

```text
Coverage(node) = ValidEvidence(node) / ExpectedEvidence(node)
```

需要明确：

- 仅在提交期限和宽限期结束后，才将证据计为缺失；
- 重复提交、无效签名不能增加有效 Coverage；
- 每个节点只对自己的证据负责，不能拿其他节点的 Receipt 替代；
- `MISSING_EVIDENCE` 应独立分类，不能和“暂时无法归因”混为一谈；
- Coverage 低首先影响准入、选路、增加抽查或相关金额的结算状态，不直接等同恶意，也不应自动 Slash。

### 2.5 BatchManifest：必要时精简增加，不重复造轮子

Manifest 的价值不是证明 Sender 一定发送了所有数据，也不是让 Sender 少承诺就自动免责。

它的主要价值是：在协议强制的前提下，检测同一发送主体对同一 Session / Link / Direction / Batch / Sequence 作出互相矛盾的有效签名承诺，例如同一批次出现冲突的 PayloadHash。

实现前先检查现有 Receipt 是否已经绑定批次、序号和 PayloadHash，以及是否已有等价的事前承诺。若已有，不要重复增加结构。

若确实缺失，再考虑精简 `BatchCommit`，并要求接收方拒绝无有效承诺的数据、执行序号消费和重放检查。否则 Manifest 只是可忽略的声明。

### 2.6 抽样：两层、双向，不搞路径多数

- Batch Audit：按每条内部 Link 独立抽样；Forward 和 Reverse 分开覆盖。
- Flow Audit：只针对 Client ↔ Exit；Forward 和 Reverse 都纳入。
- 不同层的对象数量不同（Batch 数与 Flow 数），不能共用一个 `index mod count` 抽样索引。
- 双方 Commitment 应先固定，再产生不可预测的公开随机数；复用现有随机抽样实现，先不自研复杂随机信标。
- 抽样率和最小样本数应沿用现有 QoS 配置，先核实实现，再决定是否调整。
- 删除 PathQuorum / “路径多数定罪”。多个 Relay 的报告不能通过投票直接证明某个节点恶意。

### 2.7 Auditor 与 Adjudicator 分工

第一阶段不部署永久在线的复杂裁决委员会。

- **Auditor**：验证签名、Receipt、Commitment、抽样结果、Proof、Coverage，产生结构化报告和证据包。Auditor 是报告提交者，不应成为唯一可信事实来源。
- **Adjudicator**：仅在出现正式争议时启用独立复核。可以先采用授权治理裁决者，未来再考虑随机选任的多成员委员会。
- **Smart Contract**：负责身份/授权验证、争议金额冻结、结算和符合条件的 Slash；不负责理解原始网络包，也不凭多数投票认定网络事实。

每个正式争议应尽量携带可离线复核的 Evidence Package，使第三方能够独立验证签名、承诺、抽样和规则，而不只是相信 Auditor 的结论。

### 2.8 Reputation 与 Slash 分开

服务质量异常与可证明的协议违规必须分开：

- 普通丢包、`NO_RESPONSE`、公网目的站点故障、字节数差异、Client 取消请求：进入服务质量统计、观察或争议流程，不直接 Slash；
- 长期失败率偏高或 Coverage 偏低：影响 WATCH / RESTRICTED、选路权重和后续准入；
- 伪造签名、同一主体签署互相矛盾的有效承诺、重复消费序号/结算凭证、违反明确且可验证的揭示义务：才可能进入正式 Slash。

Slash 之前先实现 `SlashPreview` 和争议期，不要一开始就接自动罚没。

---

## 3. 明确不做或暂缓的设计

当前阶段不做：

1. Observer、Egress Witness、公网 Witness；
2. 要求目的站点提供签名回执或安装插件；
3. 每个数据包上链；
4. 中间 Relay 参与 TCP Flow 级审计；
5. PathQuorum / 路径多数定罪；
6. 每个 Session 都启动裁决委员会；
7. 复杂 Reputation 权重引擎；
8. 普通 `NO_RESPONSE` 或单次丢包自动 Slash；
9. 在未确认现有能力前，重新实现 Receipt、Commitment、Merkle、Wilson 或 QoS。

---

## 4. 当前建议的开发优先级

### P0：先盘点仓库，不立即大规模改代码

检查并输出能力矩阵：

| 能力 | 核实内容 |
|---|---|
| 多链路 Receipt | 生成、验证、Countersign、方向和结算关联是否完整 |
| OpenManifest | expected nodes / links 是否覆盖每条预期链路和方向 |
| Coverage | 是否已有 expected / valid 计数；缺失证据是否被单独分类 |
| Batch 事前承诺 | Receipt 是否绑定 Manifest Hash / PayloadHash / Sequence |
| Flow Tracker | Client 与 Exit 是否分别记录；双方字段是否可关联 |
| Sampling | 是否只采 Forward；Batch 与 Flow 是否分层抽样 |
| Random Seed | Commitment 固定后是否才生成；是否可复算 |
| Evidence Package | JSONL 或其他材料能否让第三方离线复核 |
| Reputation / QoS | Wilson、WATCH、RESTRICTED、Admission 是否已经存在 |
| Settlement | 是否只付 Exit；是否支持每个路径节点独立应付金额 |
| Identity / Stake | 节点公钥是否绑定注册身份、Session 和质押主体 |

所有结论标记为 `[已实现]`、`[部分实现]`、`[未实现]`，并附文件路径、函数或测试依据。

### P1：多节点付款 + Coverage

- 先提出最小的多节点结算数据模型；
- 使用现有路径 Manifest 确定参与节点；
- 为每个节点计算独立应付金额和证据 Coverage；
- 明确提交截止时间、宽限期、无争议金额与争议金额的处理；
- 不先引入复杂微支付或逐包链上结算。

### P2：补齐 Batch 证据和双向抽样

- 优先复用现有 Receipt；
- 只有在确实缺少事前承诺时，才增加精简 BatchCommit；
- 核实 Forward / Reverse 是否都参与 Batch Audit；
- Flow Audit 只在 Client 与 Exit 之间进行；
- 统一字节统计口径，明确有效载荷、WireBytes、重传和重复帧的处理方式。

### P3：离线复核、争议与惩戒预览

- 形成最小 Evidence Package；
- 增加 AuditCase 和裁决结果结构；
- 先实现 SlashPreview，不立即自动罚没；
- 只有证据规则、身份锚定和争议流程经过测试后，再讨论自动 Slash。

---

## 5. 尚未确定、需要后续讨论的问题

1. **中间节点的计费口径**：按有效载荷字节、WireBytes、成功对账 Batch、在线时长，还是“基础在线报酬 + 可核对转发量报酬”？需要结合现有结算模型选择最简单且不易被重复计费的方式。
2. **多节点分账规则**：由节点报价、固定路径比例还是市场竞价决定？暂不预设固定百分比。
3. **Exit 付款口径**：由于没有公网 Receipt，哪些本机出口事件可作为计费依据，哪些只能作为 QoS 观察指标？必须明确区分。
4. **Coverage 的经济后果**：低 Coverage 是降低未来准入、暂缓相关部分结算，还是两者结合？不能把证据缺失自动等同未提供服务。
5. **FlowID 与密钥管理**：Client 和 Exit 如何获得相同审计标识、如何轮换密钥、如何避免跨 Session / Epoch 关联泄露？
6. **随机数来源**：先复用现有安全随机源还是接入公开随机信标？需要检查当前实现，避免为抽样引入不必要的新依赖。
7. **裁决治理**：谁授权 Adjudicator、如何回避利益冲突、裁决费用从哪里支付、如何申诉？
8. **Client 的不当报告约束**：应通过双方 Commitment、抽样揭示履约率和可验证的矛盾证据约束 Client；不能仅凭 Exit 自述就认定 Client 诬告。

---

## 6. 给接手 Agent 的工作要求

请严格按以下顺序工作：

1. 先阅读仓库 `AGENTS.md`、现有设计文档和相关测试。
2. 核实上述能力矩阵；不要把设计提案写成已实现功能。
3. 给出当前架构图和真实数据流，指出每种 Receipt / Commitment 在哪一端生成、由谁验证、如何进入结算。
4. 提出最小改造清单，标出涉及文件、接口兼容性、迁移风险和测试方案。
5. 优先回答多节点付款和 Coverage 如何复用现有架构。
6. 未经明确授权，不要大规模重构业务逻辑或一次性实现裁决委员会、自动 Slash 等后期功能。
7. 每个建议都说明它解决什么问题、依赖什么现有能力、不能证明什么。

最终交付应包括：

- 一份现状盘点表；
- 一张真实证据流和结算流图；
- 一份 P0 / P1 最小改造计划；
- 关键测试用例，特别是缺失 Receipt、重复批次、冲突签名、Reverse 流量和争议金额隔离。

---

## 7. 一句话交接

**不要把 dVPN 做成庞大的逐包司法系统。先让路径中每个节点获得合理报酬并承担对应举证义务；内部 Relay 用 Batch / Receipt，Client 与 Exit 用 Flow；以 Coverage、双向抽样和长期 QoS 发现异常；只有可离线复核的明确协议违规才进入 Slash。优先复用现有实现，先盘点，再做最小改造。**
