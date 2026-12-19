# 隐私架构与 DHT / 计量解耦提案

**状态：PROPOSED（设计提案，尚未批准实施）**  
**创建日期：2026-12-16**  
**适用范围：** dVPN 控制面、DHT、路径分配、会话数据面、计量凭证与证据审计。  
**文档目的：** 固化当前隐私风险判断和目标架构，供后续威胁建模、协议设计与分阶段实现使用。本文不代表相关能力已经实现，也不授权直接修改既有协议、签名域、MAC context、wire schema 或结算状态。

> 本文优先区分三类陈述：  
> - **[CURRENT]**：本轮源码审查确认的当前实现事实。  
> - **[PROPOSED]**：目标设计建议，尚未实现。  
> - **[OPEN]**：必须进一步审查、实验或由项目负责人决定的问题。  
>
> 当前工作区已有大量未提交修改。本提案只新增文档，不应覆盖、清理或格式化其他文件。

---

## 1. 设计结论

### 1.1 核心判断

当前隐私问题不应简单概括为“DHT 不安全”。更准确地说：

1. **公开目录承担了过多职责。** DHT 不仅用于节点发现和提交检索，还承载了可还原 Client 与 Relay 路径关系的 Matrix，以及 Receipt 公钥和 Relay 元数据映射。
2. **路径分配结果和计量证据没有充分解耦。** 计量需要验证相邻链路的服务事实，但原则上不需要让所有 DHT 节点、所有 Relay 或公众长期获得 Client 的完整端到端路径。
3. **当前数据面是端到端加密载荷 + 逐跳认证，不是真正的 Onion Routing。** 中继不能解密端到端载荷，但可以观察并关联一部分跨跳元数据。
4. **公开公钥不等于现实身份，但稳定或可关联的伪名仍然会泄露关系。** 应减少跨 epoch、跨路径、跨计量记录复用同一标识的情况。
5. **计量不应以公开完整路径为前提。** 主要计量对象应继续是相邻 Link 上双方可验证的服务记录；端到端公网交付不应被宣称为可由现有 Receipt 密码学证明。

### 1.2 目标架构

**[PROPOSED]** 将系统职责拆分为四个边界：

- **公开节点目录（Public Relay Directory）：** 发布 Relay 的必要公开属性、能力、有效期和签名，不发布 Client→Relay 完整路径映射。
- **客户端路径选择（Client-side Path Selection）：** 客户端从合格 Relay 集合中选择路径；完整路径只在建立会话所需的最小范围内披露。
- **逐跳会话与数据转发（Hop-by-hop Data Plane）：** 每个 Relay 只掌握转发所需的相邻关系；逐跳密钥、路由信息和数据封装按协议版本设计，避免中继获得完整路径。
- **独立计量与问责（Accounting & Accountability）：** 相邻 Link 双方生成可验证凭证；公开结算只暴露必要汇总，原始证据和跨跳关联材料按权限、期限和争议需要披露。

目标关系：

```text
                 Public Relay Directory
                 (Relay metadata only)
                           |
                           v
Client -- local path selection -- encrypted setup
  |
  +---- Link Receipt A: Client <-> Entry
  |
  +---- Link Receipt B: Entry  <-> Middle
  |
  +---- Link Receipt C: Middle <-> Exit
                           |
                           v
             restricted evidence / auditor
                           |
                           v
                 aggregate settlement
```

该图表示职责边界，不表示当前代码已经支持任意多跳、任意多路径或匿名凭证。

---

## 2. 当前实现事实与风险边界

### 2.1 DHT 当前到底保存什么

**[CURRENT] Matrix：**

- `internal/setup/setup.go` 的 `publicRow` 序列化 `ClientPub`、`EntryPub`、`MiddlePub`、`ExitPub` 四个 X25519 公钥。
- `Matrix.MarshalJSON` 将每行四个公钥写入公开 Matrix；源码注释说明这些是 temporary X25519 public keys，行索引不会发布。
- Matrix 同时可以包含 `receipt_pubs`，即 X25519 公钥到 Ed25519 Receipt 公钥的映射；源码明确称这是有意公开的元数据和 linkability leak。
- `cmd/matrixlab/publish_scheme_c.go` 将序列化后的 Matrix 以固定 key `matrix` 写入 DHT。
- 因而，获得 Matrix 的观察者可以看到每个伪名 Client 公钥对应的 Entry、Middle、Exit 公钥。它不自动等于现实身份泄露，但会暴露该公钥对应的完整路径分配关系。

**[CURRENT] 其他 DHT 记录：**

- `subc:<random-token>` / `subr:<random-token>`：Scheme C 的加密提交，通过随机 token 检索。
- `rcpt:<hex(X25519 pub)>`：将 X25519 公钥映射到 Receipt Ed25519 公钥。
- `meta:<hex(X25519 pub)>`：将 Relay X25519 公钥映射到明文 Relay 元数据，例如 AS、Stake、Tier、OperatorID 等。
- `lookupRelayMeta` 的源码注释明确指出 Relay 元数据是 self-asserted：将记录中的 pub 与解密出的 pub 对上，只能证明“该记录声称属于这个公钥”，不能证明 AS、Stake 或容量陈述真实；当前没有 chain registry 集成来证明这些字段。

**隐私影响：**

- `matrix` 暴露完整的伪名路径映射，是当前控制面最直接的路径隐私泄露点。
- `rcpt` 提供不同公钥体系之间的关联边。
- `meta` 将 Relay 公钥与运营属性、网络属性和信誉相关字段关联。
- 若未来这些标识跨 epoch 复用，或与 IP、登录、注册、Collector 上传时间等信息结合，关联能力会进一步增强。当前不能未经验证就假设每个 ClientPub 都是长期稳定身份；源码将其描述为 temporary key，必须把实际密钥轮换周期作为单独核验项。

### 2.2 DHT 的存储、认证与 TTL 语义

**[CURRENT]** 当前 `internal/dhtnet/dhtnet.go` 的节点使用进程内 map 保存 key/value：

- `store map[string][]byte` 是内存存储；当前实现没有把 DHT map 写入磁盘的逻辑。
- 节点进程运行期间，记录没有看到基于时间的过期清理机制。
- 消息中的 `TTL` 用于限制 Put 的递归复制深度（转发时减一），**不是记录保留时长或过期时间**。
- Put handler 接受收到的 key/value 并写入 map；DHT 层没有验证记录所有者签名、写入权限或 key ownership。
- Get 返回找到的 value；DHT 层不验证记录签名或新鲜度。
- DHT RPC 使用 UDP JSON 消息；当前这层没有看到传输加密或请求身份认证。

因此需要准确表述：

- 当前 DHT **不是磁盘持久化数据库**，不能说现有进程重启后必然保留全部历史记录。
- 但它在节点进程生命周期内没有明确的记录过期/GC；复制到多个节点后，记录可能在多个运行实例中同时存在。
- 若未来接入磁盘、日志、备份、长期运行节点或第三方 DHT，历史积累风险会明显增加。
- 即使没有长期磁盘存储，运行中的 DHT 节点、网络观察者和有读取权限的参与者仍可查看当前记录。

### 2.3 DHT 完整性与真实性

需要区分三种性质：

- **可读性/机密性：** 谁能看到 key/value。
- **完整性：** value 是否被第三方替换或篡改。
- **真实性/授权：** 发布者是否有权发布该记录，记录内容是否可信。

当前 DHT 层没有记录级签名验证或写入者授权。特别是 Relay metadata 已明确标注为 self-asserted。上层对某些内容存在额外校验或 Shuffle proof 验证，但这不等于 DHT 本身具备通用的记录真实性保证。

**[OPEN]** 后续必须逐条核验 Matrix consumer 的 proof/hash 验证路径，确认从 DHT 取出的 Matrix 是否总会与对应 publication proof 绑定验证。不能仅凭 DHT 的无认证实现就断言任意投毒记录一定会被所有客户端接受。

### 2.4 当前数据面不是 Onion

**[CURRENT]** 当前主路径是 Client 与 Exit 之间的 Session AEAD，叠加相邻 Link 的 HMAC：

- Client 对内层数据进行 Session 加密，Exit 解密。
- Entry/Middle 验证入站 Link MAC，再对同一个 opaque inner cell 使用下一条 Link 的密钥重新计算 MAC 并转发。
- 当前 relay 转发路径保留 `af.Inner`，重新分配下一 Link 的 outer sequence；`af.Tag` 被沿路径继续使用。
- 因此中继通常不能解密端到端 payload，但可观察 frame type、tag、inner length、outer sequence、帧大小、时间和相邻 peer。
- outer sequence 在不同 Link 上重新分配；不能把它当成跨跳全局序号。
- 固定帧长度或 Padding 可以降低长度侧信道，但当前认证帧仍包含明文 inner length；流量时间、方向和突发模式也不会因此消失。

这属于“端到端加密载荷 + 逐跳认证/计量”，不能称为 Sphinx 或完整 Onion Routing。真正的 Onion 设计必须同时定义逐层加密路由字段、反向转发、密钥建立、重放防护、填充、失败处理和协议版本。

### 2.5 Session 密钥前向安全性

**[CURRENT / OPEN]** 当前 Session key 派生路径使用 Client 私钥与 Exit 公钥（或 Exit 私钥与 Client 公钥）执行 X25519，再把 Session ID、Epoch 和双方 nonce 输入 KDF。新鲜 nonce 有助于区分 Session，但**仅有新鲜 nonce 不等于 Forward Secrecy**。

如果参与者私钥长期复用并在未来泄露，历史会话是否可恢复取决于攻击者是否保存了足够的握手材料，以及私钥是否确实跨会话复用。当前应把“具备 PFS”视为未实现/未证明，直到加入独立的临时 ECDH 或等价机制并完成密钥生命周期审计。

### 2.6 当前计量系统不等于路径隐私系统

**[CURRENT]**

- 当前计量已包含 Grant、Quota、双签 BatchReceipt、Manifest、Evidence、Coverage、NodeReport、Settlement 等机制。
- 双签 Receipt 的主要信任边界是相邻链路双方确认；Half Receipt 是单边辅助证据，不能直接增加 Verified 或计费。
- Exit TUN 完整写入成功只证明本机 TUN 写入成功，不证明公网目的地收到数据。
- 当前 LinkID、Direction、Manifest、NodeReport 等仍有旧 3-hop / path-local 语义；Stage 4B、Stage 5 尚未完成。

**结论：** 计量可以需要会话、链路、双方身份和授权范围，但不代表必须公开 Client 的完整端到端路径。当前计量证据中存在跨 Link 可关联字段，应在隐私设计中单独处理。

---

## 3. 威胁模型

设计前必须明确攻击者能力，不能用“匿名”一词笼统承诺安全。

| 对手 | 可观察/控制能力 | 主要风险 | 目标缓解 |
|---|---|---|---|
| DHT 节点或 DHT 观察者 | 读取 key/value、记录写入来源与时间；当前 DHT 层可被未授权 Put | 读取 Matrix、关联 ReceiptPub/Relay metadata、替换记录 | 最小化公开数据、签名记录、有效期、认证写入、客户端验证 |
| 被动网络观察者 | 观察 IP/UDP/TLS 流量大小、时间、方向 | 流量分析、入口与出口关联 | 多层路由、Padding、批处理/时序混淆（有性能代价） |
| 恶意 Entry | 知道 Client 的网络连接和下一跳 | 关联客户端网络身份与流量模式 | Entry 不获得完整路径；限制稳定标识和跨跳可关联字段 |
| 恶意 Middle | 知道相邻两端和经过的流量 | 结合时间/tag/大小做关联 | 每跳独立标识、合适的 Onion 封装、减少可预测元数据 |
| 恶意 Exit | 知道上一跳和目的网络连接 | 将出口目的流量与用户活动关联 | Exit 只知道上一跳；不把 Client 身份或完整路径交给 Exit |
| 多个 Relay 合谋 | 汇总各自看到的 peer、时间和流量 | 重建端到端路径或关联会话 | 限制单点信息、轮换伪名、流量混淆；承认合谋/全局观察者仍有风险 |
| 计量/审计服务 | 读取上传的 Receipt、Manifest、Grant、Claim | 通过共同 Session/Flow/Client 标识重建路径 | 最小化字段、逐 Link 伪名、受控关联、限期保存 |
| 未来数据库/备份运营者 | 读取历史快照、日志和备份 | 跨 epoch 长期画像 | 数据分类、TTL/删除策略、密钥分离、最小留存 |

### 3.1 不承诺的安全性质

即使完成目标设计，也不能自动承诺：

- 抵抗全球被动观察者的时序/流量分析；
- 恶意 Relay 与用户终端合谋时仍保持匿名；
- 所有网络元数据都不可关联；
- 通过计量 Receipt 证明公网目的应用收到数据；
- 通过单纯的 Onion 加密消除流量大小和时间侧信道；
- 通过 DHT 记录签名证明 Relay 自报的 Stake、AS 或容量是真实的。

---

## 4. 目标数据分类与存储策略

**[PROPOSED]** 每类数据必须明确用途、可见对象、标识粒度、保留期限和删除责任。

| 数据类别 | 示例 | 默认可见范围 | 目标保留策略 |
|---|---|---|---|
| Relay 公共目录 | Relay 公钥/地址、能力、在线状态、AS 声明、价格、有效期 | 公开 | 仅保留当前有效版本；旧版本短期缓存或只留不可逆审计摘要 |
| Client 身份/注册材料 | Client 长期身份、公钥绑定 | 注册/授权服务及 Client | 不进入公开 DHT；尽量与数据面临时密钥分离 |
| 路径分配 | Client、Entry、Middle、Exit 对应关系 | Client 与建立路径所需的最小参与方 | 不公开长期保存；会话结束后按故障恢复窗口过期 |
| 会话密钥材料 | 临时 ECDH 公钥、nonce、会话状态 | 会话双方；中继只拿逐跳密钥 | 私钥不进入日志；临时秘密在会话结束后销毁 |
| Link Receipt | 相邻两端、Link、Direction、范围、签名、计量值 | 双方、授权审计方 | 按争议/结算周期保存；避免公开原始全量凭证 |
| Manifest / Evidence | 预期参与方、证据索引、Receipt 引用 | Client、相关 Relay、授权 Auditor | 受控存储；设置期限、访问日志和选择性披露 |
| 结算结果 | 节点认可量、金额、状态、审计摘要 | 公开汇总或许可账本 | 可长期保留汇总，不默认公开底层路径材料 |
| 安全日志 | 失败原因、时间、连接信息 | 运维/安全审计 | 脱敏、短期滚动；禁止记录私钥和完整敏感映射 |

### 4.1 保留期限不是 DHT 的复制 TTL

DHT 记录的**复制跳数**与业务数据的**保留期限**必须是不同字段、不同逻辑：

- `replication_hops`：控制复制范围。
- `not_before` / `expires_at`：记录有效期。
- `version` / `sequence`：防止旧记录覆盖新记录。
- GC/过期处理：每个节点独立执行，并定义副本过期语义。

过期不等于历史副本已从日志、备份或恶意节点中物理删除。协议文档必须准确描述这一限制。

---

## 5. 目标控制面：DHT 只做目录与短期引导

### 5.1 公开 Relay Directory

**[PROPOSED]** DHT 保留，但职责收窄为：

- 发布 Relay 的必要公开信息；
- 查询 Relay 的能力、在线状态和公开策略；
- 分发带签名、带版本、带有效期的目录记录；
- 提供短期引导信息，而不是保存 Client 的完整路径分配。

目录记录建议包含：

- 记录版本与协议版本；
- Relay 临时/轮换公钥或可验证身份键；
- 必要的网络可达信息；
- 能力、价格、容量、在线状态等声明；
- `issued_at`、`expires_at`、单调版本号；
- 发布者签名；
- 如有链上/治理注册，附带可验证的注册引用。

Relay 的 AS、Stake、Tier、OperatorID 等仍需区分“自述”与“外部可验证事实”。签名只能证明谁发布了声明，不能证明声明内容真实。

### 5.2 DHT 记录认证与防投毒

**[PROPOSED]** 对每种记录定义独立 schema 和签名域：

1. 写入者对 canonical record 签名。
2. 记录绑定 namespace、key、version、有效期和内容 hash，避免跨用途重放。
3. 客户端验证签名、有效期、版本、namespace 和字段约束。
4. 对 Relay 元数据，验证发布者是否拥有对应 Relay 身份/注册权限；不能只检查 JSON 中的 pub 与 key 一致。
5. 对同一 key 的冲突版本定义拒绝/选择规则，避免“最后写入者获胜”。
6. DHT Put 权限与 Get 可读性分开设计；公开目录可以公开读，但不应允许任意节点覆盖别人的记录。

### 5.3 Matrix 的处置

**[PROPOSED]** 不再把完整 per-client Matrix 作为固定 key `matrix` 发布到公开 DHT。

建议演进方向：

- 公开 Relay 候选集合及其可验证属性；
- Client 在本地选择 Entry/Middle/Exit；
- 完整路径映射只存在于 Client 的本地会话状态，以及每个 Relay 为转发所必需的相邻关系；
- 若需要共享随机性、候选资格或防女巫约束，继续使用 DKG / Neff Shuffle 产生经过验证的匿名候选集合，但不要把最终的 Client→完整路径映射公开发布；
- 如兼容旧客户端，旧 Matrix 仅作为显式 legacy 模式，设置版本、有效期和迁移截止；不要悄悄改变旧格式语义。

**重要取舍：** Neff Shuffle 可以隐藏输入顺序或提交者与输出项之间的对应关系，但如果随后把每个 Client 与完整 Relay 路径放在同一公开 Matrix 行中，最终公开结果仍然泄露路径映射。Shuffle 的密码学正确性不能替代最终发布数据的隐私设计。

### 5.4 选择保留 DKG + Neff Shuffle，还是改成本地选路

建议不是二选一：

- **保留 DKG + Neff Shuffle 的候选集/资格用途**：用于多方协作解密、打乱提交顺序、验证候选集合没有被发布者任意重排或删改。
- **移除“公开完整路径分配表”的职责**：Shuffle 后发布合格 Relay 集合或匿名候选目录，而不是 Client 对应的完整路径行。
- **由 Client 本地完成路径选择**：选择结果不写入公共目录。
- **必要的节点容量与复用限制**：在本地选择算法或受约束的匿名分配协议中执行，并以可验证的汇总证明/审计证据检查，而不是公开每个 Client 的完整路线。

如果未来发现本地选路无法满足负载均衡、反女巫、AS 多样性或节点复用上限，再考虑隐私保护的分配协议；不要为了方便继续公开完整矩阵。

---

## 6. 目标数据面：从端到端 AEAD 逐步演进到 Onion

### 6.1 第一阶段：先减少可关联元数据

在真正实现 Onion 之前，优先审查并减少：

- 跨所有 Link 复用的 Tag；
- 可跨 epoch 复用的 Client/Session 标识；
- 明文 inner length、frame type、方向和固定格式中的可预测字段；
- Relay 日志中的完整 ClientPub、路径、远端地址组合；
- SessionInit 中被中继直接观察到的稳定 Client 公钥。

每个字段都应回答：中继是否必须看到？是否必须跨跳一致？是否可以换成每跳独立值？是否可以放入端到端加密区？

### 6.2 第二阶段：真正的逐跳 Onion / Sphinx-lite 设计

**[PROPOSED]** 目标不是简单地给每一跳再套一层 AES-GCM，而是定义完整的封装协议：

- Client 为路径每一跳构造独立的加密层；
- 每个 Relay 只能解开自己的路由层，得到下一跳地址/下一层密文；
- Relay 不知道完整路径，也不能解开其他跳的路由层；
- 载荷内容仍由端到端密钥保护，或使用经过严格设计的分层 payload 加密；
- 正向和反向路径分别定义密钥、封装、回包映射和失败处理；
- 每跳具有独立 nonce、重放窗口和认证上下文；
- 定义固定/分桶 Padding、最大帧长度、分片和重组规则；
- 定义协议版本、密钥轮换、路径重建和节点掉线行为。

必须明确：Onion 限制单个 Relay 看到完整路径，但不能自动抵抗全局时序分析、入口出口合谋或流量大小关联。

### 6.3 临时密钥与 PFS

**[PROPOSED]**

- Client 与 Exit 的端到端会话密钥应使用临时 ECDH（或经过审查的等价方案）建立。
- 每条相邻 Link 也应有明确的密钥生命周期，不能把“使用 X25519”本身当成 PFS 证明。
- 长期身份密钥只用于认证临时公钥，不直接承担所有历史 Session 的密钥派生。
- 握手 transcript 必须绑定双方身份/角色、协议版本、Session、Epoch、方向和临时公钥，防止降级与中间人攻击。
- 会话完成后销毁临时私钥；日志只保留必要的公开 transcript 和审计摘要。

### 6.4 Padding 与流量分析

**[PROPOSED]** Padding 分层处理：

1. **长度分桶：** 将不同 payload 填充到少量固定桶，避免只做零填充却仍暴露精确长度。
2. **控制帧统一：** SessionInit、Ack、Keepalive、Data 等控制类型尽量避免明显长度差异。
3. **方向与时序：** 评估批处理、cover traffic 或发送节奏整形；这些机制有显著带宽、延迟和电量代价，应作为独立实验，不默认开启。
4. **元数据审查：** 即使 Padding 隐藏长度，type、tag、sequence、IP/UDP/TLS 外层信息仍可能泄露关联。

不能把固定 1200-byte frame 等同于流量不可分析。

---

## 7. 目标计量架构：相邻 Link 计量，不公开完整路径

### 7.1 计量需要证明什么

**[PROPOSED]** 计量的基本对象是相邻链路双方确认的服务事实：

```text
Client <-> Entry
Entry  <-> Middle
Middle <-> Exit
```

每条 Link 独立形成双签 Receipt，证明该 Link 上约定范围内的帧/字节被双方确认。计量系统不应声称这证明了最终公网目的地收到数据。

### 7.2 计量不必公开什么

原则上，单条 Link Receipt 不需要向所有参与者公开：

- Client 的长期身份；
- 完整 Entry→Middle→Exit 路径；
- 其他 Link 的 Receipt 内容；
- 与当前结算无关的 URL、目的 IP、payload 或应用层内容。

结算只需要验证当前 Link 的授权、双方签名、方向、范围、额度、价格和有效期。当前 Grant/Claim/NodeReport/Settlement 的身份与 scope 检查应保留，隐私演进不能弱化这些校验。

### 7.3 逐 Link 伪名与防关联

**[PROPOSED]** 为每个 Link / Epoch 使用独立的伪名标识：

- 不直接把同一个 ClientPub、SessionID、FlowID、Tag 写入所有 Link 的公开证据；
- 每条 Link 使用独立随机 LinkSessionID / LinkFlowID；
- Receipt 的双方身份使用该 Link 范围内可验证的临时公钥或凭证；
- 授权与结算通过受限引用绑定，不把可全局关联的根身份写入公开 DHT；
- 如需跨 Link 争议审计，使用单独的受控关联材料，而不是让每条公开 Receipt 天生可拼接。

伪名必须能防止无授权者跨 Link 关联，同时保留审计方在有合法理由时验证凭证的能力。简单地把字段改成随机字符串不够：如果签名域、GrantRef、时间戳、BatchID 或 PayloadHash 仍可稳定关联，匿名性仍然可能失败。

### 7.4 证据存储与结算公开面分离

**[PROPOSED]**

- 原始 Receipt、Manifest、Half Receipt、Coverage provenance 和审计材料放在受控 Evidence Store，而不是公开 DHT。
- 公开账本/结算面只保留必要的聚合结果、状态和不可篡改摘要。
- Auditor 按需获得单个 Link 的证据；跨 Link 关联需要额外授权或争议流程。
- 对证据设置保留期限、访问日志、导出审计和删除策略。
- 任何选择性披露都必须保留可验证的签名链、Merkle inclusion proof 或等价完整性证明。

Coverage、EvidenceAudit、NodeReport、Settlement 的信任边界继续分开；不能让隐私改造绕过 Stage 4A/4A-R 的 fail-closed 证据校验。

### 7.5 盲签匿名凭证与概率微支付

**[PROPOSED / FUTURE RESEARCH]** 盲签凭证、可刷新匿名凭证、概率微支付可能进一步降低“身份—服务—付款”之间的关联，但不应作为当前第一步：

- 需要防双花、额度控制、撤销、过期、争议处理和匿名性撤销/审计边界；
- 需要明确谁签发、谁验证、谁承担双花风险；
- 与当前 Grant、Quota Ledger、Receipt、NodeReport、Settlement 的接口尚未设计；
- 不应为了引入盲签而削弱现有双签 Receipt 和额度上限校验。

第一阶段先实现“公开目录与计量证据分离、减少跨 Link 稳定标识、控制证据访问和留存”；盲签凭证作为独立研究分支。

---

## 8. 记录生命周期与删除策略

**[PROPOSED]** 为每类数据定义创建、使用、过期、删除和争议冻结流程。

| 数据 | 建议生命周期 |
|---|---|
| Relay Directory Record | 定期续签；过期后不再被新 Session 使用；保留短期旧版本用于防重放/审计 |
| 路径分配/会话路由状态 | Session 建立时生成；只在路径参与者中分发；Session 结束后按恢复窗口销毁 |
| 临时 ECDH 私钥 | 握手后保留到密钥派生完成；Session 结束即销毁 |
| Link Receipt | 结算与争议窗口内保存；窗口结束后按策略删除原始材料或转为最小化摘要 |
| Evidence Package | 仅授权审计方访问；设置明确的 retention deadline；争议期间可 legal hold |
| 公共 Settlement Summary | 可长期保存，但不附带可重建完整路径的原始标识映射 |
| 运维日志 | 滚动删除；默认不写完整路径、payload、长期身份与临时密钥 |

删除策略要区分：

- 从活动 DHT 副本删除；
- 从本地证据库删除；
- 从日志/备份中删除；
- 加密擦除（销毁唯一解密密钥）；
- 仅停止继续公开，不代表历史副本已被追回。

---

## 9. 分阶段演进路线

以下阶段是建议顺序，不是已批准的实施任务。每阶段先调查、出方案、审查兼容，再决定是否实现。

### Phase 0：冻结事实与威胁模型

目标：

- 完成 Matrix 生产、发布、读取、验证的端到端调用链审查；
- 查明 Client/Relay X25519 与 Receipt Ed25519 密钥的真实轮换周期；
- 查明 DHT 节点部署范围、运行时长、日志、备份和未来持久化计划；
- 审查 Collector、Evidence Store、chaind 中所有可跨 Link 关联字段；
- 对 Entry/Middle/Exit、DHT observer、Auditor、合谋者分别写出可见字段矩阵。

完成标准：

- 每个隐私结论都有源码位置或明确标注 OPEN；
- 不把 pseudonym 等同现实身份；
- 不把内存 DHT 说成磁盘永久存储；
- 不把现有逐跳 HMAC 说成 Onion。

### Phase 1：收缩 DHT 职责与记录保护

目标：

- 停止把新的完整 per-client Matrix 写入公共 DHT；
- 设计只包含 Relay 候选和公开属性的目录 schema；
- 为 DHT record 加入签名、版本、有效期、namespace binding 和 anti-replay；
- 为 DHT 实现真正的 expiry/GC，明确副本传播与删除语义；
- 将 `rcpt:<pub>` 等跨密钥映射从公共目录迁移到受控发布/按需解析；
- Relay metadata 与可验证注册/治理记录建立可信绑定，或明确标注为自述。

兼容要求：

- 旧 `matrix` key 与旧客户端行为必须显式版本化；
- 不覆盖或静默重解释旧 Matrix；
- 迁移期间明确 legacy 模式的隐私风险和关闭时间；
- DHT record schema 改动必须有签名域和测试向量。

### Phase 2：客户端本地选路与路径信息最小披露

目标：

- 从公开 Relay 候选池中由 Client 本地选路；
- 继续利用 DKG/Shuffle 保障候选集处理过程的可验证性，但不公开最终完整 Client 路径行；
- 仅向每个 Relay 提供其转发所需的相邻下一跳/上一跳信息；
- 定义路径建立失败、节点退出、重建和容量限制的协议。

完成标准：

- 任一单个 Relay 的协议状态不包含完整路径；
- 公共 DHT 不能仅凭目录数据重建 Client→完整路径；
- AS 多样性、Relay reuse cap、Stake/Tier 过滤仍可验证；
- 多路径 runtime 只有在真实实现和测试后才能宣称支持。

### Phase 3：逐 Link 计量隐私化

目标：

- 保持双签 Receipt 作为当前 Verified 的主要证据；
- 为不同 Link/Epoch 引入不可直接关联的伪名；
- 将原始证据移出公开 DHT，限制 Auditor 访问；
- 将结算摘要与原始路径/Receipt 映射分离；
- 设计争议时的受控跨 Link 关联披露。

完成标准：

- 无授权的 DHT observer 不能通过稳定标识直接拼接完整路径；
- 单 Link 结算仍可独立验证；
- 不改变 Stage 4A/4A-R 已冻结的签名域和证据语义，除非新版本方案获批；
- 单签 Half Receipt 不进入 Verified；
- 不把 Exit 本地 TUN Write 说成公网交付证明。

### Phase 4：PFS 与真正 Onion 数据面

目标：

- 临时 ECDH 与身份认证分离；
- 明确逐跳 Onion 路由层、反向路径、nonce/replay、padding、分片、版本和错误处理；
- 隐藏不必要的跨跳 Tag、SessionID 和 inner length；
- 每跳只掌握必要路由信息。

完成标准：

- 恶意单个 Entry/Middle/Exit 不能直接读取完整路径；
- 历史会话在长期身份密钥泄露后仍满足设计的 PFS 目标；
- 对重放、篡改、降级、路径错配、重建、丢包和恶意节点有负例测试；
- 通过合成流量实验评估时序/大小关联；不宣称抵抗全球被动观察者。

### Phase 5：高级匿名计量（可选研究）

研究：

- 盲签匿名额度凭证；
- 可验证但不可关联的支付票据；
- 概率微支付；
- 选择性披露与匿名审计；
- 防双花、撤销和争议裁决。

该阶段不应阻塞前四阶段的基本数据最小化，也不应未经批准替换当前计量模型。

---

## 10. 必须保留的工程约束

1. 不要把当前系统称为生产级匿名网络。
2. 不要把 DKG、Neff Shuffle 或固定 Padding 单独当作端到端匿名性保证。
3. 不要把逐跳 HMAC 当作 Onion。
4. 不要把 nonce freshness 当作 PFS。
5. 不要把公开公钥直接等同现实身份；应描述为可关联伪名。
6. 不要把 DHT 的复制 TTL 当作数据过期时间。
7. 不要把 DHT 无记录认证直接推断成所有恶意记录必然被客户端接受；必须核验 consumer 验证链。
8. 不要把计量 Receipt 说成公网目的地交付证明。
9. 不要让计量/审计为了方便而默认获得完整 Client 路径。
10. 不要让匿名化改造削弱 Grant cap、expiry、ClientBinding、Link/Direction scope、双签 Receipt 和 Stage 4A-R provenance 校验。
11. 不要未经批准更改旧 Receipt、Manifest、Grant、Claim、NodeReport、Settlement、MAC/HKDF context、wire schema 或 StateVersion。
12. 不要把提案中的本地选路、Onion、PFS、不可关联 Receipt、DHT GC 写成已实现能力。

---

## 11. 下一轮代码审查清单

在修改代码前，必须先完成以下只读审查：

- [ ] `matrix`：publish → DHT Put → loadMatrix/Get → Unmarshal → proof/hash verification → runtime row selection 的完整链路。
- [ ] `subc:` / `subr:`：随机 token 的生成、保存、读取、复用和泄露面。
- [ ] `rcpt:`：ReceiptPub 查询发生在哪些进程、是否必须公开、是否可按需分发。
- [ ] `meta:`：Relay metadata 的来源、签名/注册信任、客户端验证规则。
- [ ] DHT：节点部署、peer discovery、复制、过期、GC、日志、备份、写入者认证和读取权限。
- [ ] Key lifecycle：Client/Relay X25519 私钥、Receipt Ed25519 私钥、临时 Link key、Session nonce 的创建/轮换/销毁。
- [ ] SessionInit：中继可见字段、是否含稳定 Client 标识、是否能改成每会话临时认证键。
- [ ] Frame：Tag、Type、inner length、outer seq、padding、总帧大小、时间/方向侧信道。
- [ ] Evidence：Receipt、GrantRef、Session、Flow、LinkID、Direction、Manifest、Coverage provenance 中的跨 Link 关联字段。
- [ ] Collector / chaind：哪些数据公开、哪些只在本地、哪些可能长期落盘。
- [ ] Threat model：单个恶意节点、两个节点合谋、DHT observer、全局被动观察者分别能关联到什么程度。

审查报告应按“源码事实 / 风险解释 / 建议改动 / 兼容影响 / 尚未证明”五栏输出。

---

## 12. 需要单独批准的架构决策

以下事项不能由实现者自行决定：

1. 是否停止向公共 DHT 发布完整 Matrix，以及旧 Matrix 的兼容截止策略。
2. DHT 是保留为公开 Relay Directory，还是未来改成多个受限目录/引导服务。
3. Client 本地选路与 Relay reuse cap / AS 多样性约束如何兼顾。
4. 是否引入新的逐 Link pseudonym、LinkSessionID 和 Receipt schema 版本。
5. 是否将原始 Evidence 从现有 Collector/存储路径迁移到受限存储。
6. 是否引入临时 ECDH/PFS，以及身份认证协议如何版本化。
7. 是否实施 Onion/Sphinx-lite；目标威胁模型、性能预算和反向路径方案是什么。
8. DHT、Evidence、日志和备份各自的保留期限与争议冻结期限。
9. 是否开展盲签匿名凭证/概率微支付研究，以及其与 Grant/Quota/Settlement 的关系。

**默认停止条件：** 如果一个改动需要静默改变旧签名域、MAC context、Receipt/Manifest/Grant schema、NodeReport、Settlement 或 StateVersion，应先停止并提交版本化迁移方案，不得顺手实现。

---

## 13. 最终建议

当前最合理的路线不是立刻重写数据面，也不是删除 DHT，而是按风险收益排序：

1. **先停止扩大公开路径泄露面：** 不再把新的完整 Client→Relay Matrix 发布到公共 DHT；先审查兼容影响。
2. **把 DHT 收缩为公开 Relay 目录：** 加记录签名、版本、有效期和真实 GC；将自述元数据与可验证身份分开。
3. **把计量和路径映射分离：** 继续以相邻 Link 双签 Receipt 为主要计量证据；原始证据受控保存，公开面只发布必要结算摘要。
4. **降低跨 Link 可关联性：** 逐步引入每 Link/每 Epoch 伪名和按需跨跳披露，不破坏现有结算安全约束。
5. **最后再做 PFS 与 Onion：** 在明确威胁模型、协议版本和性能预算后实施，避免只增加加密层却没有解决元数据关联问题。

一句话总结：**DHT 应当告诉网络“有哪些可用节点”，而不是长期告诉所有观察者“哪个客户端走过哪一条完整路径”；计量应当证明相邻链路发生了什么，而不是要求公开整个端到端身份与路径关系。**
