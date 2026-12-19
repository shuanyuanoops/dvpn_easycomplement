# Stage 2：Quota Lifecycle and Grant Cap Consistency 设计稿

状态：**REVISED（已自审并采纳独立 Agent review）— Stage 2A/2B 已实现**
日期：2026-12-15
范围：`dvpn-sim` Stage 2（数据面 Grant quota 生命周期、Grant cap 一致性；不改变协议 schema、不引入新中心服务）。

> 本文严格区分当前工作区已证实事实、风险、拟实施的最小方案和被拒绝的超范围方案。
> 当前工作区存在大量既有未提交修改；本阶段只改必要文件，不覆盖其他未提交工作。

## 1. 已证实事实（以当前工作区代码为准）

### 1.1 Grant 与结算侧现状

1. **Grant v3 已有 cap / expiry / price / 绑定字段**
   `internal/usage/usage.go` 的 `Grant` 包含 `MaxBytes`、`MaxPackets`、`Price`、`Expiry`、`Session/Client/BudgetSubject/Node/Link/Direction/Epoch/Nonce/ReceiptPub/ClientPub`，签名域为 `dvpn-usage-grant-v3\n` + 去掉 `Sig` 的规范 JSON。`validateGrant` 要求 `MaxBytes/MaxPackets/Price >= 0`、`Expiry > 0`、`GrantVersion > 0`。

2. **Expiry 与 Settlement Grace 已经分成两个 helper**
   - `usage.VerifyGrantAt(g, now)`：`now.Unix() > g.Expiry` 即失效；`expiry` 那一秒仍有效。用于注册/数据面授权语义。
   - `usage.VerifyGrantForSettlementAt(g, now, grace)`：`now <= expiry + grace`（纳秒精度 inclusive），`grace < 0` 拒绝；只用于结算。
   - chaind 默认 `-settlement-grace 24h`（`cmd/chaind/main.go`），chainstore `Options.SettlementGrace` 默认由调用方传入；`OpenWithOptions` 拒绝负 grace（`internal/chainstore/persist.go`）。
   - `internal/nodesettle/build.go` 用 `VerifyGrantForSettlementAt`，`cmd/chainclient/main.go` 的 `validateSettlementGrant` 在 `settle-node` 同样使用 grace；严格检查的是 `grant`/`grant-register` CLI（`:600/:631`）、`RegisterGrant` 和数据面，它们都不使用 grace。
   - 现有测试（`internal/usage/usage_test.go`、`internal/chainstore/grace_clock_test.go`、`internal/nodesettle/build_test.go`、`cmd/chainclient/main_test.go`）已覆盖 `expiry`、`expiry+grace`、`expiry+grace+1ns`、负 grace、grace 不放宽 `VerifyGrantAt`。

3. **Grant cap 超限在结算/报告侧是整单拒绝，不是 clamp**
   - `internal/nodesettle/build.go`：verified 超过 `Grant.MaxBytes/MaxPackets` 直接报错；`Claim.Bytes/Packets` 超过 Grant cap 直接报错；`Claim` 低于 verified 也报错；没有把超限量截断为 cap。
   - `cmd/chainclient/main.go` 的 `settle-node` 在提交前重新校验 verified/claim 低于服务量、grant cap 不低于 verified、`price` 溢出，失败退出；**当前尚未显式拒绝 `Claim.Bytes/Packets > Grant.MaxBytes/MaxPackets`**，该不变量目前依赖 `nodesettle.Build` 保证。本阶段补上该显式检查。
   - `internal/chainstore/chainstore.go` 的 `grantForSettlement` 对 `req.Bytes > remaining || req.Packets > remaining` 返回 `ErrGrantCap`，`Settle` 不写入 settlement、`UsedBytes/UsedPackets` 不递增。
   - `usage.Settle` 仍保留历史 `min` 语义给旧调用；主结算/报告路径不依赖它 clamp。

4. **chainstore 已持久化结算用量，并做行级 lineage 保护**
   `GrantRecord.UsedBytes/UsedPackets` 随 state 文件持久化；`RegisterGrant` 拒绝同 lineage 缩容/降版本；`grantForSettlement` 拒绝 superseded grant、client binding 不匹配、过期（结算 grace 规则）和超 remaining cap。`StateVersion = 4`。

### 1.2 数据面 quota 与 exit 交付边界现状（含既有 dirty changes）

5. **当前工作区已有一版 `Reserve/Commit/Release`，但尚未覆盖全部路径**
   `cmd/matrixlab/main.go` 的 `usageQuota` 已有：
   - `usedBytes/usedPkts`、`reservedBytes/reservedPkts`、互斥锁；
   - `Reserve` 检查 `used+reserved+bytes <= max` 并记 reserved；
   - `Commit` 将 reserved 转 used；`Release` 退回 reserved；
   - reservation 用 `active bool` + 锁保证重复 `Commit`/`Release` 幂等；
   - `Reserved()` / `Used()` 观测方法。
   但非 exit 的 forward/reverse 主循环和 exit TUN reverse 读协程仍使用非原子的 `Allow` 后再 `Consume`。

6. **Exit forward 的确认边界已在当前工作区实现**
   `cmd/matrixlab/linkauth.go` 的 `handleExitForward`：
   ```text
   inFwdRecv.Has(seq)? -> replay cached batches（不 Reserve/不 Commit/不写 TUN）
   prepareExitData（MAC/session/replay/AEAD/range 校验；不写 receiver/不扣 quota）
   quota.Reserve(wireBytes, 1)
   drop-forward -> Release
   TUN Write 成功条件：err == nil 且 n == len(pkt)；否则 Release
   非 TUN echo 成功条件：echo 返回 nil；否则 Release
   commitExitData -> inFwdRecv.Accept / 签 receipt
   !fresh -> Release
   reservation.Commit()
   onDelivered 回调 -> exit claim 计数/统计
   ```
   即确认点仍是**成功完整 TUN write**；失败/短写/echo 失败/drop/commit 失败/replay 都不计费。此边界本阶段不得改动。

7. **Replay 与去重现状**
   `internal/linkmeter/receiver.go` 的 `Receiver.Accept`：已见 seq 返回 cached batch 且 `fresh=false`；冲突 digest 报错；open batch 内重复返回 `fresh=false`；session nonce replay 在 `prepareExitData` / `openForward` 之前被拒绝。
   现有 `exit_forward_test.go` 已覆盖 TUN 成功、写失败、短写、drop、echo 失败/成功、outer seq replay、inner nonce replay、并发 exit forward 不超卖等。

### 1.3 尚存缺口与已证实风险

8. **整数溢出缺陷（高优先级）**
   `usageQuota.Allow/Consume/Reserve` 当前写法是：
   ```go
   q.usedBytes+q.reservedBytes+bytes <= q.maxBytes
   ```
   反例：`maxBytes = math.MaxInt64`，`usedBytes = math.MaxInt64 - 4`，`bytes = 8` 时加法回绕为负数，比较可能错误通过；`used+reserved` 本身也可能溢出。`Reserve` 后 `reserved += bytes` 同样未做安全边界。`used/reserved/max` 负数或损坏状态也缺少统一防御。

9. **非 exit / exit TUN reverse 路径的 Allow→Consume 生命周期不一致**
   经源码核验（review 修正）：生产路径中同一 quota 当前并非跨 goroutine 并发访问——exit TUN 反向读协程只在 `-tun && IsExit()` 存在，此时主循环显式跳过 `TypeReply`；非 exit 进程没有该 TUN 协程。因此当前不存在生产级同 quota 的 `Allow→Consume` 并发 TOCTOU；并发场景目前主要由直接调用 `handleExitForward` 的测试覆盖。
   但当前写法仍有真实缺口：
   - `Allow` 与 `Consume` 分离，且 `Consume` 返回 false 被忽略；若未来多调用者/路径共享 quota 或发生溢出，存在超卖风险；
   - quota 已耗尽时，非 exit replay 在返回 cached receipt 前就被丢弃，与 exit replay 语义不一致；
   - 引入持久化 ledger/expiry 后，需要统一的 `Reserve/Commit/Release` 生命周期来保证“落盘扣减发生在 Accept/签 receipt 之前、失败在确认前释放”。

10. **Grant Expiry 只在 relay 启动加载时检查**
    `loadRelayGrant` 在启动时调用 `VerifyGrantAt`。但 Grant 可能在 relay 启动后到期，而 Session/Link 或后续新帧在到期后才开始/到达；当前 `usageQuota` 不保存 expiry，数据面 `Allow/Consume/Reserve` 和 session-init 都不检查时间。风险是把“加载时有效”误当作“服务时有效”，使已过期 Grant（甚至已进入 settlement grace 的 Grant）仍能在数据面继续服务。现有 `handleExitForward` 没有在 `Reserve` 前检查 expiry。

11. **Quota 纯内存，重启后归零，无多实例互斥**
    `usageQuota` 只在进程内存中；`loadRelayGrant` 每次启动重建计数。风险：
    - 同一 Grant 在 relay 重启后可再次使用完整 cap，数据面累计服务量可超过 Grant cap；虽然 chainstore 结算侧有 `UsedBytes` 上限会拒绝超额结算，但节点可能已经提供了无法结算的服务。
    - 两个进程同时加载同一 Grant/lineage 时，各自拥有完整 cap，数据面 double-spend；结算侧只能事后拒绝其中一笔，不能防止超卖。
    - 当前无持久化 ledger、无租约（lease）或单实例约束测试。

12. **Quota 只约束数据面 cap，不替代结算证据**
    `nodesettle.Build` 的 verified 量来自 coverage/receipt ledger 独立重算；quota 仅用于数据面事前/实时拒绝。NodeReport/Settlement 不读取 relay 内存 quota。

13. **chainstore cap helper 的边界保护可加强**
    `GrantRecord.RemainingBytes()` / `RemainingPackets()` 是普通减法 `Max - Used`。合法 state 下 `normalize` 已校验 `0 <= Used <= Max`，但在 `grantForSettlement` 直接用减法前缺少显式损坏状态防御；如果内存/迁移状态异常，负数 remaining 或 `Used+Bytes` 的边界语义不应依赖外层假设。`UsedBytes += req.Bytes` 目前靠 `req.Bytes <= remaining` 保证不溢出，但该关系建立在 Used/Max 合法前提上。

## 2. 风险分级与反例

| 风险 | 反例 | 影响 |
|---|---|---|
| 加法溢出绕过 cap | `MaxInt64` cap，已用 `MaxInt64-4`，请求 8B | 超卖/负占用 |
| 并发 Reserve（直接调用/未来路径） | 并发 12 帧，cap 3 帧，reserved 未原子 | 数据面超卖，多签 receipt |
| 双实例/重启 | 重启后 quota 归零，同 Grant 再吃满 cap | 累计服务超授权，结算失败/白做 |
| 过期仍服务 | relay 启动后 Grant 过期，新 session/data 仍转发 | 过期授权被使用；grace 被误用于数据面 |
| 超 cap clamp | 报告 verified > Grant cap 被截断成 cap 结算 | 伪造/超额服务被支付 |
| 重复 Commit/Release | 同 reservation 多次 Commit/Release 重复计数/减过头 | 计数错误或负 reservation |
| Allow→Consume 分离（契约/未来多调用者） | 未来共享 quota 或路径拆分后 Allow 后并发 Consume 失败被忽略 | 潜在超卖/状态不一致；本阶段统一为 Reserve/Commit/Release |
| 持久化写入失败 | Reserve 无法落盘却继续放行 | 重启后超出 cap |

## 3. 冻结语义（本阶段不得改变）

1. **Expiry 禁止新服务**：数据面用严格 `now.Unix() <= Expiry`（与 `usage.VerifyGrantAt` 一致）；不允许用 `SettlementGrace` 放宽 relay/数据面。
2. **Settlement Grace 只允许旧服务结算**：只用于 `nodesettle.Build` / `chainclient settle-node` / `chainstore.Settle` 的迟到证据提交，不延伸到 session-init、数据帧、quota。
3. **Grant cap 超限拒绝整个 report，不 clamp**：`nodesettle.Build`、`settle-node`、`chainstore.Settle` 保持整单失败，不截断 bytes/packets/amount。
4. **Reserve/Commit/Release 生命周期与确认边界不变**：`Reserve` 是原子准入并占用；`Commit` 在确认点成功后把占用转为已用；`Release` 在失败/取消/replay 时退回；Exit forward 的确认点仍是**成功完整 TUN write（`err == nil && n == len(pkt)`）** 或测试非 TUN echo 完整发送；失败/短写/drop/commit 失败不确认、不签 Receipt/Claim、不扣 quota。
5. **同 seq replay 不重复扣 quota**：receiver 已接受 seq 的 replay 走 cached receipt，不再次 Reserve/Commit。
6. **不改变 Grant/Claim/Report/Settlement 协议字段与签名域，不新增链上状态/外部服务/新数据库**。

## 4. 最小改动方案

### 4.1 Stage 2A：Quota 原语正确性、全路径生命周期与数据面 Expiry

目标：修复数据面 quota 生命周期一致性，不改变确认边界和协议。

1. **安全算术与输入校验（`cmd/matrixlab/main.go`）**
   引入无溢出的剩余额度计算，例如：
   ```go
   func quotaFits(used, reserved, delta, max int64) bool {
       if used < 0 || reserved < 0 || delta < 0 || max < 0 { return false }
       if used > max { return false }
       rem := max - used
       if reserved > rem { return false }
       rem -= reserved
       return delta <= rem
   }
   ```
   - `Allow/Consume/Reserve` 全部改用该边界检查；任何负数、非法 max 一律拒绝；`MaxInt64` 边界不溢出。
   - 保持 `newUsageQuota(nil)` 允许一切返回 nil 的兼容语义。
   - 保留 `Allow/Consume` 兼容 API 供旧测试/调用，但 relay 主路径全部切换为 `Reserve/Commit/Release`；若对持久化 quota 调用 `Consume`，也必须走同一安全检查和持久化扣减（失败返回 false），不能绕过 ledger。
   - 兼容性细节：生产路径的 Grant 必须先经 `loadRelayGrant`（要求 signed `Expiry > 0`）；只有直接构造的内存测试 quota 允许 `Expiry == 0` 表示“未配置时钟过期检查”。生产 relay 对有 Grant 的方向一律走持久化构造器，并严格拒绝 `Expiry <= 0`；`newUsageQuota` 不用于生产授权路径，避免“绕过加载校验得到永不过期 quota”。

2. **全路径统一 Reserve/Commit/Release**
   - exit forward：保留现有 `handleExitForward` 的 `Reserve -> delivery success -> Accept/receipt -> Commit / failure Release` 与 replay 分支，不改确认边界。
   - 非 exit forward/reverse 主循环：先验证 MAC；若是已接受 seq 则直接走 replay（不 Reserve、不扣 quota）；新鲜帧 `Reserve` 成功后才 `acceptData`/`acceptReverseData`；accept 失败或 `!fresh` 时 `Release`；仅 fresh 成功后 `Commit`。抽取小的可测 helper（`acceptForwardWithQuota` / `acceptReverseWithQuota`），主循环保持转发/receipt 逻辑。下游 encode/send 失败发生在 fresh Accept/Commit 之后，不 Release（保持“本跳已接收并签 receipt 即计量”的既有语义）。
   - exit TUN reverse 读协程：`Reserve` -> `encodePaddedFrame` -> `send` -> `Commit`；`Reserve` 失败或本地 encode 失败时 `Release`。**显式冻结边界**：该路径的 `send` 仍是既有 UDP best-effort helper（不检查 `WriteToUDP` 错误/短写），`sealReverse` 在 Reserve 前已推进 reverse seq；本阶段不改变该确认边界，只在文档/测试中说明残余。
   - 所有错误返回路径检查 reservation 不泄漏。重复 `Commit/Release` 保持幂等。

3. **数据面 Expiry 检查（不使用 grace）**
   - `usageQuota` 保存 `expiry` 与可注入时钟（默认 `time.Now`）。统一使用 `now.Unix() > expiry` 判断过期，与 `VerifyGrantAt` 一致。
   - 过期时 `Reserve/Allow/Consume` 拒绝；`Reserve` 前已开始的在途 reservation 允许 `Commit`（在 expiry 前完成授权检查）。`handleExitForward` 将 replay 分支放在最前；新帧在 `prepareExitData` 之前就拒绝过期 Grant，避免解密/replay window 被无谓推进（也不签 receipt/不 Reserve）。cached replay 过期后仍允许返回缓存，不扣 quota。
   - `relaySession` 持有 fwd/rev quota 引用；`acceptSessionInit` / `forwardSessionInit` 在**任何状态变更之前**检查已配置的 grant 是否过期：
     - exit `acceptSessionInit`：对尚未 established 的新 session，检查必须在创建/赋值 `s.session`、`installAsExit`、更新 `lastClientPub` 之前；对已 established 且 `matchInit` 相同的重试，允许返回原 ack，不重建 session、不改变状态（idempotent retry 不受过期影响）；不同 init 仍按既有规则拒绝。
     - 非 exit `forwardSessionInit`：在绑定 `sessionInitNonce`/`clientAddr` 和向下游转发前检查；过期拒绝且不改变地址状态（entry/middle 不保存 established session 状态，过期后 init 一律拒绝，fail closed）。
   - 已建立 session 跨过 expiry 后，后续新数据帧被拒；已过期前 Reserve 的在途帧允许按原确认点 Commit。
   - 明确禁止 relay 调用 `VerifyGrantForSettlementAt`/`SettlementGrace`。

4. **chainstore / chainclient cap 边界加固**
   - `GrantRecord.RemainingBytes/Packets` 对 `Used < 0 || Max < 0 || Used > Max` 返回 0（而非负数）；`grantForSettlement` 显式校验 used/cap 合法性，再做无溢出 remaining 比较，非法/超限返回 `ErrGrantCap`/错误。
   - `cmd/chainclient/main.go` 的 `settle-node` 补上显式 `Claim.Bytes > Grant.MaxBytes || Claim.Packets > Grant.MaxPackets` 整单拒绝（与 `nodesettle.Build` 一致），仍不 clamp。
   - 不改 `Settle` 的整单拒绝语义，不引入 clamp。

### 4.2 Stage 2B：本地持久化 quota ledger + 独占 lease

目标：在不引入新服务/链上状态的前提下，让单机/共享存储上的重启恢复和有租约约束的多实例不能各自花满同一 Grant cap。

1. **文件布局与 lease**
   - 新增 `cmd/matrixlab/quota_ledger.go`：每个 Grant lineage（`client/session/node/epoch/link/direction`）在 quota state dir 下对应：
     - `quota-<sha256(lineage)>.json`：持久化 ledger；
     - `quota-<sha256(lineage)>.lock`：独占 `flock(LOCK_EX|LOCK_NB)`。
   - state dir 规范化为绝对路径（默认 grant 文件目录经 `filepath.Abs`）；目录不可创建/不可写/只读文件系统时启动 fail closed，不回退内存 quota。lock 文件与 ledger 分离且不删除。
   - relay 加载 grant 后，用持久化 quota 打开 ledger 并持有 lease 到进程结束；第二个实例打开同一 lineage 时因 lease 失败而拒绝启动（fail closed），不会各自获得完整 cap。
   - 新增 `-quota-state-dir` 可选参数；默认使用 grant 文件所在目录。部署约束：同一 Grant lineage 的所有实例必须使用同一 state dir（脚本拓扑所有 grant 都在同一 `$TMP` 下，默认即满足）。多主机 active-active 不在本阶段范围内，见 §7。
   - 退出/关闭顺序：优雅退出时先停止数据面 goroutine/完成 flush，再 `Close()` quota；当前 relay signal handler 末尾使用 `os.Exit(0)` 会跳过 defer，因此需在 os.Exit 前显式 Close（即便漏掉，OS 进程退出也会释放 flock，且 ledger 已在每次 Reserve/Release 落盘；文档明确此依赖）。

2. **持久化语义与崩溃恢复**
   - ledger 记录：schema version、lineage 字段、GrantHash、GrantVersion、绑定字段（ClientPub/BudgetSubject/ReceiptPub）、MaxBytes、MaxPackets、Price、Expiry、`DebitedBytes/DebitedPackets`。
   - `Reserve` 成功前把新 `Debited = used + reserved + delta`（安全算术）原子落盘（临时文件 + `Sync` + `Rename` + 目录 sync 尽力而为）；`Commit` 不改变持久化总量（占用已在 Reserve 记账，不额外落盘）；`Release` 减少 Debited 并落盘。
   - 写入失败：Reserve 返回 false（拒绝新帧，内存不变）；Release 写入失败将 quota 标记为 poisoned，后续所有 Reserve/Allow/Consume 拒绝（fail closed）；Commit 不需要写盘，若此前 ledger 已 poisoned 则后续新帧仍拒绝。启动时 ledger/replacement metadata 落盘失败则打开失败，不回退内存。
   - 启动恢复：读取 ledger，将 `Debited` 作为 `used` 载入（`reserved=0`）。若进程在 Reserve 后、Commit 前崩溃，未 Release 的占用保守地保留为已用，绝不因崩溃而少算 cap。
   - 损坏/字段缺失/未知 schema version/负值/used>cap/非规范字段 ledger 拒绝打开，不静默归零。
   - 同一 lineage 的替换 Grant（更高 GrantVersion、同 price、不缩小 cap/不缩短 expiry、所有绑定字段 `ClientPub/BudgetSubject/ReceiptPub` 相同）可继承已用 Debited；低版本、同版本不同 hash、缩小 cap/改价格/缩短 expiry/改绑定字段等拒绝打开。
   - `Close()` 幂等释放 lease；文件不删除（删除/清空 state dir 等同于人工重置数据面 quota，需在运维文档明确风险）。
   - 保留内存版 `newUsageQuota(g)` 供单元测试/纯内存兼容；生产 relay 对有 grant 的方向使用持久化构造器。无 grant 的兼容路径保持 nil quota。
   - 持久化构造仅用于 `loadRelayGrant` 已校验的真实 Grant（要求 `Expiry > 0`、cap 非负、lineage 非空、绑定字段长度合法）；`flock` 依赖本地/共享 Unix 文件系统语义，NFS/跨主机一致性不在 v1 保证内。每次 Reserve 的 fsync 成本是明确 trade-off：优先 cap 不因崩溃/重启失守，而非极限吞吐。

## 5. 明确拒绝采用的超范围方案

- 不在每个数据帧访问 chaind 校验/扣减 Grant 额度（会引入数据面对链依赖，违反主路径设计）。
- 不新增链上 quota lease / reservation / 分片状态，不引入新数据库、外部协调服务、共识/心跳租约系统；这类改动涉及协议/信任主体/链上状态，超出本阶段且需另行确认。
- 不做多实例额度分片（sharding）或 active-active quota 协调；本阶段用独占 lease fail closed，第二实例拒绝启动。
- 不改 Grant v3 / Claim v2 / Report / Settlement 字段与签名域，不新增 schema migration（quota ledger 自身有独立 v1 文件格式）。
- 不把 settlement grace 放进数据面/relay/quota；不把已过期 Grant 继续用于新服务。
- 不为了通过测试把超 cap report clamp 到 cap；保持整单拒绝。
- 不改 exit TUN 成功确认点、不改 replay/session nonce 语义、不改 Receiver Accept 行为。
- 不实现跨重启逐 seq 去重表（需要新的持久化 sequence 记录/协议语义）；现有 process/session 内 replay 去重不变，持久化 ledger 只保证累计 cap 不超；跨重启 replay 的残余风险写入设计/最终报告。
- 不引入参考已有未提交修改之外的 Rewards/Slash/escrow/身份体系改造。

## 6. 测试矩阵

| 类别 | 用例 | 预期 |
|---|---|---|
| 生命周期 | Reserve→Commit | used 增加，reserved 归零 |
| 生命周期 | Reserve→Release | 不消耗 used，容量恢复 |
| 生命周期 | 重复 Commit/Release / Commit 后 Release / Release 后 Commit | 幂等，不重复计数/不减成负 |
| 失败路径 | TUN write error、short write、drop-forward、echo error、Accept/commit 失败或 `!fresh` | Release，不签 Receipt/Claim，不扣 quota |
| Replay | exit outer seq replay、inner nonce replay、非 exit 已接受 seq replay（含 quota 已耗尽/已过期后 replay） | 不重复扣 quota/不重复签 receipt；cached batch 仍返回 |
| 并发 | 并发 Reserve 同一 quota、并发 Commit/Release、并发 exit handleExitForward | 成功总量 <= cap，reserved 最终归零，无 race |
| 边界 | 负数 bytes/packets、负数 cap、`MaxInt64` cap、已用/reserved 接近 `MaxInt64`、精准等于 cap、cap+1 | 拒绝非法/超限，不溢出，恰好等于 cap 可通过 |
| Expiry | 等于 expiry 秒有效、过期后 1s 拒绝（即使仍在 24h settlement grace 内）；Reserve 在 expiry 前、Commit 在 expiry 后 | 数据面严格拒绝新服务；grace 不进入 quota；在途 reservation 可 Commit |
| Expiry+Session | relay 启动时 Grant 有效，到期后新 session-init / 新数据帧；exit 已 established 的 same-init retry | 新 session/new frame 拒绝且不污染 `session/clientAddr/sessionInitNonce`；已 established 的同 init retry 仍返回原 ack；任一 fwd/rev quota 过期都拒绝新 session-init |
| Expiry 新帧/replay | `handleExitForward` 过期新帧不 prepare/不写 TUN/不烧 nonce；同 seq cached replay 仍返回且不扣 quota | 符合冻结边界 |
| 非 exit 路径 | MAC 无效不 Reserve；新帧 Reserve→Accept→Commit；Accept 错误/`!fresh` Release；fresh 后下游 encode 失败不重复扣/不泄漏 | 计数一致，无 reservation 泄漏 |
| 持久化 | Reserve→Commit 后 Close/重开 | used 恢复，cap 剩余正确 |
| 持久化 | Reserve→Release 后重开；Consume 持久化 | 不残留占用；Consume 走 ledger |
| 崩溃恢复 | Reserve 后直接 Close（模拟崩溃），重开；ledger 损坏/未知版本/负值/Debited>Max | Debited 保守记入 used，不超 cap；损坏拒绝打开 |
| 持久化写失败 | 只读/不可写 state dir 或 ledger 写失败：Reserve 返回 false 且内存不变；Release 失败 poison 后续 Reserve 拒绝；启动元数据写失败拒绝打开 | fail closed，不静默降级内存 |
| 单实例/多实例 | 同 lineage 同 state dir 打开第二个 quota；第一个 Close 后再开；同 lineage 不同 state dir | 第二个被 lease 拒绝；释放后可恢复打开；不同 dir 的绕过作为文档化残余 |
| 多 grant | 同 state dir 不同 lineage 两个 quota | 可同时打开，文件互不冲突 |
| 损坏/替换 | 损坏 ledger、低版本/同版本不同 hash/缩小 cap/改 price/缩短 expiry/改 ClientPub/BudgetSubject/ReceiptPub 替换 grant | 拒绝打开；合法升高版本且绑定一致可继承 Debited |
| Cap 一致性 | NodeReport/Settlement 超 Grant cap（含 claim>grant、verified>grant）、精确 cap、MaxBytes 边界、非法 Used>Max、remaining 防负 | 整单拒绝、不 clamp、Used 不变 |
| 兼容 | 无 Grant（nil quota）既有路径/测试；`loadRelayGrant`/持久化构造器拒绝 Expiry<=0 | 行为不变，生产不等价于永不超时 |
| 集成 | `go test ./cmd/matrixlab ./internal/usage ./internal/chainstore ./internal/nodesettle ./cmd/chainclient ./cmd/chaind` 与 `-race`（相关包） | 全部通过 |

## 7. 兼容性与回滚注意事项

- **协议兼容**：不改 Grant/Claim/Report/Settlement 的 JSON 字段和签名域；`StateVersion` 保持 4；已有 grant/state 文件可直接读取。
- **CLI 兼容**：`-quota-state-dir` 为可选新增参数；不传时默认 grant 文件目录，不改现有脚本调用方式（需保留默认目录内并发测试/重启语义）。
- **旁路文件**：持久化 ledger/lock 是 relay 本地旁路文件，旧二进制会忽略；回滚代码不会破坏协议数据。删除 ledger 会重置数据面 quota（链上 settlement 侧 `UsedBytes` 和 Grant cap 仍会拒绝超额结算），只能作为明确运维操作。
- **失败关闭**：损坏/不可写/lease 被占时拒绝启动或拒绝新帧，不回退到“清零内存 quota”。
- **运行约束**：同机多实例必须共享 `-quota-state-dir`；默认 grant 文件目录。若复制 grant 到不同目录/主机启动多实例，本地 lease 无法互斥，属于明确剩余风险；结算层 cap 仍防止重复支付超额。
- **逐帧 replay 残余**：quota ledger 不保存逐 seq 集合；跨进程重启后的同 seq 重放若被新的 Receiver 接受，仍会按 frame 计量但受持久化累计 cap 限制；process/session 内 replay 由 Receiver 缓存保证不重复计费。精确跨重启 seq 去重需要额外持久化记录/协议设计，未在本阶段实现。
- **Exit reverse 残余**：exit TUN 反向读协程的 UDP `send` 是既有 best-effort（不检查短写/错误），`sealReverse` 在 quota 前推进 reverse sender seq；本阶段保留原边界。
- **测试环境限制**：TUN/netns E2E 需要 root/CAP_NET_ADMIN；本机若权限不足，仅运行 Go 单测/race 并如实报告，不伪称 E2E 通过。
- **已有 dirty changes**：`cmd/matrixlab/main.go`、`cmd/matrixlab/linkauth.go`、`internal/chainstore/chainstore.go`、`internal/usage/usage.go` 以及大量其他文件已有未提交修改；本阶段只做必要增量并在最终报告区分，不 reset/stash/commit。

## 8. 自审与独立 Review 记录

### 8.1 自审发现（2026-12-15，已修订本文）

1. **测试 fixture 的 Expiry=0 兼容性**：既有 `cmd/matrixlab/exit_forward_test.go` 多处以
   `&usage.Grant{MaxBytes: ..., MaxPackets: ...}` 直接构造内存 quota，未设置 `Expiry`。
   若在构造器里把 `Expiry <= 0` 一律当已过期，会与当前测试/兼容调用冲突；但生产路径
   `loadRelayGrant` 已经拒绝 `Expiry <= 0` 的 Grant。因此修订为：内存测试 quota 对
   `expiry <= 0` 不做时钟过期判断，生产加载与持久化构造器必须要求正 `Expiry`；新增
   过期测试一律使用正的过去/未来 `Expiry`。此例外不影响真实 relay 授权路径。
2. **Allow/Consume 与持久化的一致性**：原方案只把 relay 路径切到 Reserve/Commit/Release，
   若未来/测试代码对持久化 quota 调用 `Consume` 会绕过 ledger。已修订：Consume 也执行
   同一安全边界并落盘扣减，失败返回 false。
3. **非 exit replay 的具体判定顺序**：原稿不够明确。修订为：先验证 MAC；若已配置 quota
   且 `Receiver.Has(seq)` 为真，则不 Reserve，仍走 `acceptData/Accept` 返回 cached batch；
   只有未见过的新鲜 seq 才 Reserve；若并发下 `fresh=false` 则 Release。
4. **过期新帧与 cached replay 的边界**：过期后不应当继续处理新数据帧或新 session-init，
   但已接受 seq 的 cached receipt replay 不是新服务。正文明确：replay 分支先于新帧
   expiry 拒绝，且不 Reserve/不扣 quota；`handleExitForward` 的过期拒绝放在 replay 检查后。
5. **一对 fwd/rev quota 的 session-init 语义**：session-init 同时开启两个方向的 session；
   任一已配置方向的 Grant 过期都拒绝新 session-init（fail closed），不建立 session、
   不绑定 clientAddr；没有配置 Grant 的方向（nil quota）保持兼容放行。
6. **未证实/残余假设已显式化**：
   - 本地 `flock` lease 只能约束共享同一 state dir 的实例；跨主机或复制 grant 到不同
     目录的 active-active 无法由本阶段文件 lease 防止（结算层 cap 仍会拒绝超额支付），
     不宣称已实现分布式防双花；
   - 持久化 ledger 不记录逐 seq 集合，跨重启 replay 的精确去重不在本阶段；process/session
     内 replay 去重与累计 cap 持久化分别保证；
   - `-quota-state-dir` 默认 grant 文件目录，要求同一 lineage 的实例使用同一目录；
   - 不改变退出/清理脚本对 `$TMP` 的处理；ledger 文件位于 `$TMP` 时随运行目录清理。

### 8.2 独立 Agent review（2026-12-15，已采纳修订）

独立 reviewer 核验了当前工作区源码，确认了 Grant/expiry/grace/cap reject/persistence/确认边界等主要事实，同时指出并已采纳以下修正：

1. **纠正错误并发前提**：生产路径同一 quota 当前不由两个 goroutine 并发使用（exit TUN reverse 仅 exit，主循环 exit 跳过 TypeReply；非 exit 无 TUN goroutine）。已删去“当前存在 quotaRev TOCTOU”错误表述；Reserve/Commit/Release 统一改由持久化写入顺序、expiry、replay 一致性和生命周期契约驱动。保留并补充并发单元测试。
2. **纠正 grace 表述**：`settle-node` 使用 settlement grace；严格的仅是 `grant`/`grant-register`/`RegisterGrant` 和数据面。已修正文档并补充 `cmd/chainclient/main_test.go` 已覆盖 grace 边界。
3. **补齐 chainclient cap 检查**：原 `settle-node` 未显式拒绝 `Claim > Grant cap`，依赖 `nodesettle.Build`；已纳入 2A 补上整单拒绝检查，不 clamp。
4. **Session-init expiry 顺序/重试语义**：明确必须在任何 session/address/nonce 状态变更前检查；exit 已 established 的 same-init retry 允许返回原 ack（不新建/不改状态），新 session 与 entry/middle 过期 init 一律拒绝。实现时注意 `acceptSessionInit` 当前会先建/赋 `s.session`，`forwardSessionInit` 先绑地址，检查必须提前。
5. **Expiry=0 例外**：接受 reviewer 的 footgun 警告；明确生产 relay 对 Grant 一律使用持久化构造器并要求 `Expiry > 0`，绝不走 permissive 内存构造器；permissive 构造器仅测试用。
6. **Exit TUN reverse 边界**：明确既有 `send` 不检查 UDP 错误/短写，`sealReverse` 在 quota 前推进 reverse seq；本阶段冻结该既有 best-effort 边界，不伪称确认成功，并记录残余。
7. **持久化细节补强**：state dir 绝对路径规范化；只读/不可写/损坏/锁占用启动 fail closed；Close/退出顺序与 os.Exit 备注；替换 Grant 同时校验 `ClientPub/BudgetSubject/ReceiptPub` 等绑定字段；明确每次 Reserve fsync 成本与 lease 同目录限制；补充写失败/poison/损坏/替换/非 exit/commit 失败/精确 cap 等测试。
8. **增加可测试 helper**：将非 exit forward/reverse 的 quota+Accept/replay 分支提取为小 helper 以便单测覆盖，同时保持主循环转发逻辑。

Reviewer 未发现需要改变协议 schema/引入新外部服务/链上状态的阻塞项；其提出的本地持久化 ledger/lease + 新 flag 属于本阶段 2B 既定范围，按用户对本阶段“restart recovery / lease / 多实例防 double-spend”的要求实现，并在最终报告明确剩余运行约束。
