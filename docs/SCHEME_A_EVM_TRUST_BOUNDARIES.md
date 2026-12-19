# Scheme A + EVM 信任边界与能力声明

- **更新日期：** 2026-12-19
- **适用范围：** dVPN-Sim Scheme A、Go VVA、DVPNVoucherTreasury Solidity 合约及其 EVM Backend
- **当前阶段：** EVM-2 已完成；EVM-3（Base Sepolia 部署与验证）尚未完成
- **文档性质：** 架构边界声明，不是第三方安全审计报告，也不代表 Base Sepolia 已部署成功

---

## 1. 一句话说明当前架构

当前系统采用**链下密码学验证 + 链上虚拟账本状态机**的混合信任架构：

- Go VVA 负责验证盲签代金券、用户授权和双签 Receipt。
- Solidity 合约负责虚拟积分余额、发行准备金、Nullifier 防重复兑换、Grant 锁仓、增量结算和退款状态。
- 合约通过 `onlyVva` 信任指定的 VVA 地址提交已经由 Go 验证过的业务结果。

因此，当前系统不是完全去信任系统，也不是由智能合约独立验证所有密码学证明的系统。

## 2. Go 与 Solidity 的职责边界

| 事项 | Go / VVA | Solidity / EVM |
|---|---|---|
| RSA 盲签发行 | 执行盲签算法，使用 RSA 私钥对盲化消息签名 | 不执行 RSA 盲签 |
| Voucher 验证 | 检查 Voucher 字段、Nullifier 推导、KeySet 元数据和 RSA-PSS 签名 | 不接收或验证完整 Voucher 签名 |
| RedeemAuthorization | 验证客户端 Ed25519 签名及授权字段 | 不独立验证 Ed25519 签名；只保存兑换时提交的相关字段/摘要 |
| 盲签批次位置 | VVA 核对链上批次 Buyer、数量、Commitment，并核对指定位置的 blinded-message 摘要 | 保存批次 Buyer、数量、Commitment；不逐位置执行盲签请求验证 |
| 防重复兑换 | 查询链上状态、处理恢复与重试 | 通过 Nullifier 状态阻止同一 Nullifier 再次兑换或退款 |
| Grant 构造与签名 | 根据授权生成并签署 LinkGrant | 保存 Grant 的经济参数和恢复所需元数据；不独立验证完整 LinkGrant 签名 |
| Receipt 双签 | 验证 Sender 与 Receiver 的双签及 Receipt 内容 | 不验证 Ed25519 双签；只接收 VVA 提交的 Grant、序号、摘要和累计计量值 |
| 结算金额 | 检查 Receipt 并提交结算请求 | 根据累计字节差和 Grant 固定单价计算增量金额 |
| RefundAuthorization | 验证用户 Ed25519 退款授权，并解析签名绑定的收款地址 | 检查退款时机、Grant/Nullifier 状态并执行账本退款 |
| 虚拟积分与准备金 | 通过 Backend 发起相应操作 | 保存并更新权威账本状态，执行资金守恒检查 |

**重要：** Go 负责密码学验证，不代表 Solidity 也验证了这些密码学对象。链上事件中出现某个摘要或公钥字段，也不等于合约独立验证了对应签名。

## 3. 盲签：当前完整到什么程度？

### 3.1 当前 Go 已实现的盲签流程

当前采用 RFC 9474 的：

`RSABSSA-SHA384-PSS-Deterministic`

当前凭证消息由以下字段组成：

- 16 字节随机 Salt；
- 32 字节临时 Ed25519 RedeemPub；
- 合计 48 字节 TokenInput。

主要流程：

1. Client 生成 Salt 和临时 Redeem 密钥对。
2. Client 对 TokenInput 执行 RSA-PSS 消息准备和盲化。
3. VVA 使用 RSA 私钥对 blinded message 执行 BlindSign。
4. Client 使用本地盲化秘密反盲化。
5. Client 使用 RSA 公钥验证最终 Voucher 签名。
6. 兑换时，Go VVA 再次验证 Voucher 的 RSA-PSS 签名、字段和 Nullifier。

所以，**当前不是“盲签算法只做了一半”**。Go 侧已经实现盲化、盲签、反盲化和最终签名验证的完整业务流程。

### 3.2 当前没有实现的是什么？

没有实现的是：**由 Solidity 在链上独立验证完整 Voucher 的 RSA-PSS 签名。**

当前 `redeemGrant()` 不接收完整 Voucher 签名和 TokenInput，也不在合约中执行 RSA-PSS 验证。它通过 `onlyVva` 接受 Go VVA 已验证后提交的兑换参数。

因此准确表述应为：

> Scheme A 已在 Go 链下实现完整 RSA 盲签发行与验证流程；EVM 合约不独立验证 RSA 盲签凭证，而是信任 Go VVA 的验证结果。

不要写成“链上已经验证 RFC 9474”，也不要把“链下完整盲签流程”和“链上独立验签”混为一谈。

### 3.3 为什么 EVM-3 暂不实现链上 RSA-PSS 验签？

这不是因为 EVM 完全无法执行 RSA 运算。EVM 存在 ModExp 预编译能力，但完整 RSA-PSS 验证还涉及 SHA-384、MGF1、PSS 编码规则、公钥格式和协议一致性。

当前合约也没有保存 RSA 模数/指数，没有接收完整 Voucher 签名和原始消息。要增加链上验证，需要同步修改合约存储、函数参数、ABI、Go Backend 和测试。

而且，链上 RSA 验签只解决 Voucher 签名真实性，不会自动解决 Receipt 双签验证，也不会自动证明批次位置与最终兑换券之间的关联。

**EVM-3 决策：保留 Go VVA 验签，不将 RSA-PSS 验证搬进 Solidity。** 如未来研究链上验签，应作为独立设计阶段，不得混入 EVM-3 部署任务。

## 4. 批量购券 Commitment 的真实边界

当前批次机制分成两层：

### 链上负责

- 保存 BatchID；
- 保存 Buyer；
- 保存 KeyID；
- 保存批次数量；
- 保存有序 Commitment；
- 扣除用户虚拟积分并增加对应 KeySet Reserve。

### Go VVA 负责

签发某一位置时：

1. 查询链上批次；
2. 核对 Buyer；
3. 核对批次数量；
4. 根据提交的有序 leaf hashes 重新计算 Commitment；
5. 比对链上 Commitment；
6. 计算当前 blinded message 的 SHA-256；
7. 核对它是否等于指定 index 的 leaf hash；
8. 检查 RSA KeySet 状态，再执行 BlindSign。

客户端 `MintBatchJournal` 用于在购买前持久化盲化秘密和有序摘要，以便中断后恢复原签发请求。

### 不应夸大的地方

- Solidity 保存并锚定批次 Commitment，但不逐位置验证 blinded message。
- 逐位置核对由 Go VVA 执行。
- 兑换时不公开 BatchID 与 Nullifier 的对应关系，以保留盲签的不可链接性。
- 因此链上不能独立证明某个兑换 Nullifier 对应购买批次中的哪个位置。
- 链上 KeySet Reserve 限制总可兑换额度，但总量限制不等于链上证明了每个批次位置的使用情况。

准确表述：

> 批次 Commitment 由链上锚定，VVA 在签发阶段执行逐位置校验；兑换阶段不公开批次位置与 Nullifier 的映射。

## 5. Receipt 与结算到底证明什么？

### 5.1 当前验证流程

1. Sender 与 Receiver 对逐跳计量结果签署 Receipt。
2. Go VVA 调用双签验证，检查双方签名。
3. Go 核对 Receipt 的 Grant 身份和上限。
4. VVA 将 GrantHash、Seq、Digest、累计字节和累计包数提交给合约。
5. Solidity 检查 Grant 是否存在、结算窗口、序号、摘要、累计计量值和剩余锁仓。
6. Solidity 根据累计字节差乘以 Grant 固定单价，计算本次增量金额。

合约执行的主要保护包括：

- Grant 必须存在；
- 不能超过 MaxBytes；
- 相同序号、相同摘要和相同累计值的精确重放不重复支付；
- 相同序号但摘要冲突会被拒绝；
- 旧序号会被拒绝；
- 累计字节或包数不能回退；
- 退款后的 Grant 不能继续结算；
- 结算金额由合约计算，不能由调用者任意指定。

### 5.2 Receipt 能证明什么？

在双方密钥未泄露、签名验证正确且参与方诚实的前提下，双签 Receipt 表示 Sender 与 Receiver 对某条有向链路的累计计量记录达成了签名一致。

它是逐跳计量与结算依据。

### 5.3 Receipt 不能证明什么？

Receipt **不证明**：

- Exit 已将数据成功交付给公网目标服务器；
- 目标服务器已经收到或处理请求；
- 整条端到端路径一定成功；
- VVA 提交的链上数据一定来自真实、诚实的运行过程；
- 链上合约独立验证了双方 Ed25519 签名。

所以不能把双签 Receipt 描述成“公网交付证明”或“端到端服务完成证明”。

## 6. onlyVva 与 onlyAdmin：最重要的信任根

### 6.1 onlyVva

合约的以下业务入口受 `onlyVva` 限制：

- Grant 兑换与锁仓；
- Receipt 增量结算；
- Grant 退款；
- 未使用 Voucher 退款。

VVA 是链下密码学验证结果进入链上账本的受信任入口。

如果 VVA 的 EVM 私钥泄露，攻击者可以尝试直接调用这些入口。合约仍然会执行 Nullifier、准备金、Grant 上限、结算序号和退款时间等链上规则，但不能替代 Go 的 RSA、Ed25519 和 Receipt 验证。

因此，链上约束能限制部分损失，却不能消除 VVA 被攻破的风险。

### 6.2 onlyAdmin

Admin 可以：

- 发放虚拟测试积分；
- 注册、轮换和撤销 KeySet；
- 设置或更换 VVA 地址；
- 暂停或恢复合约；
- 修改默认 Settlement Grace。

当前合约使用单一 Admin 地址作为管理权限，没有因此自动获得多签、时间锁或去中心化治理能力。

Admin 私钥泄露可能导致虚拟积分被任意发放、VVA 信任入口被替换、KeySet 状态被改变或业务被暂停。

### 6.3 必须采取的运维措施

- Admin 与 VVA 使用不同账户；
- Deployer 不应默认兼任所有角色；
- 私钥不得提交 Git 或写入普通日志；
- 生产式测试环境应限制密钥文件权限；
- 对 Admin 和 VVA 的交易及角色变更保留记录；
- 发现密钥泄露时，应暂停合约并执行角色轮换/密钥撤销流程。

角色分离能缩小单一密钥泄露的影响范围，但不能消除管理员和 VVA 的信任。

## 7. 争议处理：当前明确不支持

Go 本地 Escrow 版本具有争议记录与裁决能力，但当前 EVM v1 合约没有实现链上争议状态机。

EVM Backend 的：

- `RecordDispute()`
- `ResolveDispute()`

明确返回 `ErrDisputeUnsupportedOnEVM`；HTTP 层将其映射为 **501 Not Implemented**。

当前 EVM 结算属于 Receipt-only settlement：

- 不提供链上争议冻结；
- 不提供链上争议裁决；
- 不允许把本地争议能力描述成 EVM 已迁移能力；
- 过期 Grant 的剩余锁仓按合约规则，在有效期与 Settlement Grace 结束后退款。

**EVM-3 不以实现争议处理为前提。** 如果未来确实需要争议，应单独设计证据提交、冻结窗口、裁决权限、超时和资金释放规则，不能只增加一个争议标志位。

## 8. 虚拟积分不是真实资产

当前 Solidity 账本是内部记账系统：

- `depositCredit()` 由 Admin 增加虚拟测试积分；
- 用户余额、KeySet Reserve、Grant Locked、Relay Balance 都是合约内部状态；
- Grant 结算只是内部余额从锁仓转移到 Relay Balance；
- 退款只是内部余额转回用户账户。

当前流程没有实现：

- 法币充值；
- 银行支付；
- 真实 ETH 托管；
- ERC-20 充值或提现；
- Relay 将余额提现成真实资产。

Base Sepolia 的测试 ETH 只用于支付部署和交易 Gas，与 DVPN 虚拟积分是两种不同资产。

不要把 `depositCredit` 描述成真实充值，也不要把 RelayBalance 描述成可提现的真实货币。

## 9. 当前系统不提供的保证

| 容易被误解的说法 | 准确边界 |
|---|---|
| “完全去信任” | 错。关键密码学验证依赖 Go VVA，Admin 也拥有重要管理权限 |
| “智能合约验证了盲签” | 错。RSA-PSS Voucher 验证在 Go VVA |
| “智能合约验证了双签 Receipt” | 错。Receipt 双签在 Go VVA 验证 |
| “批次位置由链上强制验证” | 错。链上锚定 Commitment，Go VVA 做逐位置核对 |
| “Receipt 证明公网交付” | 错。Receipt 仅是逐跳链路计量的双签记录 |
| “有链上争议处理” | 错。EVM v1 明确返回 501 |
| “Relay 收益是真实资产” | 错。当前只是合约内部虚拟余额 |
| “Base Sepolia 已经验证成功” | 在部署和完整测试完成前不能这样声明 |
| “VVA 被攻破也没有风险” | 错。onlyVva 是关键链上信任入口 |

## 10. EVM-3 的边界

EVM-3 的任务是将当前已通过 Anvil 集成的同一套 Scheme A 部署到 Base Sepolia，验证公共网络环境中的交易发送、确认、状态恢复、盲签兑换、Grant 锁仓、Receipt 结算和退款。

EVM-3 不应顺便：

- 把 RSA-PSS 验证搬进 Solidity；
- 重写盲签协议；
- 引入真实 ETH/ERC-20 资产；
- 宣称实现 trustless audit；
- 把本地争议逻辑伪装成链上争议；
- 重构已经通过 EVM-2 验收的业务协议。

如果发现合约存在明确漏洞，应先记录漏洞、影响和最小修复方案，再决定是否修改合约并重新执行完整 Anvil 验收。

## 11. 代码核对入口

以下路径是核对本声明时的主要代码入口：

| 路径 | 核对内容 |
|---|---|
| `internal/blindvoucher/blind.go` | RFC 9474 盲化、BlindSign、Finalize、Voucher Verify、RedeemAuthorization |
| `internal/blindvoucher/mint_journal.go` | 客户端批次签发预写日志与恢复 |
| `internal/escrow/evm_backend.go` | Go VVA 验证、批次位置检查、Grant 兑换、Receipt 结算、退款授权 |
| `internal/escrow/backend.go` | TreasuryBackend 抽象与 EVM 争议不支持错误 |
| `internal/escrow/keystore.go` | Ed25519 / RSA 私钥外部存储 |
| `internal/escrow/http.go` | HTTP 鉴权、匿名兑换、结算和争议错误映射 |
| `contracts/src/DVPNVoucherTreasury.sol` | onlyAdmin、onlyVva、虚拟积分、批次 Commitment、Nullifier、Grant、结算和退款 |
| `internal/escrow/evm_anvil_test.go` | Go → Anvil 集成、恢复、结算、退款和争议不支持测试 |

**注意：** 本文记录的是当前架构和代码职责边界。它不替代逐函数安全审计，也不代表 EVM-3 的公共测试网验收已经完成。
