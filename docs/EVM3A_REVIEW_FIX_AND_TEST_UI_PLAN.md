# EVM-3A 复核修补、测试网启动手册与 UI 方案

**日期：** 2026-12-19  
**依据：** 当前工作区源码静态复核；不是完整安全审计，也不是 Base Sepolia 实测报告。  
**目标：** 先修复 EVM-3A 的可靠性缺口，再提供可重复的本地 Anvil / Base Sepolia 测试入口，并设计一个低门槛操作界面。

> 本文是交给工程 Agent 的任务单和产品/运行方案。本文写入本身不代表下面的代码、脚本或 UI 已经实现。不得把计划写成完成状态。

---

## 0. 当前工程事实

Scheme A EVM 目前采用混合信任模型：

- Go VVA 负责盲签券、RedeemAuthorization、Receipt 双签和退款授权的链下验证。
- Solidity 合约负责虚拟积分账本、准备金、Nullifier、Grant 锁仓、结算和退款状态。
- Base Sepolia 的 ETH 只用于 Gas；合约内的测试积分不是 ETH、ERC-20 或可提现资产。

本轮静态读取确认存在以下实现：

- `internal/escrow/evm_journal.go`：四状态 Journal。
- `internal/escrow/evm_lock.go`：VVA 单机 `flock`。
- `internal/escrow/evm_manifest.go`：部署清单与在线校验。
- `internal/escrow/evm_backend.go`：KeySet 双向恢复、分段事件扫描、EVM 业务方法。
- `internal/escrow/evm_rpc.go`：`SendManagedTx`、原始交易恢复、Receipt 确认。
- `internal/escrow/evm3_reliability_test.go`：EVM-3B 故障注入测试。
- `cmd/escrowd/main_test.go`：escrowd 启动、认证、锁和 Pending 恢复测试。

本轮检查仅为静态读取，没有在本轮重新运行 Agent 声称通过的测试。Agent 必须保留实际命令、退出码和完整测试摘要。

## 1. 必须先修的可靠性问题

### P1：KeySet 事件扫描必须固定同一条链视图

**代码位置：** `internal/escrow/evm_backend.go`  
**函数：** `scanOnChainRegisteredKeyIDs`

当前流程大致是：

1. 读取一次 tip block number；
2. 分段扫描 DeployBlock 到 tip 的 `KeySetRegistered`；
3. 扫描结束时读取 tip 的 block hash；
4. 把发现的 KeyID 与 tip hash 保存为 checkpoint。

问题：扫描开始前没有记录固定扫描高度的 block hash。若扫描期间发生重组，不能仅凭扫描结束时读到的 hash 证明所有分段日志都来自同一条规范链视图。

**修改要求：**

1. 读取固定扫描高度 `snapshotTip`，并在扫描前记录该高度的 `snapshotHashBefore`。
2. 只扫描到这个固定高度，不要在扫描过程中不断改变上界。
3. 扫描结束后再次读取同一高度的 block hash，得到 `snapshotHashAfter`。
4. 只有两次 hash 完全一致，且分段扫描均成功，才接受结果并写入 checkpoint。
5. 若 hash 不一致，丢弃本轮扫描得到的全部结果，有限次数重试；仍不稳定则启动失败或明确报告未 Ready，不能带着不确定清单继续服务。
6. 对日志的 block number、contract address、Removed 标志做合理校验；不能把 Removed 日志算进 KeySet 清单。
7. checkpoint 持久化失败不能静默当成持久化成功。应明确返回错误，或显式报告“本次扫描完成但 checkpoint 未持久化、下次启动将重扫”。
8. 继续使用分段 `eth_getLogs`，不要因为修复而退化为从区块 0 一次性拉全量日志。

**建议测试：**

- RPC 代理在两个分段查询之间模拟 tip 高度对应的 hash 改变；
- 确认本轮发现结果被丢弃，随后重试成功；
- 多次重试仍发生 hash 改变时，启动不能误报 Ready；
- checkpoint 写盘失败时，结果和日志必须明确表达降级状态；
- 原有 checkpoint 命中与重启重组回退测试继续通过。

### P2：Journal 中已有 CONFIRMED 记录必须重新验证 Receipt

**代码位置：** `internal/escrow/evm_rpc.go`  
**函数：** `SendManagedTx`

当前已有 RequestID 命中 `CONFIRMED` 分支时，会再次调用 `GetReceipt`，但没有重新执行 `verifyReceiptCanonical`；若 RPC 查询出错或 Receipt 不存在，当前代码仍可能返回 `nil` error 和空 Receipt。

这会把“暂时查不到”与“已经确认成功”混为一谈。遇到重组、RPC 节点数据暂不可用或 Receipt 丢失时，调用方可能拿到含糊的成功结果。

**修改要求：**

1. 对已存在的 `CONFIRMED` 记录，重新获取 Receipt。
2. 必须重新验证 Receipt Status、确认数、所在区块号以及该区块当前规范 BlockHash。
3. RPC 查询失败必须显式返回错误，不能返回 nil error。
4. Receipt 不存在、确认数不足或 BlockHash 不一致时，不得直接返回成功；转入 UNKNOWN/BROADCAST 的恢复流程，先核查原 TransactionHash、原 Nonce 和原 RawSignedTransaction。
5. 不得因确认记录暂时失效而重新分配 Nonce、重新签名生成新业务交易。
6. 如果交易状态只能暂时确定为待查，应返回清楚的 Pending/Unknown 错误或结果，保留原交易哈希供调用方查询。
7. 业务调用方必须能区分“已确认”“仍待确认”“确定 Reverted”“RPC 无法确认”。

**建议测试：**

- CONFIRMED 记录对应 Receipt 正常存在且 BlockHash 仍规范；
- Receipt 查询返回 RPC 错误；
- Receipt 返回 null；
- Receipt 的 BlockHash 与规范链不一致；
- 确认数不足；
- 上述不确定情况恢复时不得生成第二笔不同 Hash / 新 Nonce 的业务交易。

### P3：所有 Journal 持久化错误必须受到处理

**代码位置：** `internal/escrow/evm_rpc.go`

在 `reconcileSignerLocked`、`recoverManagedTxLocked`、`waitAndRecordLocked` 等流程中，存在多处 `_ = j.Put(rec)`。

问题：Journal 状态写盘失败后，流程可能继续返回正常结果，导致磁盘记录仍是 UNKNOWN/BROADCAST，而调用方误以为终态已经可靠保存。

**修改要求：**

1. 逐处审查所有忽略的 `j.Put` 错误。
2. 任何成功返回之前，必须确保相应终态记录已成功持久化。
3. 若链上已经确认，但 CONFIRMED 写盘失败，应返回带 TransactionHash 的明确错误；不能把链上已执行误说成交易失败，也不能声称 Journal 已确认落盘。
4. 保留原始 UNKNOWN 记录，确保重启后可按原 Hash 恢复。
5. 为持久化失败定义可识别的错误上下文，包含 RequestID、TransactionHash、当前链上状态和失败阶段；禁止记录私钥或完整 RawSignedTransaction。
6. 检查临时文件写入、file Sync、atomic rename、父目录 Sync 的错误路径。

**建议测试：**

- 模拟 UNKNOWN 写入失败：禁止广播；
- 模拟 BROADCAST 更新失败：保留可恢复的 UNKNOWN 记录；
- 模拟链上已经成功但 CONFIRMED 写入失败：错误中保留原 Hash，重启后能够重新核验；
- 模拟 REVERTED 写入失败：不能把失败交易报告为成功；
- 所有故障测试检查链上余额/状态没有被重复修改。

## 2. Buyer 买券交易的恢复缺口：单独补齐

**代码位置：**

- `internal/escrow/evm_backend.go`：`BuyVoucherBatchOnChain`
- `internal/escrow/evm_rpc.go`：`SendTx` 与 `SendManagedTx`

当前 `BuyVoucherBatchOnChain` 调用普通 `SendTx`，而普通 `SendTx` 不使用持久化 Journal。它是 Buyer 直接调用合约的交易，不是 VVA 的 `onlyVva` 操作。

若 Buyer 买券交易已经广播但客户端超时，客户端可能不知道批次是否已购买。若重新生成新的 BatchID 再提交，可能造成重复扣除 Buyer 虚拟积分。

**建议实现方向：**

- 将 Buyer 的 `buyVoucherBatch` 也纳入持久化原始交易恢复机制。
- 为一次购买提供稳定 RequestID；可使用规范化的 `chainID + buyerAddress + batchID` 派生，或由调用方显式传入。
- PayloadHash 至少绑定 Buyer 地址、KeyID、Count、BatchID、Commitment、合约地址和 ChainID。
- 重试同一 RequestID、同一参数时恢复原交易；相同 RequestID 不同参数时拒绝。
- Buyer 原始签名交易的 Journal 必须在 Buyer 所在客户端的受限目录持久化，不要把 Buyer 私钥迁入 VVA 服务。
- 对 Buyer 签名账户也要考虑跨进程并发 Nonce 互斥；现有 VVA flock 不能自动保护 Buyer 账户。
- RawSignedTransaction 可被广播，仍需按敏感交易材料保护，文件权限应为 0600、父目录 0700。
- 不要把部署合约的临时交易与运行期 Buyer 业务交易混为一谈。

**测试至少包括：** 广播前崩溃、节点已收到但 RPC 超时、交易已上链但客户端超时、重启重试、同参数重复、参数冲突、没有重复扣款、不同 Buyer 账户互不冲突。

若该项需要单独设计 Buyer 端存储接口，可先提交设计与测试计划，不要把 Buyer 私钥或交易日志擅自搬进 escrowd。

## 3. 其他需要核查但不应扩大本轮范围的事项

1. `scanOnChainRegisteredKeyIDs` 的 checkpoint 保存错误目前被忽略，需要按 P1 要求处理。
2. 启动时 `ReconcileSignerJournal` 的 best-effort 调用是否吞掉 RPC 错误，应检查是否会让服务在交易状态未知时误报 Ready。
3. `SendTx` 除 Buyer 买券外还被部署流程使用。部署是一次性操作，至少应在部署脚本中保存交易 Hash、部署区块和部署后合约身份信息；不要为了统一接口而破坏 Foundry 部署流程。
4. Base Sepolia 目标链必须明确为 ChainID 84532。当前通用非本地链校验“要求显式 ChainID”不等于“强制 Base Sepolia 84532”。若 EVM-3 只支持 Base Sepolia，应在公网部署入口强制 84532；若要保留其他 EVM 网络，必须显式区分网络 profile，不能把任意非本地链默认为 Base Sepolia。
5. 公网部署必须提供有效 DeployBlock。不能因 DeployBlock 缺省为 0 而从创世区块扫描。Manifest、RPC、ChainID、Contract CodeHash、SCOPE、Admin、VVA 必须相互一致。
6. RPC 429/5xx 是暂时性错误；确定性合约 revert 不应无限重试。不要改变已经正确的退避分类。

## 4. EVM-3B 验收命令和验收报告

修复后至少执行并记录：

```bash
gofmt -w <本阶段实际修改的Go文件>
go test -race -count=1 ./internal/escrow
go test -race -count=1 ./cmd/escrowd
go test ./...
go build ./...
go vet ./...
bash scripts/run_evm1_anvil_smoke.sh
PADDING_MODE=fixed bash scripts/run_scheme_a_e2e.sh
```

还要单独确认 EVM-3B 新测试确实运行，而不是被条件跳过：

```bash
go test -race -count=1 ./internal/escrow -run '^TestEVM3B_'
```

Agent 最终报告必须包含：

- 修改文件精确清单；
- 每个 P1/P2/P3 问题的修复方式；
- 新增测试名称及测试的故障注入点；
- 完整命令、退出码、通过/失败/跳过数量；
- `git status --short`、`git diff --check`、相关文件 diff；
- 明确说明没有修改 Solidity 合约，或列出任何合约改动及理由；
- 仍未覆盖的故障窗口和限制。

不要执行 reset、clean、checkout、stash、rebase、commit 或 push。仓库有大量既有未提交/未跟踪文件，禁止清理或覆盖与本任务无关的内容。

---

## 5. 本地 Anvil 测试：不需要 RPC 注册、不需要真实钱包

这是用户应该首先使用的方式。Anvil 是 Foundry 提供的本地 EVM 节点，会创建预充值开发账户；它只在本机运行，不需要 Base RPC、第三方 API Key 或水龙头。官方文档说明默认会创建 10 个开发账户并为其预充值。默认账户是公开已知开发密钥，只能用于本地，不可用于公共测试网或任何真实资产。

### 5.1 已有一键测试

项目已有：

```bash
bash scripts/run_evm1_anvil_smoke.sh
```

该脚本会启动临时 Anvil，部署合约，并用本地测试账户跑 Solidity 账本生命周期。它会结束本次临时节点；它不是常驻服务启动器，也不等同于完整的 Go VVA 浏览器操作流程。

Go 故障注入和 HTTP 启动测试由 Go 测试自动启动 Anvil：

```bash
go test -race -count=1 ./internal/escrow ./cmd/escrowd
```

### 5.2 希望 Agent 新增真正易用的常驻本地开发脚本

新增 `scripts/dev_evm_local.sh`（或等价命令），实现：

1. 检查 Go、Foundry 的 forge/anvil/cast 是否可用。
2. 在本机 loopback 启动 Anvil，固定 ChainID 31337。
3. 使用本地 Anvil 开发账户部署 `DVPNVoucherTreasury`。
4. 自动读取 Contract Address、DeployBlock、Runtime CodeHash、Admin、VVA。
5. 自动写出本地 deployment manifest；生成文件必须放在项目 git 忽略的开发数据目录，不得覆盖用户文件。
6. 在独立的本地目录启动 escrowd，显式设置 `-key-dir` 和 `-evm-data-dir`。
7. 首次运行才传 `-evm-init-keyset`；重启时复用原 KeySet，不得自动生成新 KeySet。
8. 绑定 `127.0.0.1`，设置开发 Admin/User Token，并打印本地 UI/API 地址。
9. 提供清晰的 stop/restart/status 操作，记录 PID，避免杀掉用户其他 Anvil 进程。
10. 不要使用危险的宽泛 `rm -rf`；只允许清理脚本自己创建且有标记的临时目录。

本地已有脚本中的 Anvil 测试账户可继续使用，但这些私钥公开写在测试脚本中，只能在 Anvil 使用：

- Admin：`0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266`
- VVA：`0x70997970C51812dc3A010C7d01b50e0d17dc79C8`
- Buyer/Alice：`0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC`

不要把上述 Anvil 私钥发送到 Base Sepolia，也不要导入任何真实钱包。

---

## 6. Base Sepolia 测试网：用户不需要先购买 RPC 服务

### 6.1 RPC 地址

可以先使用 Base 的公共 HTTP RPC：

```text
https://sepolia.base.org
Chain ID: 84532
Explorer: https://sepolia.basescan.org
```

这个地址不需要申请 API Key 或创建 RPC 服务商账户。公共 RPC 有速率限制，适合轻量测试，不应当作生产节点。如果后续遇到 429 或历史日志扫描限流，再申请 Alchemy / OnFinality 等供应商的测试网 endpoint；那是后备方案，不是启动前置条件。

### 6.2 测试账户如何创建

公共测试网不能使用 Anvil 内置的公开开发密钥。需要创建独立、一次性的测试账户：

| 账户角色 | 用途 | 是否需要 ETH Gas |
|---|---|---|
| Deployer | 部署 Solidity 合约 | 是 |
| Admin | 发放合约内虚拟测试积分、管理权限 | 是 |
| VVA | 注册 KeySet、兑换 Grant、结算和退款 | 是 |
| Buyer | 直接调用合约购买 Voucher Batch | 是 |

四个角色建议互相独立。当前合约部署脚本至少强制 Admin 与 VVA 不同；不要把 Deployer、Admin、VVA、Buyer 混成一个账户来做角色隔离测试。

**建议 Agent 新增 `scripts/create_evm_test_accounts.sh`：**

- 为上述四个角色生成随机账户；
- 只用于 Base Sepolia 测试；
- 将地址和私钥写入项目忽略的本地 secrets 目录；
- 目录权限 0700、文件权限 0600；
- 终端只显示地址，不打印私钥；
- 若文件已经存在，默认拒绝覆盖；
- 提供明确的备份提示；
- 不把密钥写入 Git、日志、README 或部署 Manifest。

可使用 Foundry 的 `cast wallet new` 生成随机账户；也可实现一个小型 Go helper。注意当前 `Deploy.s.sol` 和 `escrowd` 接收原始私钥环境变量，因此脚本需要给出安全的本地解锁/加载方式，不能假装目前已经支持直接读取加密 keystore。

### 6.3 如何获取测试 ETH

测试账户需要的是 Base Sepolia 测试 ETH，只用于支付部署和交易 Gas，不是合约里的虚拟积分。

可先尝试 Alchemy Base Sepolia Faucet：  
https://www.alchemy.com/faucets/base-sepolia

当前页面说明其可向符合资格的钱包每 24 小时申请 0.1 Base Sepolia ETH，且无需 Alchemy 账户；但领取资格要求该钱包在 Ethereum Mainnet 至少有 0.001 ETH，并有足够的主网交易活动。因此它不一定适合完全空白的新钱包。若不满足，可查看 Base 官方 Get Funds 页面列出的 Coinbase Developer Platform / thirdweb 等替代水龙头；其中 CDP Portal 需要先注册并登录 CDP 账户。水龙头额度和资格规则可能变化，不能保证每次申请都成功。

简单方式：

1. 生成 Deployer、Admin、VVA、Buyer 四个地址。
2. 在水龙头页面分别提交需要 Gas 的地址，或先为 Deployer 领到测试 ETH，再由 Deployer 向其他测试账户转少量测试 ETH。
3. 用区块浏览器或 `cast balance` 确认余额。
4. 不够再补领测试 ETH；不要用真实资产充值。

### 6.4 部署与启动应当由脚本完成

Agent 应新增 `scripts/deploy_base_sepolia.sh` 和 `scripts/run_evm_base_sepolia.sh`，避免用户手工拼十几个环境变量：

- 部署脚本从受限 secrets 配置加载 Deployer/Admin/VVA；
- 在广播前检查 RPC 返回 ChainID 必须为 84532；
- 检查 Admin/VVA 不同；
- 使用 `contracts/script/Deploy.s.sol` 部署；
- 读取链上 Runtime CodeHash、SCOPE、Admin、VVA；
- 记录部署交易 Hash、DeployBlock、BlockHash；
- 自动生成部署 Manifest；
- 对 Manifest 再执行一次在线核验；
- 服务脚本使用 `-evm-rpc`、`-evm-chain-id 84532`、`-evm-manifest`、`-key-dir`、`-evm-data-dir`，并加载 VVA/Admin 私钥；
- 明确传入 DeployBlock，不能从 0 开始扫描；
- 服务默认只绑定 `127.0.0.1`，不暴露在公网；
- 用户的 Buyer 钱包/私钥留在 Buyer 客户端，不要塞进 VVA 服务。

不要在没有用户确认的情况下部署或广播到 Base Sepolia。首次部署需要明确列出将使用的地址、链 ID 和合约地址供用户检查。

---

## 7. 运行方式与 UI 设计

### 7.1 当前有什么

当前入口是命令行服务 `cmd/escrowd`，默认监听 `127.0.0.1:17600`。HTTP 层已经有：

- `GET /status`
- `GET /v1/offerings`
- `GET /v1/account/balance`
- `POST /v1/admin/credits/issue`
- `POST /v1/credits/deposit`
- `POST /v1/vouchers/mint-batch-item`
- `POST /v1/grants/redeem`
- `POST /v1/grants/recover`
- `POST /v1/receipts/settle`
- `POST /v1/refunds/grant`
- `POST /v1/refunds/voucher`

EVM 争议接口仍不支持，不能在 UI 上伪装成可用能力。Buyer 直接购买 Batch 当前是 Go 方法 `BuyVoucherBatchOnChain`，不是现成的 escrowd HTTP 路由。当前没有现成的浏览器管理 UI。

### 7.2 UI 总体方案：一个本机 Operator Console

推荐做一个轻量 Web UI，而不是先引入大型前端框架、数据库或新的中心服务：

- 由 `escrowd` 同源提供 `/ui` 页面；
- 第一版用普通 HTML/CSS/JavaScript，静态资源可用 Go embed；
- UI 只调用现有 HTTP API；
- 默认只监听 loopback；
- UI 不保存 Admin/VVA 私钥，也不在浏览器里生成或托管 VVA 签名密钥；
- Admin Token 由操作者手动输入，只保存在当前页面内存，不写 localStorage；
- 每个写操作都展示参数、要求确认，并携带稳定 Idempotency-Key；
- 操作完成后展示交易 Hash、状态和 BaseScan 链接；
- UI 的状态必须来自 API/RPC，不允许用前端假数据标记交易成功。

### 7.3 页面结构

**顶部状态栏**

```text
Scheme A Operator Console
[网络: Anvil 31337 / Base Sepolia 84532]
[RPC: Connected] [Contract: Verified] [VVA: Ready]
```

网络身份必须突出显示。Base Sepolia 与 Anvil 使用不同颜色/文案，避免把本地账户或配置误发到公网。

**页面一：总览 Dashboard**

显示：
- 当前 backend 模式：Local Go / Anvil / Base Sepolia；
- RPC 连接与 ChainID；
- 合约地址、CodeHash、SCOPE、Admin、VVA 核验状态；
- 当前 KeySet：ACTIVE / RETIRED / REVOKED、有效期；
- KeySet 扫描 checkpoint 与缺失密钥告警；
- Journal 中 UNKNOWN / BROADCAST / CONFIRMED / REVERTED 数量；
- 最近操作及交易 Hash。

**页面二：账户与虚拟积分**

- 输入 EVM 地址；
- 查询该地址的合约内虚拟积分余额；
- Admin 输入发放对象和金额；
- 确认框展示账户、金额和 RequestID；
- 发放后显示交易状态、余额和浏览器链接；
- 普通用户区域不能出现 Admin 发放按钮。

**页面三：KeySet**

- 展示当前与历史 KeySet；
- 展示 ACTIVE / RETIRED / REVOKED；
- 展示本地私钥是否匹配链上指纹；
- 展示 PENDING / REGISTERED；
- 提供恢复指导与错误原因。
- 第一版不允许前端直接读取或导出私钥。

**页面四：交易记录**

- 列出 RequestID、OperationType、Signer、Nonce、TransactionHash、状态、区块号；
- UNKNOWN/BROADCAST 应显示“待确认/恢复中”，不能显示成功；
- Reverted 显示失败原因；
- 点击交易 Hash 打开 BaseScan 或本地 Anvil 交易详情；
- RawSignedTransaction 不展示、不复制、不返回浏览器。

**页面五：Demo 向导（第二阶段）**

按真实业务顺序引导：
1. Buyer 获得虚拟积分；
2. Buyer 钱包直接购买 Voucher Batch；
3. 客户端生成/盲化 Voucher；
4. VVA 对盲化消息签名；
5. 客户端反盲化并验证；
6. Redeem Voucher 获取 Grant；
7. 生成双签 Receipt 并提交结算；
8. 查询 Relay 余额和最终账本守恒。

这里有一个重要实现缺口：Buyer 买 Batch 是客户端直签交易，盲化/反盲化流程也需要现有 Go 客户端逻辑。因此第二阶段 UI 不能只靠目前的 escrowd API 拼出来。先设计一个本地 Demo Runner / Go HTTP facade，明确 Buyer 钱包签名边界；不要把 Buyer 私钥交给 escrowd。

### 7.4 UI 分两期做

**UI-1（推荐先做）：Operator Console**
- Dashboard；
- 账户余额查询；
- Admin 发放虚拟积分；
- KeySet 状态；
- Transaction Journal 查看；
- RPC / 合约身份状态；
- 操作 Hash 和浏览器链接。

这一期主要复用现有 API，只需要补充受 Admin 认证的只读状态接口和安全的 Journal 查询接口。

**UI-2：完整业务演示向导**
- Buyer 钱包连接与直接链上购买；
- Go 客户端盲签流程；
- Redeem / Receipt / Settlement / Refund 的串联；
- 演示数据和真实交易状态一致。

不要把 UI-2 的完整流程塞进 UI-1，否则会因 Buyer 签名与盲签客户端边界而让第一版拖得太久。

---

## 8. 建议 Agent 的实际执行顺序

1. 先完成第 1 节 P1/P2/P3 三项修补与相应故障测试。
2. 单独提交 Buyer 买券交易 Journal 的接口与恢复设计；确认后实施。
3. 跑 EVM-3B 和全仓库测试，提交精确文件清单、diff 与结果。
4. 新增本地 Anvil 一键常驻启动/停止脚本，先让用户完全不需要 RPC Key 就能运行。
5. 新增 Base Sepolia 测试账户生成、部署、启动脚本；默认只生成配置，不自动广播部署交易。
6. 先做 UI-1 Operator Console，等本地 Anvil 流程稳定后再做 UI-2。
7. 最后才进行 Base Sepolia 部署和真实网络业务流水验收。

**本任务不允许：** 修改 Solidity 合约来绕过 Go 侧问题；把测试 ETH 说成真实资产；把虚拟积分说成 ETH；把链下 VVA 验签说成链上 trustless 验证；把 Anvil 测试说成 Base Sepolia 测试；把本地测试私钥用于公共网络。

## 9. 参考资料

- Base 网络信息 / Base Sepolia ChainID 与公共 RPC：<https://docs.base.org/base-chain/quickstart/connecting-to-base>
- Base Sepolia 公共 RPC：<https://sepolia.base.org>
- Base Sepolia 区块浏览器：<https://sepolia.basescan.org>
- Alchemy Base Sepolia Faucet：<https://www.alchemy.com/faucets/base-sepolia>
- Foundry Anvil：<https://www.getfoundry.sh/anvil/index.html>
- Foundry Cast Wallet：<https://www.getfoundry.sh/reference/cast/cast-wallet-new/>
