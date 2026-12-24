# dVPN-Sim 阶段交接文档（Scheme A + EVM-2 历史基线）

> **最新入口提示（2026-12-23）**：本文件记录 2026-12-19 的 Scheme A / EVM-2 底层协议与合约交接背景。关于最新的 **五节点 5 选 3 演示台、多用户端到端收件箱、默认自动结算、独立退款再消费、10 个底层漏洞修复以及实验报告初稿**，请直接阅读最新交接文档：[EVM_LOCAL_FIRST_NO_EXTERNAL_ETH_HANDOFF.md](EVM_LOCAL_FIRST_NO_EXTERNAL_ETH_HANDOFF.md)。

- **更新日期**：2026-12-19（2026-12-23 增补最新入口指引）
- **仓库路径**：`/home/520zyp/Downloads/network_project/dvpn-sim`
- **Git 状态**：分支 `main`，HEAD `705a812`（工作树含本轮及历史未提交改动；**禁止未经用户批准执行 commit / push / reset / clean / checkout**）
- **定位说明**：本文件是当前最新主线交接入口，记录隐私路由（P0–P3）、逐跳计量（P4 / Stage A–C）、Scheme A（盲签代金券 + 托管 Escrow/VVA + D-1 ~ D-9.1）以及链上账本原型（EVM-1 / EVM-1.1 / EVM-2）的真实落地状态与 EVM-3 下一步路线。`docs/HANDOFF.md`、`docs/AUDIT_INVENTORY.md`、`docs/STAGE4B_STAGE5_HANDOFF.md` 等属于早期旧阶段资料，不得覆盖本文件与当前源码事实；`AGENTS.md` 与 `README.md` 尚未同步到 Scheme A 主线，阅读时以本文件及当前源码为准。

---

## 1. 一句话总结当前进度

**第一步（Go 版 Scheme A 链下收尾）与第二步（Solidity 最小虚拟积分账本 EVM-1/1.1 + Go 无外部依赖 EVM 接入 EVM-2 + 部署前关键缺陷修复）均已完成并在本地 Anvil 与真实 Linux 虚拟网卡环境验证通过。**

三步总路线当前位置：

1. ~~**第一步：完成 D-9 / D-9.1**~~（**已完成**）—— Go 版 Scheme A 钱包、预写日志、幂等兑换、批量收据 WAL 落盘、签名归档确认与防静默丢弃上限。
2. ~~**第二步：最小链上原型与 Go 接入（EVM-1 / 1.1 / 2）**~~（**已完成**）—— 完成单合约虚拟积分托管账本 `DVPNVoucherTreasury.sol`、纯 Go EVM 客户端与 `TreasuryBackend` 双后端抽象，在本地 Anvil 打通真实 Go 盲签、批次购买恢复、无状态 Grant 重建（兼容密钥轮换）、真实双签收据结算、退款地址强绑定与资金守恒，并修复了确认重组、RSA 密钥自动恢复、权限隔离与启动验真等缺陷。
3. **第三步（下一步）：EVM-3 可靠化收尾与 Base Sepolia 测试网部署** —— 补齐精简版交易持久化日志、增发积分幂等、单进程文件锁与缺失密钥告警后，将**同一份未改动业务逻辑的合约**部署到 Base Sepolia（Chain ID `84532`），演示可在公共区块浏览器查验的完整流水。

---

## 2. 当前系统整体架构

### 2.1 隐私数据面（Stage P0–P3，已稳定，后续不要随意改动）

```text
2-of-3 DKG + AS 委员会签名目录 (RelayDirectory)
  -> 级联 Neff Shuffle + 盲化加密路由信封 (无明文 matrix.json)
  -> 客户端解封拿到 3 张 HopTicket (Entry / Middle / Exit)
  -> 客户端 TUN -> TLS 1.3 + ECH + 证书固定 (matrixgate)
  -> 3 跳递增 PFS 握手 (独立跳本地 CircID) + 3 层 AES-256-GCM 洋葱转发 (UDP)
  -> Exit TUN -> 目标 HTTP
```

### 2.2 计量与匿名支付面（双账本后端：默认 Local JSON / 可选 EVM 合约）

Go 侧保留全部密码学与网络协议（RFC 9474 RSA 盲签、Ed25519 兑换/退款授权、LinkGrant 签发、双签 LinkReceipt 验证、洋葱逐跳计量与批量 JSONL WAL）；账本层通过 `TreasuryBackend` 支持无缝切换本地文件账本与以太坊合约账本：

```text
[离线充值与批量购券（EVM 模式）]
  管理员增发测试积分（仅 Admin 权限） -> 用户账户余额
  客户端本地先写 0600 批量购券日志（存去盲秘密与盲化指纹）
  -> 用户自己钱包直调合约买券包：用户账户余额 -> 发券准备金，链上锚定批次承诺指纹
  -> 客户端向 Go VVA 逐张申领盲签：VVA 查链核对买家、张数、批次指纹与单项摘要后返回确定性盲签
  -> 客户端去盲写入 0600 离线钱包

[电路建立与匿名兑换锁仓（发生在双签收据之前）]
  客户端只用离线钱包，经洋葱加密送出盲券 + 定向兑换授权给中继
  -> 中继匿名找 Go VVA 兑换（链上不把买券批次与券编号关联）
  -> Go VVA 验 RSA 盲签 + Ed25519 授权后，由 VVA 权限调用合约：
     拉黑券编号防双花，资金从 发券准备金 -> 该链路专属锁仓，锁定上限/单价/宽限期，事件记录重建元数据（不含 peerPub）
  -> 中继可零 Gas 只读查链确认锁仓真实存在，再放行转发流量

[逐跳转发与双签收据]
  按逐跳加密帧字节数独立计量：AEAD 验真 -> 接收方硬性拦截超额/过期
  -> 接收方签累计确认回执 -> 发送方补签生成双签收据 -> 批量追加 JSONL WAL 并 Sync -> 集中发签名确认

[增量结算与过期退款]
  中继交最新双签收据 -> Go VVA 验双签 -> 合约自算（新增字节 x 锁定单价）：锁仓 -> 中继收益（按 Ed25519 公钥记账）
  -> 精确重放幂等不重复付款；冲突/旧号/倒退/超额/过宽限期一律拒绝
  严格超过 有效期 + 宽限期 后（与结算窗零重叠）：
  -> 客户端凭券专属私钥签名指定以太坊收款地址 -> Go VVA 读取链上保存的临时公钥验签 -> 合约退回剩余锁仓
  未兑换闲置盲券（过期/退役仍可退，撤销不可退）-> 拉黑编号后从准备金退回指定地址
```

核心资金守恒关系在合约每次动账后实时硬断言：
`用户账户余额 + 发券准备金 + 链路锁仓 + 中继收益 = 系统总发行测试积分`

---

## 3. 已完成模块与核心文件索引

| 模块 | 核心路径 | 当前能力 |
|---|---|---|
| **私密路由 (P1)** | `internal/privroute/`、`cmd/matrixlab/privroute_cmd.go` | 2-of-3 AS 签名目录、级联 Neff Shuffle、盲化路由信封、防重放 HopTicket（支持重启持久化） |
| **3 跳洋葱电路 (P2–P3)** | `internal/onioncircuit/`、`cmd/matrixlab/onion_cmd.go` | 递增 PFS 握手、3 层 AES-256-GCM 封装/解封、固定/概率 Padding、电路过期与空闲后台回收 |
| **逐跳三层计量与 WAL (P4 / D-9.1)** | `internal/onionmeter/`、`internal/onioncircuit/meter_wire.go`、`receipt_batcher.go` | Layer-1 锁仓额度与锁定单价、Layer-2 动态信用窗口、Layer-3 累计双签收据；批量 JSONL 收据 WAL（自动截断修复残缺尾部）+ 热点缓存回查 WAL |
| **盲签代金券与购券/兑换日志** | `internal/blindvoucher/blind.go`、`wallet.go`、`mint_journal.go` | RFC 9474 确定性 2048-bit RSA-PSS 盲签；客户端 0600 兑换预写日志与 **0600 批量购券预写日志**（保存去盲秘密与批次指纹，支持中断幂等恢复） |
| **本地托管与 VVA HTTP 服务** | `internal/escrow/escrow.go`、`keystore.go`、`http.go`、`cmd/escrowd/main.go` | 本地 JSON 资金守恒账本（默认模式，已修补裁决后防双付、禁止过宽限期开争议、禁止匿名无半签收据冻结退款）；`KeyStore` 支持外部密钥目录与枚举恢复；`escrowd` 支持本地与 EVM 双后端启动，EVM 模式下分离管理员增发接口并禁止重启自动建新 KeySet |
| **EVM 智能合约 (EVM-1 / 1.1)** | `contracts/src/DVPNVoucherTreasury.sol`、`contracts/script/Deploy.s.sol`、`contracts/test/` | 零外部依赖单合约虚拟积分账本（无 ERC-20、无 ETH 托管）；`onlyVva` + 用户直调买券包 + `onlyAdmin` 治理；KeySet 含 `notBefore`/`expiresAt` 与轮换/撤销；核销事件含重建字段（含 `issuerPub`，不含 `peerPub`）；部署脚本在非本地链强制管理员与 VVA 角色分离 |
| **Go EVM 适配层 (EVM-2 + 修复)** | `internal/escrow/backend.go`、`evm_rpc.go`、`evm_backend.go`、`evm_anvil_test.go` | 零新增第三方依赖的纯 Go secp256k1 EIP-155 签名、RLP、静态 ABI 编解码、Solidity 自定义错误映射与代理旁路 JSON-RPC 客户端；启动强制校验 ChainID、合约字节码与链上 VVA/Admin 角色；启动自动从 KeyStore 恢复并核对 RSA KeySet；先落盘私钥再上链登记；多区块确认 + 区块哈希重组核对 + 指数退避；无状态从链上事件重建 17 字段 LinkGrant（兼容 Ed25519 密钥轮换）；严格余额查询透传 RPC 错误；中继只读链上锁仓核验 |
| **演示与回归脚本** | `scripts/run_evm1_anvil_smoke.sh`、`scripts/run_scheme_a_e2e.sh`、`scripts/run_p2p3_onion_e2e.sh`、`scripts/run_matrix_dist.sh` | 覆盖 Foundry 合约验证与本地 Anvil 4 角色全流程，以及真实 Linux netns + TUN + TLS/ECH 3 跳洋葱回归 |

---

## 4. 必须诚实认知的信任边界与已知限制

后续开发与写报告/答辩时，**不要夸大以下边界**：

1. **防双花与混合信任模型（非完全去信任）**
   - 接入 EVM 合约后，防双花（Nullifier 黑名单）和全局资金守恒由区块链共识维护，**不再怕单机本地状态文件回滚或写坏**；且用户未花账户余额只能由用户自己钱包动用，VVA 无法挪用。
   - 但 RSA 盲签验证、客户端兑换/退款授权验证和双签收据验证仍在链下 Go VVA 完成，合约信任 `onlyVva` 提交的已验状态转移。因此 VVA 私钥仍是信任边界的一部分，靠“用户余额隔离 + 管理员暂停开关 + 角色可轮换 + 链上准备金硬守恒”约束风险。
2. **第一版刻意省略链上争议仲裁的经济后果**
   - `DVPNVoucherTreasury.sol` v1 不含链上争议状态机，EVM 后端对争议接口明确返回不支持（HTTP `501`）。
   - 链上只认双签收据结算；若下游拒签，上游中继拿不到未确认窗口的费用，到期加宽限期后剩余锁仓退给客户端。传输层信用窗口只限制最大未确认敞口，不能替代仲裁。
3. **批次承诺定位**
   - 链上 `buyVoucherBatch` 锚定整批盲化消息的指纹并约束总准备金，但逐位置的盲签核对由 Go VVA 执行（核销阶段绝不把 `batchId` 与 `nullifier` 关联以保护匿名性）；不宣称合约在链上执行 RSA 盲签。
4. **不证明物理交付 & 接收方待确认回执仍在内存**
   - 双签收据只证明逐跳加密帧的接收与转发，不证明 Exit 把明文内容送达公网目标服务器。
   - 发送方收据已批量落盘 JSONL WAL，但接收方暂存的未确认旧回执仍在内存中。
5. **链上公开元数据关联风险**
   - 盲签切断了买券账号与用券链路的密码学直接关联，但链上的买券时间、核销时间、金额与退款地址均公开。若把余款退回买券的同一个地址，或买券后立刻建路，仍可能遭受时间/金额关联分析；需结合提前囤券、使用全新退款地址与延迟结算缓解。

---

## 5. 本地运行环境与已验证基线

### 5.1 环境现状
- **系统**：Linux，具备 `/dev/net/tun`、`unshare -Urnm`、`/usr/bin/openssl`、`/usr/bin/python3`、Go `1.27.4`。
- **链上工具链**：本机已安装 **Foundry v1.11.0**（`forge` / `anvil` / `cast` 位于 `~/.foundry/bin`），合约编译使用 Solc `0.8.24` 且零外部依赖。
- **关键注意事项**：
  - 跑 Go 命令和脚本时需加 `umask 0022`（避免 `cmd/dkgd` 权限检查失败）。
  - 宿主机可能带有 `http_proxy`，脚本与 Go 客户端均已对本机连接绕过代理（`Proxy: nil` / `unset http_proxy`）。

### 5.2 最近一次验证基线（2026-12-19，全部通过）

```bash
# Solidity 合约与本地 Anvil 4 角色全流程验证
bash scripts/run_evm1_anvil_smoke.sh

# Go 编译、静态检查与核心包竞态验证（含真实 Go->Anvil 端到端集成与启动/恢复/权限回归）
umask 0022 && go build ./... && go vet ./...
umask 0022 && go test -race ./internal/blindvoucher ./internal/escrow ./internal/onionmeter ./internal/onioncircuit

# 全仓库 Go 回归与真实 Linux 虚拟网卡 Scheme A 端到端验证
umask 0022 && go test ./...
umask 0022 && PADDING_MODE=fixed bash scripts/run_scheme_a_e2e.sh
```

---

## 6. 下一步实施指南（EVM-3：公共测试网可靠化与 Base Sepolia 部署）

> 详细背景审查记录参见 `docs/GPT.md`（EVM-3 Design v2）；**原则上不改动 `DVPNVoucherTreasury.sol` 业务合约本体**。

### 6.1 已在 2026-12-19 提前修完的 EVM-3 前置项
- KeyStore 枚举与启动自动恢复 RSA KeySet（核对链上公钥指纹与状态，排除撤销密钥）；
- KeySet 注册/轮换改为先落盘私钥再上链，EVM 模式禁止重启自动创建新 KeySet（新增显式 `-evm-init-keyset`）；
- ChainID 启动及每次签发前强校验、合约字节码与 `vva()`/`admin()` 启动核对；
- 交易确认修复（不再将查询区块高度失败误判成功）、区块哈希重组核对、指数退避与超时保留交易哈希；
- 权限模型隔离（EVM 模式新增 `/v1/admin/credits/issue` 并禁止普通用户 Token 增发测试积分）；
- 余额查询错误显式传播（不再静默返回 0）与充值回执事件读余额；
- `Deploy.s.sol` 非本地链强制管理员与 VVA 角色分离。

### 6.2 待与用户确认后落地的 EVM-3 剩余项
1. **精简版持久化交易日志 + 管理员增发积分幂等键**：
   - 建议采用 **4 状态（已广播 / 已确认 / 已回滚 / 未知待查）** 轻量化设计：广播前将请求唯一键、参数指纹、交易序号与已签名原始交易原子存盘（`0600`），网络超时或崩溃重启时先查原交易哈希、必要时原样重发同一笔已签名交易，彻底杜绝管理员增发积分因超时重试而重复入账。
2. **VVA 单写者进程文件锁**：
   - 使用文件锁防止同一 VVA 以太坊交易账户被两个 `escrowd` 进程并发使用导致交易序号冲突。
3. **启动缺失密钥主动告警**：
   - 启动恢复时顺手扫描链上 `KeySetRegistered` 事件核对活跃密钥清单；若链上存在活跃密钥而本地缺少对应私钥，主动报错/告警。
4. **Base Sepolia 正式部署与公开流水演示**：
   - 用户提供 Base Sepolia（Chain ID `84532`）RPC 与含少量测试 ETH 的独立角色账户（Deployer / Admin / VVA / Buyer）；
   - 通过 `Deploy.s.sol` 部署同一份合约并生成部署清单（记录 ChainID、合约地址、运行时代码哈希、Admin/VVA 地址、部署交易哈希）；
   - 用 Go `EVMTreasuryBackend` 跑通完整业务流（增发积分 → 买券包 → 盲签去盲 → 匿名核销锁仓 → 恢复 Grant → 双签结算与重放 → 过期退款 → 守恒核对），输出全部可在 Base Sepolia 区块浏览器公开查验的交易哈希。

---

## 7. 给下一位接手者的工程与沟通约定

- **严禁破坏的红线**：
  - 未经用户明确要求，绝不 `git push` / `git commit` / `git reset` / `git clean`；
  - 绝不删除或覆盖用户已有未跟踪文件；
  - 保留 UDP 传输（不迁 QUIC），不改动 P1–P3 隐私路由与 Onion 数据面；
  - 保持虚拟测试积分定位，不涉及真实法币或主网真实资产；
  - 不要把早期旧 Stage 1–5 结算架构（`chaind` / `NodeReport` / `linkmeter`）当成当前上链主线。
- **沟通偏好（务必遵守）**：
  - **优先用简洁、通俗的中文讲业务逻辑与设计取舍**，抛开冗长的函数名、变量名、结构体字段堆砌；
  - **除非用户主动要求，不要大段汇报测试名称与测试细节**；
  - 谈安全、隐私与防双花性质时务必**实事求是、交代前提与边界**，不做绝对化保证。
