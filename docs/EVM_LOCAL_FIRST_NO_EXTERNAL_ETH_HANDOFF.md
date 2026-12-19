# dVPN-sim 本地 EVM 开发与下一阶段（Client / Relay / Operator UI）交接文档

**最后更新：** 2026-12-19  
**项目性质：** 课程大作业 / 研究原型（`dvpn-sim` / Scheme A + EVM Treasury）  
**用途：** 交给下一个对话或工程 Agent，直接从当前已完成基线出发，推进 **Client 侧 UI、Relay 侧 UI、Operator 侧 UI 以及大作业一键演示闭环**。

> 核心原则：
> 1. **本地 Anvil 优先，零外部依赖**：全程使用本机 Anvil（ChainID `31337`）模拟链，不需要真实 ETH、水龙头、外部 RPC 或浏览器钱包。Base Sepolia 公共测试网仅作可选加分项，不是前置条件。
> 2. **面向大作业答辩与人类可读**：所有脚本、页面和文档都应简单直观、开箱即用，不做过度复杂的重型工程或难以运行的构建链。
> 3. **不破坏既有安全与隐私边界**：UI 不能把私钥放进浏览器，不能为了做演示绕过 Go VVA 的盲签验证或合约守恒校验。

---

## 1. 当前已完成基线（2026-12-19 实测通过）

上一阶段已全部收口并验证完成，**下一阶段不要重复返工**：

| 模块 | 状态 | 关键文件与说明 |
|---|---|---|
| **Solidity 账本合约** | 已完成并验过 | `contracts/src/DVPNVoucherTreasury.sol`、`contracts/script/Deploy.s.sol`（Foundry 10 个单测 + 64 runs / 2048 calls 状态不变量 fuzz 全过；如无明确必要不要修改合约） |
| **EVM-3B 可靠性收口（P1/P2/P3 + P2 Final Closure）** | 已完成并验过 | `internal/escrow/`（KeySet 一致快照扫描、4 态 TxJournal、`PreCommitFailure` vs `CommitDurabilityUnknown` 降级锁覆盖全部 Treasury 写入口、Receipt 核验与历史交易 `reconcile` 全路径统一返回 `TxRPCVerificationError` / HTTP `502 UNVERIFIED`）。共 **16 组** `TestEVM3B_*` + `-race` + 全仓库 `go test ./...` 全部通过 |
| **本地一键启动脚本** | 已完成并验过 | `scripts/dev_evm_local.sh`：一键拉起本地 Anvil (`31337`) + `forge create` 部署合约（不触碰 `contracts/broadcast/`）+ 写出完整 `deployment-manifest.json` + 启动 EVM 模式 `escrowd` + 支持 `--keep-state`（真正保存 `anvil-state.json` + `keys/` + `data/`）+ 目录标记防误删保护 + `env.sh` 零私钥。已实测跑通“启动 → 充值 → 链上买盲券 + RSA 盲签验签 → 关闭 → `--keep-state` 恢复（含余额/守恒/幂等/盲签复用）” |
| **数据面三跳洋葱 + TUN/netns E2E（文件账本模式）** | 已完成并验过 | `scripts/run_scheme_a_e2e.sh`（真实 Linux `unshare -Urnm` + TUN + 3 跳洋葱 + RFC 9474 盲签 + 自动续期 + 结算 + 退款；注意它目前用的是 `escrowd` 的本地 JSON 文件账本，尚未接 EVM 模式） |
| **Web UI（Operator / Client / Relay）** | **尚未实现（下一阶段核心目标）** | 目前没有任何可视化界面，所有操作只能靠命令行脚本和 `curl`/`cast` |

### 当前工作树与 Git 安全红线
- 分支：`main`，基线 HEAD：`705a812`；当前工作树约 182 项既有修改/未跟踪内容（含 `internal/escrow/`、`cmd/escrowd/`、`contracts/`、`scripts/dev_evm_local.sh`）。
- **严禁执行**：`git reset --hard`、`git clean`、`git checkout`/`switch`、`git stash`、`git rebase`、`git commit`、`git push`。不得清理或覆盖任何已有未跟踪目录和文件。

---

## 2. 先澄清：需要买 ETH 或连测试网吗？

**不需要。**

| 名称 | 用途 | 是否需要真实资金 |
|---|---|---|
| 本地 Anvil 预置测试 ETH | 本机模拟 EVM 交易 Gas（ChainID `31337`） | 否（Anvil 自动赠送，纯本机模拟） |
| 合约里的虚拟积分（Credits） | 本项目自己定义的余额、盲券储备、Grant 锁仓与 Relay 收入单位 | 否（不是 ETH，也不是 ERC-20） |
| Base Sepolia 测试 ETH | 仅在未来**可选**公链演示阶段支付 84532 测试网 Gas | 否（大作业当前阶段不需要做） |

---

## 3. 下一阶段核心任务：三角色 Web UI + EVM 全链路本地演示

用户明确提出：**作为课程大作业，只看终端字符非常累，需要清晰区分不同角色的 Web UI，尤其是 Client 侧和 Relay 侧的不同视角，同时要有清晰、无脑可跟着跑的操作与测试方式。**

### 3.1 三个角色的界面分工（清晰体现隐私与权限边界）

建议采用**轻量、零重型前端构建依赖**的方式实现（例如由 Go 直接内嵌或托管纯 HTML/CSS/原生 JS 页面，打开本机浏览器即用，不需要折腾复杂 Node/Webpack 工程；既可以放在不同本机端口，也可以提供清晰角色入口但**后端 API 严格按角色与数据权限隔离**）：

#### 1) Operator / Admin Console（运营与账本控制台）
- **定位**：给管理员/老师看整个系统的健康度、链上账本守恒和风控状态。
- **展示内容**：
  - 当前连接模式（Local Anvil `31337`）、合约地址、部署区块、合约是否暂停；
  - **资金守恒看板**：`总发行量 = 用户总余额 + 未用盲券储备 + Grant 锁仓 + Relay 总收入`（实时显示 `CONSERVED: true/false`）；
  - Active / Retired / Revoked `KeySet` 列表、TxJournal 状态（是否处于降级锁、最近交易状态）。
- **操作按钮**：
  - 给指定测试用户（如 Alice）发放测试积分（前端自动带 `Idempotency-Key`，演示幂等防重复入账）；
  - 暂停 / 恢复合约；
  - 一键刷新链上状态。
- **隐私边界**：Operator 能看全网总额和账号充值，但**看不到**用户发了什么流量、也无法把“谁买了盲券”和“哪张盲券换成了哪个 Grant”关联起来。

#### 2) Client UI（客户端视角）
- **定位**：给普通用户（如 Alice）用，管理自己的余额、盲券钱包、VPN 隧道连接和退款。
- **展示内容**：
  - 自己的账户地址与链上可用积分余额；
  - 本地盲券钱包：持有多少张未用盲券、每张面额、已用/已退数量；
  - VPN 连接状态：当前分配的 3 跳洋葱路径（Entry → Middle → Exit）、Padding 模式、已传流量、各跳 Grant 剩余额度与自动续期次数；
  - 一键测试结果（如通过 3 跳隧道访问测试页的响应与耗时）。
- **操作按钮**：
  - **购买盲券**：选择张数（如 2 张 / 5 张），由本机受控 Go 后端/Client 进程替本地开发账号（Alice）调用 Anvil `buyVoucherBatch` + `escrowd /v1/vouchers/mint-batch-item` 完成 RFC 9474 盲签并写入本地钱包（**私钥留在 Go 后端进程，绝不放进浏览器 JS**）；
  - **连接 / 发起测试流量**（可选对接真实 3 跳洋葱隧道或受控本地 Demo 隧道，须在界面上如实标明当前是否走了真实 TUN/netns）；
  - **申请退款**：对过期未用完的 Grant 余额或未使用的盲券一键退回至新的退款地址（展示匿名退款边界）。
- **隐私边界**：Client 只能看到自己的余额、钱包和连接，看不到其他用户数据或全网账本明细。

#### 3) Relay UI（中继节点视角）
- **定位**：给中继节点运营者看（支持分别查看 Relay 1 / Relay 2 / Relay 3，例如每节点独立状态页或节点切换器，但每个节点仅读取该节点自己的本地运行状态与链上收入）。
- **展示内容**：
  - 本节点标识（如 `relay-1` / `relay-2` / `relay-3`）、公钥（Ed25519 pub）、监听地址、是否出口节点（Exit）；
  - 实时统计：当前承载 circuit 数、收到的有效 Grant 数量、转发的前向/反向帧数与字节数、已签发的双签 Receipt 数量；
  - 本节点的链上收入余额（查询合约 `relayBalances(nodePub)`）与待结算金额。
- **操作按钮**：
  - **一键提交结算**：把本节点本地收到的双签 `LinkReceipt` 提交给 `escrowd /v1/receipts/settle`，实时看到链上 `relayBalances` 增长，再次点击演示**幂等不重复结算**。
- **隐私边界**：Relay UI **看不到**买家以太坊地址、看不到买家充值记录、看不到盲券批次，只能看到匿名 Grant、本跳密文流量统计和自己的收入。

### 3.2 需要补齐的一处后端小缺口（Client 侧 EVM 买券衔接）
当前代码盘点结论：
- `cmd/matrixlab/scheme_a_cmd.go` 里的 `buy-vouchers` 目前只调 `cli.MintBlindVoucher`（本地 JSON 模式专用接口）；
- EVM 模式下，用户必须先自己上链调用 `buyVoucherBatch(keyId, count, batchId, commitment)`，再向 `escrowd` 调用 `/v1/vouchers/mint-batch-item` 拿到盲签并解盲生成标准 `wallet.json`。
- `onion-relay` 和 `onion-client` 的兑换（`/v1/grants/redeem`）、结算（`/settle`）、退款（`/refund-grant`、`/refund-voucher`）已经走通用 `escrowd` HTTP 接口，可直接对接 EVM 模式的 `escrowd`。

因此下一阶段实施顺序建议为：
1. **步骤 1（打通 Client EVM 买券 + 状态暴露）**：
   - 给本地 Go 侧补齐 EVM 买券封装（支持在本地 Anvil 下走真实 `buyVoucherBatch` + `/v1/vouchers/mint-batch-item` + RFC 9474 解盲落盘标准 `wallet.json`）；
   - 给 `onion-relay` / `onion-client` 或轻量 Demo 协调器补上只读状态 HTTP JSON 接口（供 Relay UI / Client UI 拉取真实运行数据，不伪造数据）。
2. **步骤 2（实现三角色轻量 Web UI）**：
   - Operator UI（例如 `escrowd` 同源 `/ui` 或独立静态面板）：连真实 `/v1/admin/status`、`/v1/offerings`、`/v1/admin/credits/issue`、`/v1/admin/pause`；
   - Client UI：连本地 Client/Buyer 后端，展示余额、钱包、购买盲券、发流量、退款；
   - Relay UI：连本地 Relay 节点状态与结算接口，展示本跳流量/Grant/Receipt、一键结算、查看链上 `relayBalances`。
3. **步骤 3（大作业一键演示脚本 + 傻瓜式演示指南）**：
   - 保留现有 `scripts/dev_evm_local.sh`（单开本地 EVM + 合约 + `escrowd`）不被破坏；
   - 新增或扩展一键演示入口，启动后在终端直接打印 3 个可点击的本地浏览器 URL（Operator / Client / Relay）以及每一步在页面上点什么、会出现什么变化。

---

## 4. 当前已有的测试与运行方式（人话对照表）

下一阶段改动前后，均可按此表验证，**所有命令都在仓库根目录执行**：

| 想测什么 | 开几个终端 | 具体命令 | 这步干了什么 / 通过标志 |
|---|---|---|---|
| **1. 只跑自动化单元测试（最基础体检）** | 1 个终端 | `umask 0022 && go test -race -count=1 ./internal/escrow ./cmd/escrowd` | 自动拉起临时 Anvil 跑全部 EVM 单元 + 16 组 3B 故障注入测试；看到 `ok dvpn-sim/internal/escrow` 和 `ok dvpn-sim/cmd/escrowd` 即通过 |
| **2. 跑合约测试 + 一次性链上烟雾测试** | 1 个终端 | `umask 0022 && bash scripts/run_evm1_anvil_smoke.sh` | 跑 Foundry 合约单测/fuzz + 临时 Anvil 全生命周期脚本；看到 `OK: EVM-1 Anvil live smoke test passed` 即通过（注意：此脚本会清理 `contracts/broadcast/Deploy.s.sol/31337`） |
| **3. 跑真实三跳洋葱 + TUN 端到端演示（本地文件账本版）** | 1 个终端 | `umask 0022 && PADDING_MODE=fixed bash scripts/run_scheme_a_e2e.sh` | 在本机 Linux `netns` + 真实 TUN 网卡上跑完整 3 跳洋葱 + 盲券 + 自动续期 + 结算 + 退款 + 重启守恒；看到 `OK: Full Scheme A E2E passed` 即通过（当前使用本地文件账本，非 EVM） |
| **4. 长期挂起本地 EVM 环境供手动调试 / 后续 UI 连接** | 2 个终端 | **终端 1**：`bash scripts/dev_evm_local.sh --seed-alice 300000`（加 `--keep-state` 可跨重启保留数据）<br>**终端 2**：`source /tmp/dvpn-dev-evm/env.sh` 后执行终端 1 打印的 `curl` 命令 | **终端 1** 持续运行本机 Anvil + 已部署合约 + EVM 版 `escrowd`，不要关（想停按 `Ctrl-C`）；**终端 2** 用来查状态、充测试积分、买券调试 |

---

## 5. 下一阶段 Agent 的执行约束与验收标准

1. **先读源码再动手**：改代码前必须先读 `cmd/escrowd/main.go`、`internal/escrow/http.go`、`cmd/matrixlab/onion_cmd.go`、`cmd/matrixlab/scheme_a_cmd.go`、`scripts/dev_evm_local.sh`。
2. **禁止假数据 / 假流程**：UI 展示的余额、盲券、Grant、Receipt、守恒状态必须全部来自真实 `escrowd` / Anvil / `onion-relay` / `onion-client` 状态，不得写死 mock 数据糊弄展示。
3. **严格区分角色与隐私边界**：
   - 浏览器中**绝不保存** Admin / VVA / Buyer 私钥；
   - Relay UI 不得读取 Admin Token 或展示买家身份信息；
   - Client UI 不得展示全网其他用户的账本余额。
4. **保持现有成果不回退**：
   - 不改 `contracts/src/DVPNVoucherTreasury.sol`（除非经用户明确同意）；
   - 不破坏 `scripts/dev_evm_local.sh` 的目录防误删保护、`--keep-state` 持久化与 `env.sh` 零私钥约束；
   - 完成后必须实测：`go test -race -count=1 ./internal/escrow ./cmd/escrowd`、`go test ./...`、`go build ./...`、以及启动完整 UI 后在浏览器/HTTP 实测三个角色的全部核心操作。
5. **Base Sepolia 公共测试网**：继续保持**延后可选**，除非用户明确提出再单独开启，不得将其作为 UI 或大作业演示的前置依赖。
6. **汇报风格要求**：给用户汇报时务必**说人话**——写清楚开了几个终端、每个终端跑什么、浏览器打开哪几个网址、每个按钮点了之后后台发生了什么、屏幕上能看到什么变化。
