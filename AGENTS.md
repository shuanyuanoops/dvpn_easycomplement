# AGENTS.md

本仓库是一个 dVPN 课程/研究原型。先读本文件与 `README.md`，再读
`docs/EVM_LOCAL_FIRST_NO_EXTERNAL_ETH_HANDOFF.md` 与 `docs/SCHEME_A_EVM_TRUST_BOUNDARIES.md`。
不要按旧文档或函数名猜实现，始终以当前源码与测试为准。

## 1. 当前状态（基线：2026-12-25，`LabTreasury` v2）

主线（Scheme A 三跳洋葱 Lab）：

```text
client TUN
  -> TLS 1.3 + ECH + leaf pin -> matrixgate
  -> UDP -> entry -> middle -> exit (3-hop onion + 6-voucher metering)
  -> exit TUN -> local HTTP / HTTPS (Bob)
```

账本与审计：

```text
wallet buy vouchers -> LabTreasury (Anvil 31337, 2-of-3 owners + 2-of-3 validators)
  -> blind sign issuance -> anonymous redeem (per-voucher refund commitment)
  -> dual-signed cumulative receipts -> 2-of-3 validator settle / direct post-grace refund
  -> /auditor & /auditor/chain & dvpnctl inspect/explore (read-only RPC)
```

已完成：

- **托管账本合约（`contracts/src/LabTreasury.sol`）**：部署于本机 Anvil（链 ID `31337`），两组互不重叠的 2-of-3 门限（3 名管理人链上投票治理、3 名独立服务验证者双签兑换/结算/未兑换退款），支持节点质押/退出冷却、到期直退与 5 桶全局资金守恒；
- **盲签发券与独立钱包**：RFC 9474 RSA 盲签，`Salt` 嵌入逐券退款承诺；支持 `cmd/dvpnctl` 外部独立钱包自持买券与退款私钥，停服或暂停后仍可直接查链领回过期锁仓；
- **动态开放节点池与三跳洋葱**：2-of-3 DKG + Neff shuffle 选路、初始 5 个跨 AS 节点 + 独立第 6 节点通过 `dvpnctl relay` 质押与 UDP 挑战热加入/退出、三跳逐层洋葱加密、固定/概率 Padding、6 券出口回包联动公平计费；
- **端到端演示与角色隔离**：Alice ↔ Bob 同时支持 HTTP 与 HTTPS (TLS 1.3)，`/lab`、`/client`、`/dest`、`/relay/*`、`/auditor`、`/auditor/chain` 严格隔离权限与 Cookie，私钥与令牌不进浏览器；
- **持续传输与双缓冲对照**：`--mode stream`、`--mode control`、`--double-buffer`、`--reverse-cap half` 及 Go JSON Escrow 对照路线；
- **旧矩阵路线保留**：`scripts/run_matrix_dist.sh`、抽样问责（`internal/sampling`、`internal/reputation`）、Evidence Collector、Coverage v2、NodeReport 与本地 `chaind` 仍保留并可独立测试。

当前不是：

- 生产 dVPN、真链或匿名网络（仅本机回环/命名空间实验，仅用虚拟测试积分）；
- 物理交付证明或自动罚没系统（无链上 slash / 争议裁决）；
- 门限盲签或 DAO（盲签发行仍为单服务；成员不可运行期轮换）；
- 持久化用户注册/登录体系。

## 2. 不可破坏的约束

- **不要 `git push`**，除非用户明确要求推送。
- 严禁未经要求执行 `git reset --hard`、`git clean` 或改动 `bin/*`。
- 任何私钥、管理员令牌、钱包目录与运行目录绝不进入 HTML、浏览器存储、API 响应或公开报告。
- 保持 `contracts/src/LabTreasury.sol` 与 `DVPNVoucherTreasury.sol` 的全局资金守恒与兼容语义不被破坏。
- `publish` 不得读取 `as-shares/*`；DLEQ / 2-of-3 / verifier 的信任语义不要弱化。
- 不要重新引入已删除的 Observer / ExitMeter 作为罚没或结算输入；不要把抽样异常直接写成自动罚没。
- 抽样候选记录不得包含 payload、URL、明文目的地址；不要声称收据或抽样构成物理交付证明。
- 用户已有未跟踪文件不要删除或覆盖，除非用户明确要求。

## 3. 构建和验证

```bash
go build ./...
go test ./...
umask 0022 && go test -race -count=1 ./internal/escrow ./internal/onioncircuit ./internal/lab/...
(cd contracts && forge test)

# Scheme A Lab 端到端与开放节点/分权/停服直退验收
export DVPN_LAB_ROOT="$(mktemp -d /tmp/dv.XXXXXX)"
python3 scripts/verify_open_lab.py --evidence "$DVPN_LAB_ROOT/open.json"
python3 scripts/verify_open_lab.py --live-pool
bash scripts/run_lab_e2e.sh --profile scheme-a-evm-local --run-once
bash scripts/run_lab_e2e.sh --profile scheme-a-local --run-once

# 旧矩阵路线回归
bash scripts/run_matrix_dist.sh
AUDIT_ENABLED=1 bash scripts/run_matrix_dist.sh
```

## 4. 主要目录

| 路径 | 作用 |
|---|---|
| `contracts/` | `LabTreasury.sol`（v2 分权托管账本）与 `DVPNVoucherTreasury.sol`（Foundry） |
| `internal/escrow/` | 盲签发券、链上交互、服务验证者、独立钱包、只读审计与区块浏览 |
| `internal/onioncircuit/` | 三跳洋葱封装/剥壳、PFS 握手与隧道会话 |
| `internal/onionmeter/` | 逐跳双向计量、6 券出口回包联动、累计双签收据 |
| `internal/lab/` | Lab 编排、进程监管、2-of-3 委员会、开放节点池与 HTTP/SSE 后端 |
| `web/` | `/lab`、`/client`、`/dest`、`/relay`、`/auditor` 角色隔离前端 |
| `cmd/dvpnctl/` | 独立 CLI（买券、查链、停服直退、外部第 6 节点注册/质押/退出） |
| `internal/threshold/` | 2-of-3 网络 DKG、DLEQ、门限解密、Neff shuffle |
| `internal/padding/` | 固定与概率 Padding |
| `internal/sampling/`、`internal/reputation/` | 客户端 TCP 流抽样、Merkle 承诺与 Wilson 声誉状态机 |
| `cmd/matrixlab/`、`cmd/matrixgate/`、`cmd/dkgd/`、`cmd/asnode/`、`cmd/verifier/` | 选路、TLS+ECH 入口与门限组件 |
| `cmd/auditor/`、`cmd/chaind/`、`cmd/chainclient/` | 旧矩阵路线审计与本地模拟账本 |
| `legacy/` | 旧原型代码，不要作为主路径修改 |

## 5. 文档入口

- [README.md](README.md)：项目概览、快速启动与各路线命令。
- [docs/EVM_LOCAL_FIRST_NO_EXTERNAL_ETH_HANDOFF.md](docs/EVM_LOCAL_FIRST_NO_EXTERNAL_ETH_HANDOFF.md)：当前完整基线交接、角色分工与答辩对账。
- [docs/SCHEME_A_EVM_TRUST_BOUNDARIES.md](docs/SCHEME_A_EVM_TRUST_BOUNDARIES.md)：`LabTreasury` v2 信任边界与权限矩阵。
- [docs/EXPERIMENT_REPORT_DRAFT.md](docs/EXPERIMENT_REPORT_DRAFT.md)：实验报告（架构、协议、实测结果与评估）。
- [docs/ADAPTIVE_STREAM.md](docs/ADAPTIVE_STREAM.md)、[docs/GRANT_BUFFER_EXPERIMENT.md](docs/GRANT_BUFFER_EXPERIMENT.md)：持续传输与双缓冲消融实验。
- [CHANGELOG.md](CHANGELOG.md)：历史版本变更。

## 6. 接手指南

1. 先读 `README.md` 和 `docs/EVM_LOCAL_FIRST_NO_EXTERNAL_ETH_HANDOFF.md`，再看对应包源码。
2. 改哪一块先跑对应单测；涉及合约或 Lab 主路径时跑 `go test -race` 与 `forge test`。
3. 完成后简要汇报：改了什么、验证命令、以及边界与限制。
