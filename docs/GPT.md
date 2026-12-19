# dVPN-sim 全量问题审查、修复记录与验收状态

**状态：2026-12-19 第一轮（UI/Launcher 性能与安全）与第二轮（§14–§17 收尾项）均已在当前源码落地并通过回归验证。**  
**范围：Client / Relay / Lab 联合演示环境的 UI 性能架构、非 UI E2E 启动与目录安全、EVM + 3 跳 TUN 本地闭环及工程边界。**  
**说明：第一至第四部分保留为“修复前历史基线与初始审查背景”（标注原 400ms 全量 SSE → GET → RPC 基线）；当前有效实现、测试实测与剩余边界以本文顶部与第五/六部分为准。**

> 本文区分四类信息：
> - **当前源码确认**：从当前仓库代码直接看到。
> - **之前实际测试通过**：来自上一轮真实测试记录，本轮没有重新执行。
> - **环境阻塞**：当前测试环境不具备条件。
> - **待验证风险**：代码显示存在风险，但尚未通过运行时测试证明会触发。
>
> 旧交接文档中有些状态已经过时。本文按当前源码重新校正，不要把已经修复的历史问题再次当成当前缺陷。

---

## 0. 结论和处理顺序（历史审查基线，均已按第五/六部分落地）

> **状态更新（2026-12-19）**：下表与第一至第四部分记录的是**修复前基线问题**。截至 2026-12-19，P0/P1/P2 以及第二轮复核提出的 §14–§17 问题已全部在源码修复并通过 Go/Race/Shell/本地 TUN+EVM E2E 与 5 标签页真实浏览器交互检查；详细状态见**第五部分 §13–§18 与第六部分 §21**。

修复前需要优先处理的两类基线问题：

1. **UI 刷新链过重**：400ms 遥测事件触发全量状态 GET，而状态 GET 又执行 UDS 查询、钱包文件读取、Escrow HTTP 查询和完整列表摘要，随后前端反复重建表格。这是 UI 卡顿最有源码证据支持的原因，但尚未通过浏览器 Performance / Network 实测唯一归因。
2. **Lab 启动器存在文件覆盖风险**：`scripts/run_lab_e2e.sh` 把启动器构建到固定的 `${RUN_ROOT}/dvpn-lab-launcher/dvpn-lab`，没有对既有文件做 marker / 所有权验证；即使只是 `--clean-run`，脚本也会先构建并覆盖该文件。这是当前应优先修复的非 UI 安全问题。

此外，当前仓库已经补上了旧交接中提到的若干功能缺口：两个独立 E2E 脚本已有隔离运行目录和安全清理机制；正式 EVM Buyer batch 命令已经存在；`scheme-a-evm-local` 代码路径也已经接入 EVM + 数据面。**但当前环境缺少 `/dev/net/tun`，因此这些完整 TUN 三跳链路没有在当前环境完成真实 E2E 验证。**

建议顺序：

| 顺序 | 任务 | 目标 |
|---|---|---|
| P0 | 修复 `run_lab_e2e.sh` 固定启动器输出路径 | 不覆盖用户已有文件；`--clean-run` 不应先产生无关构建副作用 |
| P0 | 切断遥测事件触发全量状态 GET 的刷新循环 | 避免五个页面同时打开时请求放大 |
| P0 | 状态 GET 改为只读内存快照 | 不在 HTTP 请求中同步等待 dp-agent、钱包磁盘读取或账本 RPC |
| P1 | 压缩遥测快照、减少历史明细和 DOM 重绘 | 降低 CPU、网络、内存和渲染成本 |
| P1 | 在具备 TUN 的 Linux 环境执行安全化 E2E | 证明真实三跳数据面、Receipt 和结算流程 |
| P2 | 补充性能和安全回归测试 | 防止修复后退化 |

---

# 第一部分：UI 卡顿问题（修复前历史基线）

> **修复前基线说明**：以下 §1.1–§1.5 记录 2026-12-19 优化前的 400ms 全量 SSE → GET → RPC 调用链，已由只读内存快照缓存、后台采样器、`1000ms` + `MetricsOnly` 增量快照、单飞刷新调度器与原地 KPI 更新替代（详见 §13–§16 与 §21）。

## 1. 源码证据与负载估算

### 1.1 数据面每 400ms 推送一次遥测

`internal/lab/scenario/dp_agent.go`：

- `startOneRelay()` 给每个 Relay 传入 `-telemetry-interval 400ms`。
- `handleConnectClient()` 给 Client 传入 `-telemetry-interval 400ms`。

`cmd/matrixlab/onion_cmd.go`：

- Relay 和 Client 使用 ticker 定期发送 `RelaySnapshot` / `ClientSnapshot`。
- 快照不仅包含计数器，还会读取 Grant / Receipt 列表并生成摘要。

`internal/runtimeview/dto.go`：

- `SummarizeGrants()`、`SummarizeReceipts()` 会遍历、转换和排序历史数组；Receipt 摘要还会建立 Grant 到价格的映射。
- 因而每次高频快照都可能重复处理越来越大的历史明细。

四个数据面进程按 400ms 间隔推送，约为 **10 个快照事件/秒**。这是配置推算值，不是 CPU 实测值。

### 1.2 每条 SSE 事件都会触发完整状态刷新

`web/shared/app.js`：

- `connectSSE()` 收到已注册事件后直接调用页面传入的 `onEvent`。
- 目前没有统一事件合并、请求 in-flight 锁、刷新节流或页面隐藏暂停机制。

页面调用链：

- `web/client/client.js`：SSE 回调直接触发 `refresh()`，GET `/api/client/state`。
- `web/relay/relay.js`：SSE 回调直接触发 `refresh()`，GET 当前 Relay 的 `/state`。
- `web/lab/lab.js`：SSE 回调直接触发 `refreshStatus()`，GET `/api/lab/status`。
- Lab 会接收三个 Relay 的 `relay.metrics_snapshot`，所以单个 Lab 页面会被三个 Relay 的指标事件共同触发。

### 1.3 状态 GET 本身不是轻量内存读取

`internal/lab/scenario/manager.go`：

- `LabStatusView()`：每次状态请求会调用 `syncDPProcesses(ctx)`，与 dp-agent 控制接口通信；Escrow 启用时还会调用 `AdminStatus()`。
- `ClientStateView()`：每次请求会调用 `buildWalletSummary(ctx)`，重新读取 `wallet.json`、`journal.json`、`funded-grants.json`；Escrow 启用时还会调用两次 `AccountBalance()` 和一次 `Offerings()`。
- `RelayStateView()`：每次请求会查询该 Relay 的 `RelayBalance()`，并遍历 Receipt 列表计算状态。

因此，前端每次完整刷新都会额外引发控制面查询、钱包文件读取或账本 HTTP 请求。

### 1.4 五页面请求放大估算

假设 Lab、Client、三个 Relay 页面同时打开，遥测持续按 400ms 发送：

| 页面 | 主要事件来源 | 估算刷新频率 |
|---|---|---:|
| Lab Console | 三个 Relay 的指标事件 | 约 7.5 次/秒 |
| Client | Client 指标事件 | 约 2.5 次/秒 |
| Relay-1 | 自己的指标事件 | 约 2.5 次/秒 |
| Relay-2 | 自己的指标事件 | 约 2.5 次/秒 |
| Relay-3 | 自己的指标事件 | 约 2.5 次/秒 |
| **合计** |  | **约 17.5 次完整状态 GET/秒** |

这些状态 GET 还可能带来约 22.5 次/秒的 Escrow 查询：Lab AdminStatus 约 7.5 次/秒，Client 三项查询合计约 7.5 次/秒，三个 Relay Balance 查询合计约 7.5 次/秒。以上均为基于代码调用链的**推算，不是运行时实测**。

### 1.5 前端重复重建完整 DOM

`web/client/client.js`、`web/relay/relay.js` 每次 `render()` 都会通过 `innerHTML` 重建 Grant / Receipt 表格。数组越大，重复转换、HTML 拼接和 DOM 替换越重。

当前前端也没有单请求在途保护。如果状态 GET 慢于 400ms，下一条 SSE 事件仍可能启动另一个 GET，请求并发和重复重绘会进一步放大负载。

## 2. UI 修复要求

### P0：切断高频事件到全量状态 GET 的链路

1. 遥测事件默认只更新对应指标，不触发完整状态接口。
   - Client 计数器事件只更新计数器。
   - Relay 指标事件只更新对应 Relay 指标。
   - Lab 对三个 Relay 的遥测事件合并，只更新发生变化的节点/字段。
   - 购买、退款、结算、连接、断开、进程状态变化等低频事件才触发必要的状态同步。
2. 在 `web/shared/app.js` 建立统一刷新调度器：
   - `refreshInFlight`：每个页面同一时间最多一个状态 GET。
   - `dirty`：请求期间有新状态事件时只标记待刷新，当前请求结束后最多补一次。
   - 遥测 UI 更新先限制到约 1Hz，后续以实测调节。
   - 页面隐藏时暂停低优先级更新；重新显示时只做一次同步。
   - SSE 重连后只做一次状态同步，避免与多个事件重复触发。

### P0：状态 GET 必须是快速只读快照

1. `LabStatusView()` 不应在 HTTP GET 内调用 `syncDPProcesses()` 或 `AdminStatus()`。
2. `ClientStateView()` 不应每次 GET 都重读钱包文件或发起三次 Escrow 查询。
3. `RelayStateView()` 不应每次 GET 都发起 `RelayBalance()` 查询。
4. 将慢操作放到 Manager 后台采样器：进程状态可约 1 秒刷新一次；链上余额 / AdminStatus / Offerings 可约 3–5 秒刷新一次，或在业务状态变化后刷新。
5. 状态 GET 只读取最近一次内存快照，并返回 `updated_at` / 数据新鲜度。后台查询失败时保留最后成功值并标明 `STALE` / `UNVERIFIED`，不能让 UI GET 长时间等待 RPC。

### P1：降低快照和渲染成本

1. 遥测周期从 400ms 调整到 1000ms 起步，必要时 1500–2000ms。
2. 高频快照只包含计数器、状态、时间戳和版本号，不携带完整 Grant / Receipt 历史数组。
3. 完整明细单独按需获取或低频刷新；列表分页或默认最近 50 条。
4. `SummarizeGrants()` / `SummarizeReceipts()` 不应在每次计数器快照时重新遍历和排序全部历史明细。
5. 计数器更新只修改对应文本节点；Grant / Receipt 列表仅在列表版本号变化时重绘。

### P2：性能指标和验收

记录每个状态 API 的 QPS、P50/P95 耗时、响应字节数、慢查询数；记录 SSE 事件率、合并/丢弃数、前端在途请求数和 DOM render 次数。

验收：

- 五个页面同时运行、遥测周期 1 秒时，每页面完整状态 GET 不超过 1 次/秒。
- 每个页面同时最多 1 个状态 GET 在途。
- 单纯读取状态接口不产生钱包磁盘读取或 Escrow RPC。
- 高频 Metrics 快照大小不随 Grant / Receipt 历史长度线性增长。
- 页面隐藏时不进行高频 UI 刷新。
- 连续运行 3–5 分钟，浏览器内存、CPU 和 API 延迟没有持续增长。

---

# 第二部分：非 UI 问题与状态校正

## 3. E2E 脚本安全：旧问题已修复，但 Lab 启动器仍有问题

### 3.1 两个独立 E2E 脚本已具备隔离运行目录

当前源码：

- `scripts/run_p2p3_onion_e2e.sh`
- `scripts/run_scheme_a_e2e.sh`

当前版本已经实现：

- 唯一 RunID 和独立 `mktemp` 运行目录。
- 运行目录权限 `0700`，写入 `.dvpn-lab-run-marker`、`manifest.json`、`report.json`。
- 二进制构建到本次 `$RUN_DIR/bin/`，不再写仓库 `bin/`。
- 启动前检查依赖、`/dev/net/tun`、`unshare` 和端口。
- 只记录并停止本次启动的 PID，反向顺序回收。
- 默认保留运行目录和报告；`--clean-run <run-id>` 验证 marker 并提示后才删除。

因此，旧交接中“这两个脚本仍然会 `rm -rf /tmp/dvpn-*` 并覆盖仓库 `bin/`”的结论已经过时。不要再把它们列为当前缺陷，也不要为了修复这个历史问题重新重写这两个脚本。

另外，脚本里的 `ip link del veth-*` 清理动作是在脚本进入 `unshare -Urnm` 创建的隔离网络命名空间后执行；不能脱离其命名空间上下文，误称它会删除宿主机同名接口。

### 3.2 两个独立 E2E 脚本仍有低概率 RunID 冲突边界

两份脚本都先用 `mktemp -d` 创建带随机后缀的目录，再尝试 `mv -n "$RUN_DIR" "$CANON_DIR"`，并仅通过 `[[ -d "$CANON_DIR" ]]` 判断是否成功切换到 canonical path。

如果同一秒内生成的 RunID 与一个已存在的 canonical run directory 冲突，`mv` 对“目标已经是目录”的处理可能将新临时目录移入旧目录；而后续逻辑只检查 canonical 目录存在，可能误把旧目录当成本次 RUN_DIR。随机碰撞概率很低，但这是运行目录隔离应当 fail-closed 的边界，不能仅依靠概率。

修复要求：

- 不要用 `[[ -d "$CANON_DIR" ]]` 判断 `mv -n` 是否真的完成了目标改名。
- 更简单可靠的方式是直接保留 `mktemp` 生成的唯一目录路径，不再重命名成 canonical 名称；RunID 与真实目录路径分别写入 marker / manifest。
- 如果一定要 canonicalize，必须在创建前用原子方式确保目标路径不存在，并在操作后确认原临时目录已消失、目标 marker 与 RunID 均属于本次创建；发现冲突就生成新 RunID 或安全失败，不得进入旧目录。
- 增加预置同名 canonical 目录的冲突测试。

这是两个独立 E2E 脚本的低概率安全边界问题，不改变“固定 `/tmp/dvpn-*` 清理和仓库 `bin/` 覆盖已经修复”的结论。

### 3.3 修复前历史基线：`run_lab_e2e.sh` 固定启动器输出路径（已修复）

> **状态（2026-12-19）**：已修复。`scripts/run_lab_e2e.sh` 已改为纯 bash 执行 `--clean-run`（零 Go 编译）、启动前执行 preflight、每次调用使用独占 `mktemp -d "${RUN_ROOT_REAL}/dvpn-lab-launcher-XXXXXX"`（0700 + `.dvpn-lab-launcher-marker`）并仅清理自身临时目录，不再写入固定共享路径。下方保留修复前分析供追溯。

当前源码：`scripts/run_lab_e2e.sh`。

脚本将：

```text
LAUNCHER_DIR=${RUN_ROOT}/dvpn-lab-launcher
LAUNCHER_BIN=${LAUNCHER_DIR}/dvpn-lab
```

然后直接 `mkdir -p` 并执行 `go build -o "$LAUNCHER_BIN"`，再 `chmod 0755`。

问题：

1. 该固定目录没有专属 marker / 所有权校验。如果用户此前已经在这里放了同名文件，脚本会覆盖它，并修改其权限。
2. 多次并行启动时会共同写同一个启动器文件，存在构建竞争和运行期间替换二进制的风险。
3. `--clean-run` 分支在构建完成后才处理，所以用户只想清理某次运行，也会先在固定路径写入/覆盖启动器。
4. 用户指定 `--run-root` 时，固定启动器仍写入该目录下的同一共享路径。

**修复要求：**

- 不要向未验证的固定路径直接 `go build -o`。
- 启动器应构建到唯一、受 marker 保护的临时目录，或者由 Supervisor 的本次 RunDir 管理。
- 如果必须保留共享缓存目录，先验证目录 marker / 文件归属，并使用临时文件构建后原子替换；不能覆盖未知的用户文件。
- `--clean-run` 不应触发无关构建。可以将清理逻辑独立到已有可执行文件，或先安全构建到独立临时路径再执行，不能碰共享未知路径。
- 增加并行启动测试、已存在同名文件测试、只执行 clean-run 测试。

这是当前非 UI P0 安全问题。`cmd/dvpn-lab` 的 `StartRun()` 会在启动 profile 二进制和 Anvil / Escrow 服务前调用 `PreflightCheck()`；因此缺少 TUN 时，Manager 会在实际启动数据面前拒绝 profile。但外层 shell 启动器仍会先写入上面所述固定 launcher 文件，且 Manager 在 `StartRun()` 前已创建本次 RunDir。

### 3.4 `dev_evm_local.sh` 使用固定状态目录，运行前必须理解重置语义

当前源码：`scripts/dev_evm_local.sh`。

- 默认状态目录为 `/tmp/dvpn-dev-evm`，也可以通过 `--state-dir` / `DEV_STATE_DIR` 指定。
- `--keep-state` 会要求目录具有本项目 marker，并且 Anvil state、deployment manifest、keys、data 四类持久化内容必须完整；部分状态会 fail closed。
- 默认 fresh mode 在检测到本项目 marker 后，会删除脚本管理的已知条目（`keys/`、`data/`、`bin/`、Anvil state、manifest、env 文件和日志等），然后重新初始化；它不会无条件删除整个目录，也会拒绝清理未标记的非空目录。

这属于脚本设计的“fresh reset”行为，不等于无保护的 `rm -rf`，但它仍会清掉该状态目录中上一轮由脚本管理的链状态、密钥和测试数据。后续运行前必须明确选择：

- 要保留并恢复旧链状态：使用 `--keep-state`，并确认 marker 与状态文件完整。
- 要做全新隔离测试：显式指定一个新的专用 `--state-dir`。
- 不要在没有检查目录内容的情况下，对含有需要保留数据的默认目录直接执行 fresh mode。

该行为应在交接和操作说明中明确提示；不要擅自把 `--keep-state` 设成无条件默认，因为残缺状态本身应继续 fail closed。

## 4. TUN 环境限制：完整三跳 E2E 尚未验证

之前环境核查结果：

- `/dev/net/tun` 不存在，`/dev/net` 目录也不存在。
- 当前用户没有所需 Linux capabilities。
- `unshare -Urnm true` 可以执行，但这不能替代真实 TUN 设备。

所以，当前环境不能完成真实 TUN 三跳流量 E2E。组件测试通过不能被表述成真实 TUN E2E 通过。

后续应在拥有 `/dev/net/tun` 和所需网络权限的 Linux 环境执行安全化脚本，并保留每次 RunID 的 `manifest.json`、`report.json`、日志和 artifacts。不要为了让测试“跑起来”而绕过 TUN 预检或改成虚假的成功状态。

## 5. EVM Buyer batch 和 Scheme A EVM 集成：旧缺口已有代码，不代表已实测通过

### 5.1 正式 Buyer EVM batch 命令已经存在

当前源码：

- `cmd/matrixlab/scheme_a_cmd.go` 中存在 `buy-vouchers-evm`。
- `cmd/matrixlab/main.go` 已注册该命令。
- 实现调用 `escrow.BuyVoucherBatchEVM(...)`，包含链上 batch 购买、VVA 盲签、Buyer 本地钱包和 journal 保存等流程。
- Buyer 私钥从环境变量或指定密钥文件读取；代码注释明确要求私钥不发送给 escrowd、不写入日志。

因此，旧交接中“正式 Buyer EVM batch CLI 尚未实现”的描述已经过时。不要再把“缺少命令入口”作为当前任务。

### 5.2 `scheme-a-evm-local` 已有完整的代码接线

当前源码：

- `internal/lab/scenario/manager.go` 定义 `ProfileSchemeAEVMLocal`。
- `profileUsesEVM()` 将其归类为 EVM profile。
- `profileUsesDataPlane()` 将其归类为三跳数据面 profile。
- `StartRun()` 对该 profile 启动本地 Anvil / EVM escrow，再启动数据面和三个 Relay。
- `ClientBuyVouchers()` 在 EVM profile 下调用 `escrow.BuyVoucherBatchEVM(...)`。
- `scripts/run_lab_e2e.sh` 已提供 `scheme-a-evm-local` profile 入口。

因此，旧交接中“EVM Treasury 与三跳 onion 尚未接线”的结论也已经过时：**代码接线已经存在**。

但因为缺少 `/dev/net/tun`，完整 `scheme-a-evm-local` 的真实三跳运行、双向流量、盲券购买、Grant、Receipt、结算及报告仍未在当前环境得到 E2E 证明。代码存在不等于测试通过。

### 5.3 必须保留的安全边界

- Buyer 私钥、Voucher 盲化随机数、Redeem 私钥和钱包 Journal 必须留在 Client / Buyer 本地，不得发送到浏览器或 escrowd。
- Anvil 固定测试账户密钥只允许用于 ChainID 31337 的本地测试环境，绝不能用于真实网络。
- `scheme-a-local` 使用本地 Go JSON Escrow；`scheme-a-evm-local` 才是本地 Anvil + EVM Treasury 路径。报告必须明确 LedgerMode，不能混称。
- 当前 UI 演示 profile 使用本地开发账户/密钥是测试便利，不代表生产身份或生产密钥管理方案。

## 6. UI 访问和角色隔离边界

当前源码确认：

- `cmd/dvpn-lab/main.go` 的默认监听地址为 `127.0.0.1:17800`；监听器只接受 loopback。
- `internal/lab/auth/auth.go` 为 Lab、Client、各 Relay 建立独立 Session、Token、CSRF Token。
- Cookie 使用角色独立名称和 Path，设置 HttpOnly、SameSite=Strict。
- API 授权检查要求 Host 为 loopback，并区分角色 Scope。
- `--strict-auth` 是可选项；默认演示模式可在 loopback 页面自动签发角色 Cookie。

要求：

1. 当前方案是本机课程演示，不是公网生产控制面。不得把服务监听改成 `0.0.0.0`。
2. 对外提供服务前，必须重新设计登录、CSRF、Origin、权限和密钥保护；不能仅依赖当前 loopback demo cookie。
3. Relay 页面只能读取自身 Relay 数据；Client 页面不得返回 Relay 私钥或其他节点私有状态。
4. Buyer 私钥、Voucher secrets、Redeem 私钥、Bearer Token、RawSignedTransaction 不得进入 HTML、URL、localStorage、日志或报告。
5. 报告与 UI 必须区分：进程状态、遥测计数器、双签 Receipt、已验证结算结果。不能把 Grant cap 当成已消费金额，不能把 Receipt 当成已到账收益，也不能把 wire bytes 误标为应用 payload bytes。

本轮只核查了认证实现的关键结构，没有重新审计每一个 API handler 的字段泄露情况；角色数据隔离仍应保留自动化测试。

## 7. 当前 Git 工作树保护

本次 MCP `project_info` 结果：

- 项目：`dvpn-sim`
- 分支：`main`
- HEAD：`705a812 docs: add concise AGENTS.md and handoff guide`
- 当前 dirty 条目：**187 项**

这些变化是已有工作树状态，不是本次审查造成的。任何 Agent 不得把它们当成自己的修改，也不得通过清理工作树来“整理环境”。

禁止擅自执行：

- `git reset --hard`
- `git clean`
- `git checkout` / `git switch`
- `git stash`
- `git rebase`
- `git commit` / `git push`

每一阶段完成后必须报告：精确修改文件清单、`git status --short`、`git diff --check`、目标文件 diff、测试命令与原始结果。未经用户明确批准，不做代码写入。

---

# 第三部分：测试状态与验收

## 8. 已有测试结果（来自上一轮真实执行，本轮未重跑）

| 检查 | 结果 | 限制 / 说明 |
|---|---|---|
| `go vet ./...` | PASS | 静态检查 |
| `go build ./...` | PASS | 全仓构建 |
| `umask 0022; go test -p 1 ./... -count=1` | PASS | 串行完整测试；54 个有测试包通过，21 个包显示 `[no test files]` |
| 指定包 Race 测试 | PASS | `cmd/matrixlab`、`internal/onioncircuit`、`internal/linkmeter` 等 |
| `go test -race -v ./internal/escrow` | PASS | Anvil 相关测试也实际运行；该环境 Foundry Anvil 可用 |
| 真实 TUN 三跳 E2E | NOT RUN | 环境缺少 `/dev/net/tun` |
| 浏览器 UI 性能采样 | NOT RUN | 没有启动 UI / 浏览器，没有 Network、Performance、Memory Profile |

注意：此前第一次并行执行完整测试时，有若干包因权限断言和端口竞争失败；使用 `umask 0022` 并串行 `-p 1` 后完整测试通过。后续复测应记录并发和 umask 条件，不要把第一次并行失败与串行通过混为一谈。

之前测试后 Git 状态摘要与测试前相同，没有发现测试修改工作树；本轮 MCP 只读调查也没有改动仓库文件。

## 9. 必须新增的回归测试

### E2E / 运行目录安全

- 当 `${RUN_ROOT}/dvpn-lab-launcher/dvpn-lab` 已存在且没有本项目 marker 时，`run_lab_e2e.sh` 不得覆盖或 chmod 它。
- 两个 `run_lab_e2e.sh` 并发启动不能争用同一个正在运行的启动器文件。
- 只调用 `--clean-run` 时，不应生成/覆盖共享启动器。
- 清理只能删除 marker、RunID、canonical path 全部匹配的本项目运行目录。
- 缺少 TUN 时必须在启动任何数据面进程前失败，保留既有数据。

### UI / 性能

- SSE 高频指标事件不应导致完整状态 GET 同频发生。
- 每个页面最多一个状态 GET 在途；连续事件合并后最多补一次请求。
- 状态 GET 不应触发磁盘钱包读取或账本 HTTP 查询。
- 历史 Grant / Receipt 增长时，高频 Metrics 快照大小应保持有界。
- 五页面连续运行 3–5 分钟，记录请求率、接口耗时、响应大小、浏览器 CPU / Memory。

### 安全 / 角色边界

- 使用 Client cookie 不能读取 Relay API；Relay-1 cookie 不能读取 Relay-2 API；Lab、Client、Relay scope 不能互相冒充。
- 非 loopback Host 必须拒绝。
- 写请求必须通过 CSRF / Origin 检查和幂等 RequestID。
- HTML、API 响应、日志、report.json 不得出现 Buyer 私钥、Voucher secret、Redeem 私钥或会话 Token。
- 未确认、待处理、未验证状态不得被渲染为成功或确定失败。

### EVM + 三跳完整流程

在具备 TUN 的机器上执行 `scheme-a-evm-local`，至少验证：

1. Anvil ChainID 31337、Treasury 合约和 manifest 一致。
2. Buyer batch 购买可完成；重复 RequestID / 中断恢复不重复扣款或重复发券。
3. Client 获得可用 Voucher，成功兑换 Grant 并建立三跳 circuit。
4. 本地 HTTP 目标双向传输成功。
5. 各 Relay 生成对应 Receipt，结算幂等。
6. 资金守恒、Relay 收益和退款结果一致。
7. RunReport 明确标记 EVM local test，不与真实网络或真实资产混淆。

---

# 第四部分：交给 Agent 的执行边界

## 10. 本轮建议的改动文件

| 优先级 | 文件 | 修改目标 |
|---|---|---|
| P0 | `scripts/run_lab_e2e.sh` | 消除固定共享启动器路径覆盖风险；clean-run 不做多余构建 |
| P1 | `scripts/run_p2p3_onion_e2e.sh`、`scripts/run_scheme_a_e2e.sh` | 修正 RunID canonical path 冲突处理，避免误用已有目录 |
| P0 | `web/shared/app.js` | 增加事件合并、单飞刷新、节流、隐藏页面暂停 |
| P0 | `web/client/client.js` | 高频事件改为局部指标更新，不再每条 SSE 全量刷新 |
| P0 | `web/relay/relay.js` | 同上；每个 Relay 只更新自己的状态 |
| P0 | `web/lab/lab.js` | 合并多 Relay 遥测事件，避免每条都拉全量 Lab 状态 |
| P0 | `internal/lab/scenario/manager.go` | 状态视图只读缓存；后台刷新进程、钱包和账本状态 |
| P1 | `internal/lab/scenario/dp_agent.go` | 调整遥测频率；必要时拆分轻量指标与低频明细 |
| P1 | `cmd/matrixlab/onion_cmd.go` | 高频 Metrics 不带全量 Grant / Receipt |
| P1 | `internal/runtimeview/dto.go` | 避免每个快照重复全量遍历 / 排序历史记录 |
| P1 | `internal/lab/scenario/server_test.go` 等 | 增加状态接口无 RPC / 文件读取、刷新合并、安全启动器测试 |

不要为了修复当前任务而重写已经安全化的 `run_p2p3_onion_e2e.sh` 或 `run_scheme_a_e2e.sh`；先补审计和回归测试，仅在发现具体问题时做最小改动。

## 11. Agent 工作要求

1. 先阅读本文和当前源码，不要依赖旧交接中的状态描述。
2. 先只读检查 `run_lab_e2e.sh`、Supervisor RunDir、状态 API、SSE 和前端刷新调用链。
3. 提交完整修改计划：每个问题的证据、拟改文件、行为变化、风险、测试方式。
4. 先做自审：特别检查文件覆盖、路径穿越、并发启动、错误退出、PID 回收、角色鉴权、幂等和状态新鲜度。
5. 等用户明确批准后再写代码。不要自行清理 Git 工作树或覆盖已有文件。
6. 修改应分小阶段完成，每阶段提供精确 diff 和测试结果。

## 12. 本次审查边界

- 本轮通过 MCP 只读检查当前项目状态、两个独立 E2E 脚本、`run_lab_e2e.sh`、`cmd/dvpn-lab`、Buyer EVM 命令、Manager profile 接线和认证实现。
- 没有修改仓库源码，没有启动 UI，没有运行浏览器采样，没有运行 E2E。
- 因此 UI 卡顿根因是源码证据支持的高概率判断；Lab 启动器覆盖问题是当前代码可直接确认的文件安全风险；完整 EVM/TUN 端到端是否通过仍需在合适环境实测。
- 之前测试通过结果明确标记为上一轮结果，不冒充本轮重跑。

**审查结束。优先修复 Lab 启动器固定路径覆盖风险与 UI 全量刷新循环，然后再做真实 TUN E2E 验证。**

---

# 第五部分：2026-12-19 第二轮复核——Push 前收尾任务

> **本节优先级高于本文前面按“尚未修复”编写的初始审查内容。**
> Gemini 已完成第一轮修复并报告实测。本节是对当前源码的二次只读复核结果，以及本次 Push 前必须完成的收尾工作。
> 用户已明确授权：按本节修复、更新必要项目文档、完成检查后创建 commit 并 Push。不要再次询问是否允许 Push；但必须遵守下文的 Git 审核边界。

## 13. 第一轮修复状态校正

经 MCP 只读复核，以下项目已经在当前源码中落地，不要重复重写：

| 项目 | 当前源码状态 | 复核结论 |
|---|---|---|
| `scripts/run_lab_e2e.sh` 固定共享 launcher 路径 | 已改为每次启动独立 `mktemp -d`、marker，并只清理自己的 launcher 目录 | 已修复旧覆盖/并发争用问题；`--clean-run` 已提前处理，不再触发 Go build |
| 两个 standalone E2E 脚本的 `mv -n` 目录竞争 | 已直接保留 `mktemp -d` 目录 | 已修复，不要恢复 canonical rename |
| `CreateRunDir` 目录竞争 | 已改为 `mkdir(2)` + `EEXIST` 重试 | 已修复旧 `os.Rename` 冲突方式 |
| UDS 文件名长度 | 已缩短为 `tele.sock`、`dp.sock`、`esc.sock` | 已降低路径长度，但仍缺少显式上限检查（见 §17） |
| `Supervisor.MarkExternal` 重复事件 | 已比较 State / PID / ListenAddr / LastError 后再发布 | 已修复重复事件风暴 |
| 高频遥测快照 | 默认间隔已为 1 秒；支持 `MetricsOnly`、`DetailsVersion`、最多 50 条明细摘要 | 已实现轻量化方向，但统计与指纹有残余问题（见 §14） |
| Lab / Client / Relay 状态 GET | 三个 `*View()` 已改为从内存缓存构造结果 | 已移除 GET 热路径内的 UDS、钱包磁盘和 Escrow/RPC 查询 |
| Escrow / 钱包 / Relay 余额采样 | 已进入后台 sampler，失败状态有 `STALE` / `UNVERIFIED` | 设计方向正确，但连续失败状态转换有 Bug（见 §15） |
| 前端刷新 | 已加入单飞/合并调度、隐藏页暂停、Client / Relay 高频 SSE 局部更新 | 主体实现已落地；仍需真实浏览器体验验收 |
| 性能观测 | 已增加 `/api/lab/metrics`、BusStats 和接口延迟/体积统计 | 已有基础观测能力 |
| EVM + 三跳链路 | `scheme-a-evm-local` 已在源码接线 | Gemini 报告了 Anvil 31337 + TUN 实测；本节不把报告里的数字冒充为本次独立重跑结果 |

## 14. 必须修复：Relay 汇总统计不能依赖 50 条 UI 摘要

**问题级别：P1，Push 前必须修复。**

当前代码链：

1. `cmd/matrixlab/onion_cmd.go` 在构建 Relay snapshot 时，调用 `SummarizeReceiptsLimited(..., DefaultMaxSummaryItems)`，展示摘要最多 50 条。
2. `internal/lab/scenario/manager.go` 的 `onTelemetryEnvelope()` 在接收 Relay snapshot 时，遍历 `cp.Receipts` 计算 `cachedRelayTotals`，包括 `confirmedWireBytes` 和 `pendingEstAmount`。
3. 因为 `cp.Receipts` 是已截断摘要，Manager 的累计值会依赖 UI 展示上限。历史 Receipt 超过 50 条时，旧明细不再参与统计。

这违反了“展示明细数量上限不得改变累计指标”的要求。

**修复要求：**

- 在数据面产生 snapshot 时，使用完整、未截断的原始 Receipt 集合计算累计统计，再把最多 50 条摘要放进 `Receipts` 字段。
- 在 `RelaySnapshot` DTO 中增加有明确语义的聚合字段，例如全量确认字节/全量金额估算；字段命名和计算规则必须避免把累计快照重复相加。
- `Manager.onTelemetryEnvelope()` 只读取聚合字段更新 `cachedRelayTotals`，不得再从展示摘要反推全量累计值。
- 明确 `CumBytes` 是累计值还是本批增量。不能未经核实就把多个累计值直接求和；应按 Receipt 的实际模型、Grant/Link/Seq 作用域计算正确的总量。把这条语义写进测试，避免“修复截断”后仍然发生累计值重复计算。
- Client / Relay UI 的截断提示继续保留；只限制展示数据，不限制 KPI 全量统计。

**涉及文件：**

- `internal/runtimeview/dto.go`
- `cmd/matrixlab/onion_cmd.go`
- `internal/lab/scenario/manager.go`
- `internal/runtimeview/runtimeview_test.go`
- `internal/lab/scenario/perf_safety_test.go`

**必须增加的测试：**

1. 构造超过 50 条 Receipt 的 Relay 原始数据，验证展示数组最多 50 条。
2. 验证全量累计指标仍覆盖全部 Receipt，而不是只统计最新 50 条。
3. 构造同一 Grant 多条 cumulative Receipt，验证金额/字节统计符合明确定义，不会把累计快照重复求和。
4. MetricsOnly 后续快照更新指标时，不得重置全量聚合值，也不得清空明细。

## 15. 必须修复：RPC 连续失败不能丢失最后一次已核验值

**问题级别：P1，Push 前必须修复。**

当前 `internal/lab/scenario/manager.go` 有两处相同模式：

- `refreshWalletSummary()`：只有 `prevWallet.BalanceStatus == "VERIFIED"` 时才保留上一次余额。
- `refreshSlowState()` 中 Relay Balance 缓存：只有 `prev.status == "VERIFIED"` 时才保留上次余额。

因此状态转换是：

```text
VERIFIED --首次 RPC 失败--> STALE
STALE    --再次 RPC 失败--> UNVERIFIED（可能覆盖/丢失 last-known value）
```

第二次失败时，旧值已标记为 `STALE`，不再满足只接受 `VERIFIED` 的条件。它与“失败时一直保留最后一次成功核验值”的设计不一致。

**修复要求：**

- 将“是否曾经成功核验”与“最近一次 RPC 是否成功”分开表示。可以保留 `LastVerifiedAt` / `HasVerifiedValue`，或采用等价且明确的结构；不要只依赖当前 `Status` 判断有没有历史成功值。
- 第一次、连续第二次、连续多次 RPC 失败时，继续保留最后一次成功值，状态维持 `STALE`。
- 后续 RPC 恢复成功后，更新数值、成功时间和状态 `VERIFIED`。
- 从未成功过时才显示 `UNVERIFIED`，不得把默认零值伪装成已经核验的真实余额。
- Wallet 的退款余额、KeySet/Denomination 等缓存字段也要有一致的 last-known 行为；失败时不得无意重置有效缓存。
- Relay Balance 同样遵循以上规则。

**涉及文件：**

- `internal/lab/scenario/manager.go`
- `internal/lab/scenario/perf_safety_test.go`
- 如需要，更新 `internal/lab/scenario` 中相关 DTO / 缓存类型。

**必须增加的测试：**

- Wallet：成功取得余额 → 连续两次或三次 RPC 失败 → 每次都保留最后一次成功余额且状态为 `STALE` → RPC 恢复 → 状态回到 `VERIFIED` 并更新值。
- Relay Balance：执行相同序列。
- 从未成功核验过时发生多次失败，保持 `UNVERIFIED`，不显示虚假的已核验零余额。
- 退款余额及 KeySet 字段在连续失败时按已定义策略保留。

## 16. 必须修复：DetailsFingerprint 碰撞和 Grant 到期状态滞后

**问题级别：P1，Push 前必须修复正确性；性能优化可分开。**

当前 `internal/runtimeview/dto.go` 的 `DetailsFingerprint()` 主要基于以下字段求和：

- Grant 数量、`MaxBytes` 总和、最大 `IssuedAt`；
- Receipt 数量、`Seq` / `CumBytes` / `CumPackets` 总和。

它没有覆盖所有真正影响 UI 展示的字段（例如 Grant Hash、Price、Link、Direction、Receipt 对端身份等）。不同明细组合可能得到相同的求和指纹，导致 `DetailsVersion` 不增加，前端继续显示旧明细。

此外，Grant 摘要中的 `Expired` 是根据当前时间计算的，但当前指纹不包含“是否已跨过 ExpiresAt”的状态。数据不变时，Grant 到期可能不会触发新的详情摘要，页面仍显示 `ACTIVE`。

**修复要求：**

- 使用稳定且抗简单求和碰撞的指纹，例如对规范化、字段完整的 Grant/Receipt 记录做 SHA-256；也可以维护可靠的内容版本号，但必须证明不会漏掉影响展示的字段。
- 指纹至少覆盖 UI 所展示的全部 Grant / Receipt 字段，以及用于派生显示字段的授权价格等来源字段。
- 将时间派生的到期状态纳入变化判断：当某 Grant 跨过 ExpiresAt 时，即使 Grant/Receipt 原始记录未变化，也必须让 `DetailsVersion` 更新并发送一次详情快照。
- 不要把当前时间戳直接无条件放入指纹，否则每次 1 秒 tick 都会导致明细重发；只需纳入 `Expired` 布尔状态或下一到期边界。
- 保持高频 `MetricsOnly` 包不携带 Grant/Receipt 大数组。

**涉及文件：**

- `internal/runtimeview/dto.go`
- `cmd/matrixlab/onion_cmd.go`
- `internal/runtimeview/runtimeview_test.go`
- `cmd/matrixlab` 中遥测快照相关测试。

**必须增加的测试：**

1. 两组数量、字段求和相同但 Grant Hash / Price / Link 不同的数据必须得到不同指纹。
2. Receipt 的 Link / Direction / Peer / DualSigned 等影响展示的字段改变后，指纹或 DetailsVersion 必须改变。
3. Grant 未过期时保持原 DetailsVersion；越过 ExpiresAt 后在下一次应有的详情检查中递增版本，`Expired=true`。
4. 普通 MetricsOnly tick 不得每秒触发详情重发。

**额外性能备注：** `SummarizeGrantsLimited()` / `SummarizeReceiptsLimited()` 当前虽然只输出 50 条，但实现仍可能先遍历、分配完整摘要并排序全量历史后再截断。该问题不会导致数据错误，但历史数据变大时仍有 O(N log N) 成本。可用 Top-K / 有界堆或已有有序数据结构优化；如本次时间不够，记录为后续 P2，不要为了性能牺牲确定性排序。

## 17. Push 前补齐两个工程边界

### 17.1 所有启动入口的 Preflight 顺序一致

当前 `cmd/dvpn-lab/main.go` 的 `--run-once` 分支已经在 `CreateRun()` 前调用 `PreflightCheck()`。

但 Web UI `POST /api/lab/runs` 仍然先 `CreateRun()`；`StartRun()` 才再次做 Preflight。这样用户从 UI 创建 profile 时，若系统没有 TUN / Foundry / namespace 能力，仍可能先产生 RunDir，再在 Start 时失败。

此外，`cmd/dvpn-lab/main.go` 的普通 `-profile` 自动启动分支也应检查是否在创建 RunDir 之前完成 Preflight，不能只覆盖 `--run-once`。

**修复要求：**

- 为 `run-once`、命令行 `-profile` 自动启动、Web UI profile 创建/启动入口统一 Preflight 顺序。
- 对需要数据面的 profile，确保 `/dev/net/tun`、`ip`、`nsenter`、`unshare` 和 `unshare -Urnm true` 检查在创建 RunDir / 编译二进制 / 启动子进程之前执行。
- `component` profile 不应被误要求 TUN；`evm-local` 只检查其所需 Foundry 条件。
- 失败时返回可理解错误，不留下未启动的 RunDir，也不覆盖其他运行目录。

**涉及文件：**

- `cmd/dvpn-lab/main.go`
- `internal/lab/scenario/server.go`
- `internal/lab/scenario/manager.go`（如需抽取 profile validation / preflight helper）
- `internal/lab/scenario/server_test.go`

### 17.2 显式校验 Linux UDS 路径长度

缩短 socket 文件名是正确修复，但用户可指定很长的 `DVPN_LAB_ROOT` / `--run-root`。Linux `sockaddr_un.sun_path` 的路径缓冲区上限为 108 字节（路径需为 NUL 终止留空间）。当前不应只依赖 socket `bind()` 最终失败。

**修复要求：**

- 在创建运行目录或启动任何 UDS 服务前，计算全部 UDS 路径的实际字节长度（不是 Unicode 字符数），至少覆盖 `tele.sock`、`dp.sock`、`esc.sock` 以及仓库内其他 Unix socket。
- 计算时为 NUL 终止符留出空间；超过限制时给出明确错误，说明缩短 `--run-root` / `DVPN_LAB_ROOT`。
- 检查应发生在可能留下半成品 RunDir 或启动子进程之前。
- 不要截断路径或静默改用另一个目录。

**涉及文件：**

- `internal/lab/supervisor/rundir.go`
- `internal/lab/supervisor/supervisor_test.go`
- 如校验需要由 Manager 调用，可同步修改 `internal/lab/scenario/manager.go`。

**必须增加的测试：**

- 正常长度路径可以创建并验证 RunDir。
- 构造超过 UDS 上限的临时根目录时，创建前明确失败，不启动任何子进程，也不留下带 marker 的半成品 RunDir。
- 使用 `len(path)`（字节）一类字节长度判定，覆盖非 ASCII 根目录名。

### 17.3 补真正并发的 RunDir 测试

当前 `TestCreateRunDirNeverCollidesInTightLoop` 是 25 次串行创建，不是并发测试。

新增并发测试：使用 barrier 同时启动例如 32–64 个 goroutine 调用 `CreateRunDir()`，收集结果并检查：

- 所有调用成功；
- RunID / Path 唯一；
- marker 与 manifest 的 RunID 匹配；
- 所有目录权限正确；
- 预先放置的同名用户目录及 sentinel 不变。

涉及：`internal/lab/supervisor/supervisor_test.go`。该测试应在 `-race` 下运行。

## 18. 需要更新的项目文档

完成代码修复和测试后，只更新与本次 Lab/UI/启动安全工作直接相关的文档，不要顺手重写 Stage 2–5 的协议/结算文档。

### 必须更新

1. **`docs/GPT.md`**
   - 将第一轮 UI / 启动安全问题标记为已修复，并列出实际代码位置。
   - 加入本节 §14–§17 的问题修复结果、测试覆盖和剩余限制。
   - 将旧的 400ms 全量 SSE → GET → RPC 链路描述保留为“修复前基线”，不可再写成当前行为。
   - 说明 50 条仅是 UI 明细展示上限，不是统计上限。
   - 明确 `STALE` 在连续失败下保留 last-known 值的最终语义。
   - 记录浏览器实测是否完成；若仍未用真实 Chromium 五标签页采集 FPS / Memory，就明确标注“未测”，不要用 Python HTTP/SSE 压测替代浏览器体验结论。
   - 记录本机 EVM / TUN E2E 的运行环境、ChainID 31337、RunID、报告路径或可复现命令；只写确实执行过的结果。

2. **`CHANGELOG.md`**
   - 添加本次 Unreleased / 日期条目。
   - 分别记录 UI 性能架构、Relay 统计准确性、STALE 缓存、指纹/到期状态、RunDir/UDS/Preflight 安全和测试。
   - 不要将未做的浏览器 FPS 采集或未完成的公网验证写为完成。

### 有条件更新

3. **`README.md`**：仅当启动说明、Lab 入口、测试 profile 命令或当前限制已过时时，更新对应小节；不需要重写整个项目介绍。
4. **`AGENTS.md`**：只有在仓库当前测试命令、启动安全约束或 Lab 目录说明确实已变化时才做最小同步。不要把历史审查文档塞进 Agent 长期规则。

### 不要修改

- `docs/STAGE2_QUOTA_DESIGN.md`
- `docs/STAGE3_SETTLEMENT_ALIGNMENT_DESIGN.md`
- `docs/STAGE4*` 阶段实现/交接文档
- `docs/HANDOFF.md` 等已明确标记为历史快照的文件

除非本次代码变更确实改变其中定义的协议/结算语义，否则不得改动这些文档。

## 19. 本次修复和 Push 的执行顺序

用户已授权执行本节工作并在完成后 Push。按以下顺序完成，不要跳步：

1. **保存 Git 基线**：记录 `git status --short`、`git diff --stat`、`git diff --check`、当前分支和 HEAD。当前 MCP 复核时分支为 `main`、HEAD 为 `705a812`、工作树约 187 项变更；开始执行时必须重新读取，不能假定状态没变。
2. **审查待提交内容**：逐项检查已修改、已删除、未跟踪文件，确认属于用户本项目工作；特别排除私钥、`.env`、钱包/真实状态文件、运行目录、日志、临时压测输出、无关 scratch 文件。不能盲目 `git add -A`。
3. **按 §14–§17 做最小代码修复**，不要重做已经完成的 UI / E2E 安全架构，不要改变 dVPN Stage 2–5 的结算语义。
4. **增加对应回归测试**，先跑受影响包测试，再跑完整检查。
5. **更新 §18 指定的项目文档**。`docs/GPT.md` 里的旧问题内容需要标记为历史基线或替换为当前状态，不能让同一文档同时声称“尚未修复”和“已经修复”。
6. **重新运行检查**：

```bash
# JS：逐个文件检查，不要把多个路径当成一个 node --check 参数
for f in web/shared/app.js web/client/client.js web/relay/relay.js web/lab/lab.js; do node --check "$f" || exit 1; done

# Shell syntax
bash -n scripts/run_lab_e2e.sh
bash -n scripts/run_p2p3_onion_e2e.sh
bash -n scripts/run_scheme_a_e2e.sh

# Go
umask 0022
go vet ./...
go build ./...
go test -p 1 -count=1 ./...
go test -race -count=1 ./internal/runtimeview ./internal/lab/... ./internal/escrow ./cmd/matrixlab

git diff --check
```

   如果当前机器具备 TUN / namespace / Foundry，按修复涉及范围重跑对应 E2E；如未重跑，应明确沿用哪次历史报告，不能写成新代码已通过完整 E2E。
7. **实机浏览器验证**：优先用真实 Chromium/Firefox 五个标签页（Lab + Client + Relay 1–3）运行 3–5 分钟，观察页面交互、CPU、Memory、网络和错误；若环境不能做，明确记录未测，不得把 Python 压测当作浏览器 FPS 验证。
8. **Push 前复核**：再次查看完整 `git status --short`、`git diff --stat`、未跟踪文件、敏感文件扫描、`git diff --check` 和测试结果。确认本次应纳入的整个项目工作都被审查，而不是只提交修复补丁而漏掉此前用户正在开发的必要文件。
9. **创建 commit 并 Push**：用户已明确要求 Push。只允许正常 commit 和正常 push 到当前项目 `main` 分支的既有远端；先确认 remote / upstream 和远端分支状态。禁止 `git reset --hard`、`git clean`、强制覆盖、`git push --force`、rebase、stash 或 checkout 丢弃工作。远端有分叉或冲突时停止，不得强推绕过。
10. **最终回报**：提供 commit hash、Push 目标（remote/branch）、最终 `git status --short`、纳入 commit 的文件数量、测试命令及 PASS/FAIL、浏览器实测状态、RunReport 路径；未完成项目明确列出。

## 20. Agent 特别注意

- 当前工作树包含大量既有项目工作，必须在修复前/后对比，保护所有非本任务变更。
- 不要把 `/mnt/data/GEMINI_UI_FREEZE_PERFORMANCE_REVIEW.md` 当成仓库文件，除非用户另行要求将其复制进仓库。它是交给 Gemini 的任务附件。
- 不要只看 `git diff`：新增的未跟踪文件不包含在普通 diff 中，必须逐项审查拟提交文件。
- 测试脚本若仍只存在于 Gemini scratch 目录，不可宣称它们已纳入仓库回归；如决定提交，应先检查内容无密钥、绝对私有路径和临时数据，再放入合适的 `scripts/` 子目录。
- 本次只需把上述收尾问题修好并完成 Push，不要继续扩大功能范围。

---

# 第六部分：2026-12-19 收尾修复落地与实测验收记录

## 21. 已落地修复与代码位置

### 21.1 第一轮 UI 性能与启动器安全（已验收）
- **启动器隔离与零编译清理**：`scripts/run_lab_e2e.sh` 提前在 bash 层处理 `--clean-run`（严格校验 canonical path 与 `.dvpn-lab-run-marker`，零 Go 编译）；启动前执行依赖/TUN/Foundry preflight；每次运行构建到独占 `mktemp -d "${RUN_ROOT_REAL}/dvpn-lab-launcher-XXXXXX"`（`0700` + `.dvpn-lab-launcher-marker`），退出仅删自身临时目录，永不覆盖既有固定路径或仓库 `bin/`。
- **独立 E2E 脚本与 RunDir 原子创建**：`scripts/run_p2p3_onion_e2e.sh`、`scripts/run_scheme_a_e2e.sh` 移除 `mv -n` 直接保留 `mktemp -d`；`internal/lab/supervisor/rundir.go` 使用原子 `mkdir(2)` + `EEXIST` 重试，消除 `os.Rename` 目录竞争。
- **状态 GET 只读内存快照**：`internal/lab/scenario/manager.go` 的 `LabStatusView()`、`ClientStateView()`、`RelayStateView()` 均改为 100% 内存只读快照（0 UDS、0 钱包磁盘读取、0 Escrow RPC）；慢查询移至后台采样器（2s 同步 `dp-agent` 进程、4s 刷新 Escrow/Wallet/Relay 余额，并由写操作立即唤醒）；钱包磁盘读取按 `(mtime, size)` 签名缓存。
- **SSE 降噪与前端单飞调度**：`internal/lab/events/bus.go` 从 `ScopeLab` 过滤高频 `relay.metrics_snapshot` 并提供 `BusStats`；`internal/lab/supervisor/supervisor.go` 的 `MarkExternal()` 按 `(State, PID, ListenAddr, LastError)` 去重，消除每 2s 重复 `process.state_changed` 广播；`web/shared/app.js` 新增 `createRefreshScheduler`（单飞 + `dirty` 合并 + `document.hidden` 暂停/恢复 + 断线重连单次同步）；`web/client/client.js` 与 `web/relay/relay.js` 收到高频快照 SSE 时原地更新 KPI（稳态 0 次 HTTP GET），表格与路径 DOM 仅在签名变更时重建；`web/lab/lab.js` 避免每次刷新重复拉取 `report.json`；`internal/lab/scenario/perf.go` 与 `GET /api/lab/metrics`（严格 `ScopeLab`）提供路由 P50/P95/Max 延迟与响应字节统计。

### 21.2 第二轮 §14–§17 收尾修复（2026-12-19 已落地）
- **§14 全量 Relay 统计与 50 条 UI 展示解耦**：
  - `internal/runtimeview/dto.go` 新增 `ReceiptTotals` 与 `ComputeReceiptTotals(receipts, grants)`，在全量未截断原始 Receipt 上按 `LinkReceipt.LinkKey()`（`(GrantHash, Epoch, CircID, Direction)`）去重并只保留最高 `Seq`（同 `Seq` 取更高 `CumBytes`），确保同一 Grant/Link 的多条累计快照绝不重复求和；`RelaySnapshot` 新增 `TotalConfirmedWireBytes`、`TotalPendingEstimateAmount`。
  - **50 条（`DefaultMaxSummaryItems = 50`）仅为 UI 明细表展示上限，不限制 KPI 全量统计**。
  - `cmd/matrixlab/onion_cmd.go` 引入 `telemetryDetailTracker`，在全量数据上计算 `Totals` 并随 `MetricsOnly` 包继续携带；`internal/lab/scenario/manager.go` 的 `onTelemetryEnvelope()` 直接读取聚合字段写入 `cachedRelayTotals`，不再遍历截断后的 `cp.Receipts`，且 `MetricsOnly` 周期包不重置聚合值、不清空缓存明细。
- **§15 连续 RPC 失败保留 `STALE` 语义**：
  - `internal/lab/scenario/manager.go` 引入 `cachedRelayBal.{hasVerified, lastVerifiedAt}` 与 `walletRPCState.{hasBalance, balance, hasRefundBal, refundBalance, hasOfferings, activeKeyID, denomination, keySetStatus}`，将“是否曾核验成功”与“最近一次 RPC 状态”分离。
  - 状态机语义：`从未核验成功 -> UNVERIFIED（不伪造已核验零值）`；`VERIFIED -> 首次/第二次/连续 N 次 RPC 失败 -> 始终保留最后一次已核验余额、退款余额、KeySet 与 Relay 余额并维持 STALE`；`RPC 恢复 -> 回到 VERIFIED 并更新为最新值`。
- **§16 抗碰撞明细指纹与 Grant 到期边界**：
  - `internal/runtimeview/dto.go` 实现 `DetailsFingerprintAt(grants, receipts, now)`，对排序规范化后的全部 UI 展示字段、授权锁定价格及每条 Grant 的布尔 `Expired` 状态（`ExpiresAt > 0 && nowUnix >= ExpiresAt`）计算长度定界 SHA-256。
  - 不注入原始墙钟时间戳，普通 1s tick 保持 `MetricsOnly: true` 不重发明细数组；Grant 跨过 `ExpiresAt` 时指纹单次跳变并递增 `DetailsVersion` 下发 `Expired=true` 详情。
- **§17 全入口 Preflight、Linux UDS 字节上限与真实并发 RunDir 测试**：
  - **全入口 Preflight**：`Manager.CreateRun()` 与 `StartRun()` 均调用 `runPreflight(profile)`，`cmd/dvpn-lab/main.go` 的 `-run-once` 与交互 `-profile` 均在建目录/监听前执行 `PreflightCheck`；Web UI `POST /api/lab/runs` 缺依赖时返回 HTTP 400 且不留空 RunDir，`component` 不误要求 TUN。
  - **UDS 字节上限校验**：`internal/lab/supervisor/rundir.go` 定义 `MaxUnixSocketPathBytes = 107`（108 字节 `sockaddr_un.sun_path` 预留 NUL）与 `ValidateUDSPathBudget()`，按 UTF-8 字节长度 `len(path)`（覆盖中文等非 ASCII 路径）在 `os.Mkdir` 前校验 `ipc/{tele,dp,esc}.sock`，超限直接报错提示缩短 `--run-root` / `DVPN_LAB_ROOT`，不留半成品目录、不静默截断；`internal/runtimeview/ipc.go`、`internal/lab/supervisor/supervisor.go`、`internal/lab/scenario/dp_agent.go` 同步做兜底校验。
  - **并发 RunDir 测试**：`internal/lab/supervisor/supervisor_test.go` 新增 48-goroutine barrier 并发测试 `TestCreateRunDirConcurrentBarrierNoCollision`（在 `-race` 下通过）。

## 22. 本轮实测结果与明确边界（2026-12-19）

| 检查项 | 命令 / 场景 | 结果 | 备注 |
|---|---|---|---|
| JS 语法检查 | `for f in web/shared/app.js web/client/client.js web/relay/relay.js web/lab/lab.js; do node --check "$f"; done` | PASS | 4/4 文件无语法错误 |
| Shell 语法检查 | `bash -n scripts/run_lab_e2e.sh scripts/run_p2p3_onion_e2e.sh scripts/run_scheme_a_e2e.sh` | PASS | 3/3 脚本语法通过 |
| Go 静态检查与全仓构建 | `umask 0022 && go vet ./... && go build ./...` | PASS | 0 警告、0 错误 |
| Go 全仓串行测试 | `umask 0022 && go test -p 1 -count=1 ./...` | PASS | 全仓全部测试包通过（含 `internal/escrow` Anvil 测试与 `internal/onioncircuit`） |
| Go 重点包 Race 测试 | `umask 0022 && go test -race -count=1 ./internal/runtimeview ./internal/lab/... ./internal/escrow ./cmd/matrixlab` | PASS | 覆盖 §14–§17 全部新增回归测试 |
| 启动器安全与并行测试 | 预置无 marker 同名文件 + `--clean-run` 零编译 + 双进程并发 `component --run-once` | PASS | 已有文件 SHA-256 与 `0600` 权限不变，0 残留 `dvpn-lab-launcher-*` |
| 真实 EVM + 3 跳 TUN 全闭环 | `bash scripts/run_lab_e2e.sh --profile scheme-a-evm-local --run-once`（本机具备 `/dev/net/tun`、`unshare -Urnm`、Foundry `anvil`/`forge`） | PASS (9/9) | Local Anvil ChainID `31337`（仅测试）；RunID: `scheme-a-evm-local-20261219T092544Z-285d2a80`；报告：`/run/user/1000/dvpn-lab-scheme-a-evm-local-20261219T092544Z-285d2a80/report.json`；资金守恒 `600000 = 333600 + 266400` (`conserved=true`) |
| 独立 3 跳 E2E 脚本 | `PADDING_MODE=fixed bash scripts/run_p2p3_onion_e2e.sh` 与 `scripts/run_scheme_a_e2e.sh` | PASS | 两套独立脚本在隔离运行目录下全部通过 |
| 真实浏览器 5 标签页交互检查 | 在内建实时浏览器中同时打开 `http://127.0.0.1:17899` 的 `/lab`、`/client`、`/relay/relay-1..3` 共 5 页并驻留 15.5s，实测点击发送 6434B 流量（2ms）与 Relay-1 结算（+108000 `VERIFIED`） | PASS（功能与接口延迟） | 5 页均 HTTP 200 且 `SSE CONNECTED`，前台页 0 console errors；`/api/lab/metrics` 实测整段约 1 分钟 5 页并发期间 `GET /api/lab/status` 仅 3 次（P95 `0.33ms`）、`GET /api/client/state` 4 次（P95 `0.19ms`）、`GET /api/relay/{id}/state` 14 次（P95 `0.15ms`），`slow_count=0`，`bus_stats.dropped_slow=0` |
| 浏览器 3–5 分钟 FPS / Heap Memory 连续采样 | Chromium / Firefox DevTools Performance & Memory Profiler | **未测** | 内建浏览器沙箱不支持 `page.evaluate` 读取 `performance.memory`，且未执行 3–5 分钟长稳 DevTools 帧率/堆内存曲线采样；不将上述 1 分钟功能检查与接口延迟冒充为 FPS/Memory 采样 |

**其他未覆盖边界**：
- 本机验证仅限 `127.0.0.1` 回环与本地 Anvil ChainID `31337` 虚拟测试积分，不代表公网部署、生产认证或主网资金安全；
- `SummarizeGrantsLimited` / `SummarizeReceiptsLimited` 在展示超过 50 条时仍使用全量排序后截断（O(N log N)），数据正确但大历史规模的 Top-K 堆优化留待后续 P2。

**当前阶段结论：第一轮 UI / Launcher 优化与第二轮 §14–§17 全部收尾修复均已落地并通过回归与实机本地 E2E 验证，仅 3–5 分钟浏览器 DevTools FPS/Memory 曲线仍标记为未测。**
