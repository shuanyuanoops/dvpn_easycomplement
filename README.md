# dvpn-sim

一个以 Go 实现的多跳去中心化 VPN（dVPN）课程/研究原型，重点是把路径建立、逐跳数据传输、服务授权、链路证据、节点审计与结算连接成可检查的流程。

## 先选演示路线

| 入口 | 数据面 | 记账与证据 |
| --- | --- | --- |
| `scripts/run_lab_e2e.sh --profile scheme-a-evm-local` | Client TUN → TLS 1.3/ECH/pin → matrixgate → UDP 三跳逐层洋葱 → Exit TUN → 本地 HTTP / HTTPS | 回环 Anvil 31337 的 `LabTreasury` 记录虚拟积分、质押、授权、累计结算和退款。管理和服务验证各需独立的 2/3 同意 |
| `scripts/run_lab_e2e.sh --profile scheme-a-local` | 同一套 Lab 和三跳 TUN | Go JSON Escrow 持久化虚拟积分，适合无 Foundry 的对照 |
| `scripts/run_matrix_dist.sh` | 旧矩阵按位置转发，仅出口解密 payload | L1 批量收据、抽样、Manifest、chaind。下文矩阵阶段的约束仅适用于这条路线 |

Lab 只用于本机课程实验。默认演示账户由 Lab 代签。用户可以独立生成钱包，管理人与验证者也可只提供公开地址。盲签发行仍由单一服务完成。收据按链路计量，无法证明实体网络交付或匿名性。

**期末演示入口**　[第六节点、联签、自持钱包与停服退款](docs/EVM_LOCAL_FIRST_NO_EXTERNAL_ETH_HANDOFF.md) · [信任边界](docs/SCHEME_A_EVM_TRUST_BOUNDARIES.md) · [实验报告](docs/EXPERIMENT_REPORT_DRAFT.md) · [一次隔离验收的公开读数](docs/evidence/open-lab-anvil-20261224.json)

## Scheme A 三跳 Lab

需要 Linux、Go 1.27、Python 3、iproute2、可用的非特权 user/net namespace、`nsenter`、`ping` 与 `/dev/net/tun`。EVM 路线还需 Anvil、Forge 和配置指定的 solc 0.8.24。脚本在独立命名空间内建网。只用虚拟积分和回环地址。选较短的运行根目录，避免 Unix 套接字超过 107 字节。

```bash
export DVPN_LAB_ROOT="$(mktemp -d /tmp/dv.XXXXXX)"
# 另起独立 Anvil 和 Lab，一次验证第六节点、外部持钥、故障门槛、停服退款与查链
python3 scripts/verify_open_lab.py --evidence "$DVPN_LAB_ROOT/open.json"

# 五台预设节点保持在线，原通道内加入第六节点，再正常重连与退出
python3 scripts/verify_open_lab.py --live-pool

# 每次独立验收，结束后保留该次 report.json
bash scripts/run_lab_e2e.sh --profile scheme-a-evm-local --run-once
bash scripts/run_lab_e2e.sh --profile scheme-a-local --run-once

# 单独开一场交互演示，按终端给出的地址打开网页
bash scripts/run_lab_e2e.sh --no-autostart
# 或直接命令行自动建好本地链并连上三跳
bash scripts/run_lab_e2e.sh --profile scheme-a-evm-local --auto-buy 10 --auto-connect
```

1. **网页交互**。选择「本地链 + 三跳」，点「启动环境」。初始池有五个单机进程和模拟 AS 标签。后续建连会重新检查链上登记、至少 1,000 μCR 的质押、退出状态和 UDP 在线应答，再签发目录并选三跳。第六节点的命令在总控台候选池下方。进入候选池不保证入选。
2. **Alice 与 Bob**。网页默认选择 24 小时授权、自动结算、每券 100,000 μCR、每份授权 96,000 B 和出口上行回包联动。首次建连用 6 张券。可在 `/client` 发 HTTPS 或 HTTP 消息，在 `/dest` 查看。想演示近期到期退款，在启动前把授权改为 30 秒。
3. **账目**。总控台使用服务快照，发放或暂停按钮只生成管理提案。`/auditor` 将最近一次 RPC 快照和本地双签记录对账。`/auditor/chain` 按完整哈希或块号直接读链。虚拟积分总发行等于账户余额、盲券储备、授权锁仓、节点待提收益和质押之和。停服后仍要读链或退款，需提前启动独立的本机 Anvil，操作见交接文档。
4. **命令行对照**。`--auto-buy 10 --auto-connect` 保留 5 券建连、9,600 B 授权和手动结算。发送 6,400 B 后可在各入选节点结算、重放。重连时可另开一场用 `--seed-alice 1200000 --auto-buy 20 --auto-connect`。短探测也可能续期。完整自动验收用未使用的演示账户，另起运行可保留原演示。

运行目录含令牌、支付凭据和盲券，勿分享整个目录。自持模式另行保管钱包目录。并行构建时可将 `FOUNDRY_OUT` 与 `FOUNDRY_CACHE_PATH` 设为独占目录中的绝对路径。

### 持续传输与在线付款

不加 `--mode` 时仍是 `demo`，单份授权 9600 B，交互页手动结算。下面两种可选模式适用于 Go JSON 和本地 Anvil 的 Scheme A 固定填充路线。`stream` 根据两个方向的计量速率、续期耗时和在途余量提前换券。`control` 保持相同预算、信用窗口、后台结算和切换保护，只改成正向耗尽再换、反向使用约 60% 时换。

```bash
# 沿用上面的独占 DVPN_LAB_ROOT。每条命令都会创建新运行
bash scripts/run_lab_e2e.sh --profile scheme-a-local --mode stream --run-once
bash scripts/run_lab_e2e.sh --profile scheme-a-local --mode control --run-once
# 交互时每 4096 B 间隔 35 ms，方便观察传输中的付款
bash scripts/run_lab_e2e.sh --profile scheme-a-evm-local --mode stream \
  --auto-buy 40 --auto-connect --stream-pace-ms 35
```

也可用 `--no-autostart`，在 Lab 选择路线、固定填充和持续传输，启动后在 Client 买券并连接。发送 65536 B，观察 Lab 后台实付和各 Relay 的已付余额，再手动重放已付收据、断开并恢复日志。建连需 5 张券，正向每轮再用 2 张，反向用 3 张。可用券不足时先断开，只有预算有余才能补购。Go 交互建议加 `--grant-ttl 120`，一次性验收会实际等待退款时间。

默认虚拟预算 480 万，40 张券各 12 万，单份授权 33600 B，每链路未确认上限 7200 B。默认 TTL 为 Go 12 秒、Anvil 300 秒，结算宽限 4 秒。`--measure` 仍用于原短测。参数范围、长传输命令、实测对照和限制见 [持续传输实验记录](docs/ADAPTIVE_STREAM.md)。

### 可选双缓冲与反向提前量实验

`stream` 默认仍使用单缓冲和 1/3 反向提前量上限。可独立加 `--reverse-cap half` 放宽到 1/2，或加 `--double-buffer` 提前兑付下一组授权。两项也能在 Lab 新建运行时选择。正向仍受原信用窗口约束。`control`、`demo` 和 `--measure` 保持各自原有用途。

```bash
export DVPN_LAB_ROOT="$(mktemp -d /tmp/db.XXXXXX)"
# Go JSON 双缓冲，反向仍限制在 1/3
bash scripts/run_lab_e2e.sh --profile scheme-a-local --mode stream --double-buffer --run-once
# 回环 Anvil，双缓冲并放宽反向上限
bash scripts/run_lab_e2e.sh --profile scheme-a-evm-local --mode stream --double-buffer --reverse-cap half --run-once
# 串行运行两后端五组策略，默认每格 5 次。需先备好离线依赖和 solc
python3 -B scripts/compare_grants.py --suite m > "$DVPN_LAB_ROOT/grants.csv"
```

双缓冲会提前消费虚拟券并锁定积分。旧授权有效时仍可传输，等下一组兑付、验签、日志确认完成，到切换点再安装。未启用的预付款同样要严格超过到期加宽限才能退回。本机 64 KiB 突发主试验中，反向 60 轮都未在旧额度用完前备齐。双缓冲放宽到 1/2 后较双缓冲 1/3 有改善，仍未超过原 stream 的中位吞吐，建议按实验选用。详见 [五组对照和复测说明](docs/GRANT_BUFFER_EXPERIMENT.md) 与 [逐次读数](docs/grant_buffer_samples.csv)。

### 固定填充与概率填充对照

```bash
python3 scripts/compare_lab.py --samples 2
python3 scripts/compare_lab.py --samples 1 --demo --profile scheme-a-evm-local
```

每种填充各运行指定次数，交替顺序，每次由 Lab 新建目录。默认 Go JSON 短测传 3072 B，单份 Grant 上限 20000 B（60000 积分 ÷ 3 积分/B），验收要求无需续期。`--demo` 保留 6400 B、9600 B 授权的频繁续期实验。固定 1200 B 帧每份只能发 8 帧。默认 600000 积分买 10 张，建连用 5 张，全程反向续期用 3 张、正向用 2 张。反向至多 16 帧，按 MTU 800 算连 16 KiB 净数据也装不下。额度切换时可能丢帧，由 TCP 重传。

输出逐行 JSON 和各模式成功数、失败数及成功样本中位数。任何失败都会返回非零。应用净吞吐为 `8 × payload_bytes / total_us` Mbit/s，计时从 HTTP GET 到读完正文。逐节点正反向字节来自付费双签收据，两条正向加三条反向得到 `paid_wire_bytes`，再除以净数据量得到单位开销。客户端到入口的正向字节单列作流控。计量含预热 ICMP、TCP 和重传，HTTP 计时不含预热、建链、结算或退款。续期数按新增 Grant 计，`grant_drops` 包含在 `meter_drops` 内。短测不能推断 64 KiB 以上信用窗口性能或广域网吞吐。

## 旧矩阵路线及其他脚本

Stage 4A/4A-R 的 Link-scope settlement 与 evidence provenance 已完成。Stage 4B 全局 Link identity 尚未实施，Stage 5 仍是提案。

```bash
bash scripts/run_matrix_dist.sh   # DKG + 加密提交 + Neff shuffle + 2-of-3 解密 + TUN
AUDIT_ENABLED=1 bash scripts/run_matrix_dist.sh  # 主路径 + 客户端随机抽样审计
bash scripts/run_sampling_demo.sh # 随机抽样/NORMAL-WATCH-RESTRICTED 策略演示
bash scripts/run_admission_demo.sh # RESTRICTED 拒绝新 Session + tier 准入演示
bash scripts/run_dht.sh           # 真实 UDP DHT：bootstrap/join put/get
bash scripts/run_evidence_demo.sh # Evidence Collector + Auditor（非物理交付证明）
PADDING_MODE=fixed bash scripts/run_scheme_a_e2e.sh   # 独立 Scheme A（本地 Go JSON Escrow + 3 跳 TUN）端到端脚本
PADDING_MODE=fixed bash scripts/run_p2p3_onion_e2e.sh # 独立 3 跳洋葱 TUN 端到端脚本
go run ./cmd/torpathsim -clients 1000 -relays 30
```

仿真/链：

```bash
go run ./cmd/sim -scenario all
go run ./cmd/bench
go run ./cmd/chain
go test ./...
```

## 旧矩阵路线的实现

- **网络 DKG**：3 个 `dkgd` 进程，Pedersen 2-of-3，签名 envelope 走 HTTP；`dkgctl` 只协调，不组装 share；`dkgexport` 转成 asnode/publish 格式。
- **提交加密**：participant 把临时 X25519 公钥拆成两段，用门限公钥做
  ElGamal 加密；DHT 里只有随机 token 和密文，没有 id。
- **Neff shuffle**：`SequencesShuffle` 对两段做同一置换，prover/verifier
  校验；证明写入 `shuffle-proofs.json`。
- **门限解密**：任意 2 个 AS share 恢复共享点，还原 32 B pub；1 份不能。
- **矩阵**：当前按临时公钥和三跳位置组织路径；尚无 Stage 4B 规划的全局相邻 Link identity，不能将位置号当作通用节点身份。
- **DHT**：`subc:<token>`/`subr:<token>` 存密文，`matrix` 存矩阵。
- **数据面**：首包 session init/ack，之后 session AEAD；不再每包 X25519；
  概率 Padding + 可变帧（TLS 2 B 长度前缀）；第一/第二跳只转发。
- **TLS/ECH + pin**：client 到 `cmd/matrixgate` 是 TLS 1.3 + ECH；VCA 签发
  leaf，client 用 `-tls-pin` 固定 leaf SHA-256；网关把固定 1200 B 帧转 UDP。
- **L1 链路计量**：Forward/Reverse 独立 Batch Receipt、bitmap、双签与 Flow/Session 绑定；计量口径是 WireBytes，不等于 IP payload，也不是公网交付证明。
- **Grant / Quota**：Grant 事前约束 Client、Node、Session、Link、Direction、Epoch、额度、价格和有效期；本地 Quota Ledger 支持 Reserve / Commit / Release，并用 flock Lease 防止多进程重复消费。
- **Evidence / Coverage**：Evidence Collector 收集 Receipt 与 Manifest；Auditor 验证证据；Coverage v2 保存 pair-level receipt provenance，NodeReport Builder 按 provenance 重验双签 Receipt。
- **Claim / NodeReport / Settlement**：Claim 是节点声明；NodeReport 汇总按证据重算的 Verified；chaind 校验 Grant、身份、额度、锁定价格与结算 scope 后记录 Settlement。Stage 4A 已支持按 Link 独立结算。
- **Half Receipt**：Receiver 单边签署的辅助证据，不等于双签 Receipt，不能直接增加 Verified 或计费。
- **随机抽样问责**：Client 跟踪 IPv4/TCP 流候选，生成 Merkle commitment；Auditor 选择样本并验证 inclusion proof，输出 NORMAL/WATCH/RESTRICTED，不自动罚没。
- **准入**：Client 可按状态/tier 拒绝不符合策略的 Exit；publish 可过滤受限/低 tier relay。当前没有运行时 reroute。
- **本地模拟链**：`cmd/chaind` 是单进程本地账本，不是共识链；Settlement 是账面记录，不代表真实用户扣款、资金托管或链上支付。

## 目录

```text
cmd/matrixlab/       init/publish/tuple/resolve/dkg/relay/client 主流程
cmd/matrixgate/      TLS 1.3 + ECH 入口
cmd/dkgd/ asnode/ verifier/  网络 DKG 与门限验证
cmd/auditor/         Receipt、Manifest、Coverage、Sampling、NodeReport 审计
cmd/chaind/          本地模拟账本服务
cmd/chainclient/     注册、Grant 与 Settlement 客户端
cmd/evidence-uploader/  Collector 证据上传
cmd/samplinglab/     抽样策略仿真/演示数据生成
cmd/dhtnode/         真实 UDP DHT 节点
internal/threshold/  DKG + 门限 ElGamal + Neff shuffle
internal/setup/      participant、tuple、resolve
internal/torpath/    矩阵/AS share 辅助
internal/dhtnet/     DHT 网络
internal/matrix/     运行时矩阵
internal/linkmeter/  双向 Batch Receipt 与链路计量
internal/usage/      Grant / Claim 类型与计量原语
internal/coverage/   Coverage v2 与 receipt provenance
internal/nodesettle/ NodeReport 构建与 Verified 重算
internal/evidence/   Collector、Manifest、Evidence Audit
internal/receiptstate/ Receipt 确认/拒签状态机
internal/sampling/   客户端抽样、Merkle、Select、Reveal、Stats
internal/reputation/ 服务等级、Wilson、渐进状态机
internal/chainstore/ 模拟链状态、Grant 注册与结算
scripts/             集成与演示脚本
legacy/              旧 UDP/TUN/TLS/usage/controller 路径
```

## 旧矩阵路线的已知限制

- 网络 DKG 已是 3 个 dkgd 进程；但 dkgd/asnode 无 mTLS/认证，1 个 AS 离线时 justification 的 share 可被被动协调者拼出。
- dkgd/asnode 仍是本地 HTTP，无认证/TLS；publish 不读 share，但 AS partial 依赖 DLEQ 和本地 trust。
- `verifier` 是独立进程，但 AS partial 的 2-of-3 信任假设仍是“最多一个 AS 合谋”。
- TLS 只保护 client↔gateway；gateway→位置0、relay 之间仍是 UDP，payload 只有到 exit 的单层加密。
- VCA 是虚拟 CA；client 用 leaf pin，不是公共 PKI；无 CRL/OCSP/轮换。
- L1 是 batch receipt（256 帧/100ms），不是 per-frame；结算是传输费，不是交付费。
- 随机抽样只覆盖 IPv4/TCP 双向流；假定 client 诚实登记/分类，commitment 不证明集合完整。
- `RESTRICTED` 已接入 client 准入和 publish 过滤；矩阵是 per-epoch 预计算，
  没有运行时 reroute；没有自动罚没/申诉流程。
- `operator_id` 是公开自述，未和 chaind registry 绑定；seed 仍是原型信任。
- 矩阵不是每个请求现算；按需 per-session 路径选择还没做。
- 一个进程仍一条 circuit；50% 生命周期未实现。
- Stage 4A 的多 Link 独立结算不等于任意多路径数据面已实现；Stage 4B 全局 Link identity 尚未实施。
- Stage 5（双边范围证据、Half Receipt Collector、EvidencePackage、Cross-Hop Audit 等）仍是提案，不能写成已有能力。
- Exit 的本机 TUN 完整写入是当前本地交付边界，不证明公网目标已经收到数据。
- `Held` 只是 Claim 与 Verified 差额的记账状态，不是 escrow；没有真实资金托管或自动 Slash。
- 选路元数据未认证，relay 运行时拒绝/reroute 未接。
- 逐跳 MAC 已加（链路认证，不是 onion）；双向 receipt 已做，50% 重建未做。
- Session AEAD 已做；概率 Padding 已做；Data Batch 未做。
- `chaind` 是单进程模拟账本，没有共识/出块/重组；不是真链。
- DHT 不是完整 Kademlia；提交 token 仍可能按网络层关联。
- `cmd/torpathsim` 是早期矩阵模拟，不是当前主路径。

文档入口：
- [AGENTS.md](AGENTS.md)：仓库约束与工程导航。
- [docs/STAGE4B_STAGE5_HANDOFF.md](docs/STAGE4B_STAGE5_HANDOFF.md)：旧矩阵路径的阶段状态、术语与下一步工作。
- [docs/STAGE4A_R_EVIDENCE_PROVENANCE.md](docs/STAGE4A_R_EVIDENCE_PROVENANCE.md)：Stage 4A-R 实现记录。
- [docs/STAGE4_SETTLEMENT_LINK_SCOPE.md](docs/STAGE4_SETTLEMENT_LINK_SCOPE.md)：Stage 4A 实现记录。
- [docs/STAGE3_SETTLEMENT_ALIGNMENT_DESIGN.md](docs/STAGE3_SETTLEMENT_ALIGNMENT_DESIGN.md)、[docs/STAGE2_QUOTA_DESIGN.md](docs/STAGE2_QUOTA_DESIGN.md)：早期阶段设计/实现记录。
- [docs/AUDIT_INVENTORY.md](docs/AUDIT_INVENTORY.md)：2026-12-13 历史盘点快照，不能单独作为当前状态。
- [docs/HANDOFF.md](docs/HANDOFF.md)、[docs/OPTIMIZATION.md](docs/OPTIMIZATION.md)：较早讨论交接/审查/优化快照。
- [docs/GPT.md](docs/GPT.md)：Lab/UI/E2E 性能与安全审查、修复落地与实测验收记录（2026-12-19）。
- [docs/增强.md](docs/增强.md)：身份与问责设计草案，未整体实现。
- [docs/vpn_basics.md](docs/vpn_basics.md)、[docs/part3.md](docs/part3.md)：通用 VPN 与密码学/矩阵学习笔记，不是项目状态文档。
- [CHANGELOG.md](CHANGELOG.md)：历史版本变更。
