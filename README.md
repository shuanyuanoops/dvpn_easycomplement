# dvpn-sim

一个以 Go 实现的多跳去中心化 VPN（dVPN）课程/研究原型，重点是把路径建立、逐跳数据传输、服务授权、链路证据、节点审计与结算连接成可检查的流程。

> **当前边界（2026-12-16）**：主数据面仍是固定三跳矩阵路径；Stage 4A/4A-R 的 Link-scope settlement 与 evidence provenance 已完成；Stage 4B 全局 Link identity 尚未实施；Stage 5 仍是提案。项目不是生产 VPN、匿名网络、共识链或真实资金系统。

当前主路径：

```text
client TUN
  -> 第一跳 -> 第二跳 -> 第三跳（exit）
  -> exit TUN -> HTTP
```

payload 只加密给 exit；第一/第二跳只转发密文，不 peel。职责不是身份：
矩阵位置决定这次是第一/第二/第三跳。

## 运行

```bash
bash scripts/run_matrix_dist.sh   # DKG + 加密提交 + Neff shuffle + 2-of-3 解密 + TUN
AUDIT_ENABLED=1 bash scripts/run_matrix_dist.sh  # 主路径 + 客户端随机抽样审计
bash scripts/run_sampling_demo.sh # 随机抽样/NORMAL-WATCH-RESTRICTED 策略演示
bash scripts/run_admission_demo.sh # RESTRICTED 拒绝新 Session + tier 准入演示
bash scripts/run_dht.sh           # 真实 UDP DHT：bootstrap/join put/get
bash scripts/run_evidence_demo.sh # Evidence Collector + Auditor（非物理交付证明）
bash scripts/run_lab_e2e.sh --profile scheme-a-evm-local --auto-buy 10 --auto-connect  # 本地 Anvil 31337 + 3 跳 TUN + 5 页隔离 Web UI（127.0.0.1）
bash scripts/run_lab_e2e.sh --profile scheme-a-evm-local --run-once                    # 本地 EVM + 3 跳 TUN 自动化端到端验证并保留 report.json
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

## 当前实现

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

## 已知限制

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
- [docs/STAGE4B_STAGE5_HANDOFF.md](docs/STAGE4B_STAGE5_HANDOFF.md)：当前最新阶段状态、术语与下一步工作。
- [docs/STAGE4A_R_EVIDENCE_PROVENANCE.md](docs/STAGE4A_R_EVIDENCE_PROVENANCE.md)：Stage 4A-R 实现记录。
- [docs/STAGE4_SETTLEMENT_LINK_SCOPE.md](docs/STAGE4_SETTLEMENT_LINK_SCOPE.md)：Stage 4A 实现记录。
- [docs/STAGE3_SETTLEMENT_ALIGNMENT_DESIGN.md](docs/STAGE3_SETTLEMENT_ALIGNMENT_DESIGN.md)、[docs/STAGE2_QUOTA_DESIGN.md](docs/STAGE2_QUOTA_DESIGN.md)：早期阶段设计/实现记录。
- [docs/AUDIT_INVENTORY.md](docs/AUDIT_INVENTORY.md)：2026-12-13 历史盘点快照，不能单独作为当前状态。
- [docs/HANDOFF.md](docs/HANDOFF.md)、[docs/GPT1.md](docs/GPT1.md)、[docs/GPT2.md](docs/GPT2.md)、[docs/OPTIMIZATION.md](docs/OPTIMIZATION.md)：较早讨论交接/审查/优化快照。
- [docs/GPT.md](docs/GPT.md)：Lab/UI/E2E 性能与安全审查、修复落地与实测验收记录（2026-12-19）。
- [docs/增强.md](docs/增强.md)：身份与问责设计草案，未整体实现。
- [docs/vpn_basics.md](docs/vpn_basics.md)、[docs/part3.md](docs/part3.md)：通用 VPN 与密码学/矩阵学习笔记，不是项目状态文档。
- [CHANGELOG.md](CHANGELOG.md)：历史版本变更。
