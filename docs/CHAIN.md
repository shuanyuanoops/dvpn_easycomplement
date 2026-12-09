# 上链边界（本地模拟链 + 虚拟 CA）

当前没有真链。为了先打通接口，做一个**本地模拟账本** `chaind`，它不是
共识链；以后可替换成真链适配器。

## 1. 什么上链

上链：

- relay 注册：relay 长期 Ed25519 公钥、endpoint、region、价格、质押；
- 质押/解锁；
- 每个 epoch 的 usage 结算：client、node、bytes/packets、amount、grant/claim 哈希；
- 虚拟 CA 的根证书指纹/叶证书指纹（可选）。

不上链：

- payload；
- 目标 IP/域名/SNI；
- 原始 grant/claim 全文（只上哈希/聚合）；
- 逐包日志；
- 临时公钥/矩阵。

## 2. chaind API（本地模拟）

```text
POST /register
  {node, endpoint, region, price, stake, pub, sig}

POST /settle
  {session, client, node, epoch, bytes, packets, amount, grant_hash, claim_hash, pub, sig}

GET /state
GET /health
```

- 所有写操作要 Ed25519 签名；
- 结算要校验 node 已注册、active、stake 足够、epoch 不重复；
- 状态持久化到 JSON，重启可读；
- 没有共识/出块网络，只有单进程账本；这是接口模拟，不是“真链”。

## 3. 虚拟 CA

- `vca init`：生成根 CA（P-256），写 root cert/key；
- `vca issue`：给 gateway 签发叶证书（SAN `dvpn.local`）；
- `matrixgate` 用 leaf cert/key；
- client 用 `-tls-pin <sha256>` 固定叶证书/公钥；
- 链上登记 root/leaf 指纹（可选）；
- 这不是 PKI 生产方案，只是模拟分发和固定。

## 4. usage 的链上部分

链下：

- client 签 grant；
- exit 签 claim；
- `cmd/settle` 验证签名和 `min(grant,claim)`。

上链：

- 只提交结算结果（paid bytes/packets、amount、grant/claim hash）；
- 链校验 node 注册/质押/epoch，不重算 payload；
- 链不保存原始 grant/claim。

## 5. 验收

- `go test ./...`；
- `chaind` 注册、结算、重启持久化；
- `vca` 签发证书，client pin 成功；
- 现有 TLS/ECH/TUN/usage 脚本仍通过；
- 链上 state 能看到 node 和 settlement。


## 6. 当前实现状态

- `cmd/chaind`：HTTP 模拟账本，JSON 持久化，注册/结算/state/health；
- `cmd/chainclient`：keygen/register/settle/state；结算用 `usage.Settle`；
- `cmd/vca`：root CA + leaf 签发；
- `cmd/matrixgate -cert/-key` 用 VCA leaf；client `-tls-pin`；
- `scripts/run_matrix_dist.sh` 已验证：TLS/ECH/pin、usage、chaind 注册+结算。
- 仍不是共识链；不要把它描述成真链。


## 7. 链的选择建议

当前课程/原型阶段：继续用 `chaind` 本地模拟账本，接口稳定后再换适配器。

如果要选真链，建议 **EVM 兼容 L2**（Base 或 Arbitrum）：

- 低费用，适合按 epoch 批量结算，不是每包一笔；
- USDC/稳定币和钱包生态成熟；
- Solidity 合约 + EIP-712 签名，registry/stake/settlement 都能写；
- 隐私：链上只放哈希/聚合，不放 payload/目标/原始 usage。

不建议现在选：

- Ethereum 主网：每笔结算太贵；
- Cosmos 应用链：要自己运维验证人/共识，课程阶段太重；
- Solana：性能好，但团队要接受 Rust/账户模型，EVM 生态更通用。

具体做法：先写 `ChainAdapter` 接口，`chaind` 是实现一；真链用 Base Sepolia/Arbitrum Sepolia
测试网，合约只存 node registry、stake、epoch settlement root/hash。

## 8. 传输不上链

链不适合承载 VPN 数据面：

- 每包上链费用/延迟不可接受；
- 链上公开，会泄露流量元数据；
- 链无法提供低延迟转发；
- 隧道 key、payload、目标都不应上链。

链只做：

- relay 注册/质押；
- usage 结算/争议；
- CA 根/叶指纹（可选）；
- epoch 的 settlement root/hash。

## 9. client 签名 payload 能做什么

“payload 用 client 私钥签名，dest 用 client 公钥验证”：

- 签名 = 用 client **私钥**签，dest 用 client **公钥**验；
- 能证明“这个 payload 确实来自持有该私钥的人”，并保证完整性；
- 不提供机密性：payload 仍然明文，除非另外加密；
- dest 必须知道/信任 client 公钥；
- 普通网站不认识 dVPN client 的 key，也不会验证它；
- 每包签名开销大，通常签批次/流，或用 AEAD；
- 签名不能防止 exit 丢包、重放、流量分析。

普通 HTTPS 已经提供：

- client 到 dest 的加密；
- dest 证书认证；
- 完整性。

dVPN 只应该转发这些端到端密文，不应该要求 dest 验证 dVPN 层签名。
如果 dest 是 dVPN-aware 服务，可以额外做 client 凭证/签名，但那是应用层，不是链。

## 10. 链的特征对比

| 链 | 安全/去中心化 | 费用 | 最终性 | 合约 | 运维 | 适合 |
|---|---|---|---|---|---|---|
| Ethereum L1 | 最高 | 高 | 分钟级 | Solidity/EVM | 低（用现成） | 大额结算，不适合微支付 |
| Base (L2) | 继承 Ethereum，sequencer 较集中 | 低 | 软确认快，提现慢 | EVM | 低 | dVPN 注册/批量结算，推荐 |
| Arbitrum (L2) | 继承 Ethereum，较成熟 | 低 | 软确认快，提现慢 | EVM | 低 | 同 Base，偏 DeFi/生态 |
| Optimism (L2) | 继承 Ethereum | 低 | 软确认快，提现慢 | EVM | 低 | 同 L2 |
| Solana | 高吞吐，验证者集中度较高 | 很低 | 秒级 | Rust/账户模型 | 中 | 高频微支付，但团队要会 Rust |
| Cosmos appchain | 自主，但需自建验证人 | 自定 | 秒级 | CosmWasm/自定义 | 高 | 有自己 token/经济模型 |
| Polygon PoS / BNB | EVM 便宜 | 低 | 快 | EVM | 低 | 低成本，但去中心化较弱 |

推荐：

- 课程/原型：`chaind` 模拟账本；
- 真链第一阶段：**Base Sepolia 或 Arbitrum Sepolia**；
- 合约只存 registry/stake/settlement hash/amount；
- 用 USDC/稳定币，按 epoch 批量结算；
- 不把 payload/目标/原始 usage 上链。
