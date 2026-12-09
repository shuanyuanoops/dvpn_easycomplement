# 当前决策与待办（防忘）

更新时间：2026-12-08。本文记录“已经定的方向”和“还没做的”，避免再被
原型/旧文档带偏。

## A. 已确定的简化

### A1. 取消固定 entry/middle/exit 职责

- relay 是通用节点，只有一把临时公钥；
- 矩阵某一行的第 1/2/3 个位置决定它这次是 entry/middle/exit；
- 同一 relay 在别的行可以做别的角色；
- 不再有 `entry-0 = entry` 这种身份绑定。

当前状态：**部分完成**。`setup` 已用统一 relay 池，按位置 `Resolve`；
但 `matrix.RelayFile` 还保留 `Role` 字符串用于运行时选择 exit/TUN，这个
标签是本地运行参数，不是网络身份。

### A2. id 从协议里删除

- id 不是网络分配的，是脚本手写的；
- 协议不需要 id：只需要地址、临时公钥、矩阵位置；
- 本地可以留随机文件名/调试标签，但不能进入 DHT key、矩阵、publish 输入；
- registry 只需要 `地址/长期公钥`，不需要和临时公钥关联。

当前状态：**未完成**。脚本仍有 `-id client/entry-0/...`，`pub-<id>.json`
仍暴露给 publish。

### A3. 不做 telescoping / 三层 onion 作为硬需求

如果目标只是 **payload 对 exit/dest 保密**：

- 不需要三层 onion；
- client 只需要 exit 的临时公钥，把 payload 加密一次给 exit；
- entry/middle 只转发密文，不 peel；
- 路由元数据单独放，不参与 payload 加密。

三层 onion 能提供的额外东西：

- 每跳独立 key，entry/middle 即使被攻破也不能解 exit 层；
- 配合 tag/seq 做逐跳控制和反向路径；
- 但 **不能隐藏“谁是下一跳/谁是 exit”**，路由头仍然暴露邻居；
- 如果只信任 exit，三层对 payload 没有额外保护，因为 exit 本来就能解。

结论：**取消 telescoping 和“必须三层”**；路径仍可 3 跳，但 payload 只加密
给 exit。需要的话再单独加逐跳控制层。

当前状态：**未改**。matrix TUN 仍是三层 onion；需要改数据面。

## B. DKG

### B1. 2-of-3 DKG 不需要上链

- DKG 本身是 AS 之间的离线协议；
- 链只用于公开承诺/审计/罚没；
- 没有链也可以做 DKG，把承诺放 DHT/透明日志；
- 有链时可以把 commitments 的哈希上链，不需要把 share 上链。

### B2. 当前不是 DKG

- `as-share` 是 3-of-3 XOR；
- 三份必须全部合并；
- publish 能看到三份 share；
- 没有 VSS、没有门限解密。

## C. publish 方案

### C1. 最小可验证方案（先做）

1. participant 用随机 token 提交 pub（DHT key = `submission:<random>`，不含 id）；
2. AS 各自 commit `H(seed_share)`；
3. 全部 commit 后 reveal；
4. 公开 seed，任何人用 seed + pub 列表重算矩阵；
5. publish 只发布矩阵 + seed + commitments，不参与配对决策。

这解决：

- pub→id 不进入 DHT；
- 配对可复算；
- publish 不能事后挑 seed。

不解决：

- 恶意 AS 可以在 reveal 前不提交/消失；
- 没有匿名网络层，token 仍可能按 IP 关联；
- 不是 Neff。

### C2. 完整方案（大工作量）

- 2-of-3 DKG；
- participant 用门限公钥加密临时 pub；
- AS 对密文做 verifiable shuffle（Neff）；
- 门限解密；
- 发布矩阵 + 证明。

工作量：DKG + 门限 ElGamal + Neff shuffle + Fiat-Shamir proof + verifier，
不是一个小函数；Go 标准库不够，需要选曲线/库。

## D. TLS / ECH / usage / 链

- TLS/ECH：入口网关层，和矩阵/TUN 解耦；当前只在 `legacy/`，没有接 matrix TUN。
- usage：当前 `internal/usage` 只在 legacy；matrix TUN 没接 grant/claim。
- 真链：没有；`internal/chain` 是模拟。上链需要确定链、合约、RPC、钱包。

## E. 当前能跑的

```bash
go build ./...
go test ./...
bash scripts/run_matrix_dist.sh   # 分布式 setup + DHT 矩阵 + TUN
bash scripts/run_dht.sh
```

## F. 待办清单

- [x] relay 通用池，不再固定 entry/middle/exit 身份
- [x] 删除协议里的 id（DHT key、矩阵、publish 输入）
- [x] 匿名 token 提交（`subc:<random>`/`subr:<random>`）
- [x] 可验证 seed（DKG 公钥 + shuffle proof 派生；不是单独 commit-reveal）
- [x] 2-of-3 DKG（kyber；dkg.json 仍是进程内模拟）
- [x] 单层 exit payload 加密（取消三层 onion/telescoping）
- [x] matrix TUN 接 TLS/ECH（client↔gateway，gateway→relay 仍 UDP）
- [x] matrix TUN 接 usage grant/claim（exit 方向 payload）
- [x] 真链/模拟链边界确定（chaind 明确是模拟账本）
- [ ] 清理旧文档 `docs/OVERVIEW.md` 的重复/过期段落（README/TORPATH/SCHEME_C 已更新）

## G. 为什么不能一轮全做完

不是单纯“单轮上限”：

- DKG + 门限 + Neff + 证明是一整块密码协议；
- 改成单层 payload 要重写数据面和回复路径；
- TLS/ECH/usage 是另外三条集成线；
- 真链需要先选链和合约。

可以做，但不能把 XOR 说成 DKG，也不能把不可验证矩阵说成可验证。
