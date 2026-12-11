# 交接说明

更新时间：2026-12-11。当前 commit：`v0.69.0` 之后（本地，未 push）。

## 1. 一分钟结论

可运行的主路径已经贯通：

```text
Network DKG (3 dkgd, 2-of-3)
 -> encrypted submissions -> Neff shuffle -> verifier
 -> DHT matrix -> tuple -> client/relay runtime
 -> TLS 1.3 + ECH + pin -> session AEAD
 -> L1 forward/reverse batch receipts
 -> ExitMeter -> Independent Observer
 -> Open/Final Manifest -> Evidence Collector -> Auditor
 -> audit_summary_hash + forward/reverse settlement -> chaind
```

验证：

```bash
go build ./...
go test ./...
bash scripts/run_matrix_dist.sh
bash scripts/run_evidence_demo.sh
```

固定和概率 Padding 都跑过：

```bash
PADDING_MODE=fixed bash scripts/run_matrix_dist.sh
PADDING_MODE=probabilistic bash scripts/run_matrix_dist.sh
```

## 2. 当前各组件的真实状态

| 组件 | 状态 | 说明 |
|---|---|---|
| DKG | 3 进程 | `dkgd` + `dkgctl`；setup 不再写全 share |
| AS partial | 已实现 | `asnode` + DLEQ；publish 只拿 partial |
| Verifier | 独立 | 2-of-3、DLEQ、Neff、矩阵 |
| 矩阵 | 已实现 | 临时 pub + selection 元数据；公开 |
| TLS/ECH | 已实现 | VCA leaf + pin；只到 gateway |
| Session AEAD | 已实现 | init/ack 后 28 B/帧 |
| 逐跳 MAC | 已实现 | HMAC；不是 onion |
| Padding | 已实现 | 固定/概率；可变帧 |
| L1 receipt | 已实现 | 双向 batch、bitmap、双签 |
| ExitMeter | 已实现 | AcceptedIP/Egress/Ingress 分开 |
| Observer | 已实现 | sysfs 接口计数；advisory |
| Collector | 已实现 | `auditor serve`；签名/nonce/幂等 |
| Manifest | 已实现 | Open 在数据前，Final 在关闭时 |
| Auditor | 已实现 | CONSISTENT/INCOMPLETE/CONFLICT/UNVERIFIED |
| ChainAdapter | 已实现 | local HTTP；tx id/status |
| chaind | 模拟 | 单进程 JSON 账本；不是真链 |
| Settlement | 已实现 | forward/reverse 幂等；reverse 需授权 |
| audit summary | 已实现 | evidence audit SHA256 进 settlement |

## 3. 主要不变量

- `matrixlab publish` 不读任何 share 文件。
- `verifier` 不是 publish 自证；AS 返回带 DLEQ 的 partial。
- L1 WireBytes、ExitMeter AcceptedIP、Egress/Ingress 不混算。
- Observer/Collector 是 advisory，不改变 settlement。
- `SettlementEligible()` 对 observer 永远 false。
- 链上不存 payload、目标、原始 receipt/claim/证据。
- `audit_hash` 和 `audit_summary_hash` 都是 client-signed settlement 字段。

## 4. 证据层级

```text
L1 receipt       接收进程确认收到并接受了 wire bytes
ExitMeter        exit 本地 TUN 计数/接受 IP/发送/接收
Observer         sysfs 接口级窗口计数
Collector       节点提交的证据副本验证
Destination     不在当前实现内
```

不能把任一层描述成“网站已收到”的物理交付证明。

## 5. E2E 实际顺序

`run_matrix_dist.sh`：

1. 起 DHT/chaind/VCA；
2. 3 个 `dkgd` + `dkgctl run` + `dkgexport`；
3. 起 3 个 `asnode`；
4. participants init/submit；
5. publish（shuffle + 2 AS partial + DLEQ）+ verifier；
6. matrix/tuple/resolve；
7. exit TUN + HTTP + observer；
8. client session init/ack + TLS/ECH + TUN；
9. forward/reverse L1 batch + ExitMeter；
10. **Open Manifest + Session START 在 curl 前**；
11. 数据；
12. Final Manifest + CLOSE + receipts + exit meter；
13. Auditor + evidence audit + Observer pin；
14. forward/reverse settlement，带 `audit_summary_hash`。

## 6. 已知限制（必须保留在报告里）

- `dkgd`/`asnode` 本地 HTTP，无 mTLS/认证/限流。
- 1 个 AS 离线时 justification 的 share 可被被动协调者拼出。
- Matrix/AS/stake/capacity 元数据是公开自述，未和 chaind registry 绑定。
- 一个进程仍一条 circuit；多 Flow 只做到计量隔离。
- Observer 是 sysfs 接口计数，不是包捕获；不能关联 session。
- `-public lo` 是测试占位，真实部署要换 egress 接口。
- Open Manifest 的 grant hash 是初始 `bytes=0`。
- Observer pin 是签名 JSONL 推导的 first-use pin。
- 没有 50% Session 重建、relay 运行时拒绝/reroute、Data Batch。
- chaind 是模拟账本，不是 Base/Arbitrum 真链。
- 物理交付不可证明。

## 7. 下一步优先级

1. `dkgd`/`asnode` mTLS + publisher 认证/限流；
2. chaind registry 绑定 selection 元数据；
3. 50% Session 重建；
4. relay 运行时容量拒绝 + reroute；
5. Batch/Data Batch 和更正式的 Observer 关联；
6. Base Sepolia ChainAdapter 实现（先测试网）。

## 8. 交接命令

```bash
git log --oneline -10
git status --short
go test ./...
bash scripts/run_matrix_dist.sh
bash scripts/run_evidence_demo.sh
```

不要 push。用户明确说可以推送时才推。
