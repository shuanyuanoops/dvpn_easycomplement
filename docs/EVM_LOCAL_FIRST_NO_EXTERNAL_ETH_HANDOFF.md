# 期末演示交接 · 本地链与三跳

2026-12-24 · `scheme-a-evm-local` · `LabTreasury` v2 · 仅限本机 Anvil 31337 测试积分。旧版 `DVPNVoucherTreasury` 单签说明仅适用于历史后端。保留五个预设节点，运行中可加入独立节点。

## 最短复现

在仓库根目录运行。需要 Linux、Go 1.27、Python 3、非特权 user/net namespace、iproute2、ping、nsenter、TUN、Forge、Anvil 和 solc 0.8.24。可以用 `FOUNDRY_SOLC` 指向已有的编译器。使用短运行路径以适应 Unix 套接字。

```bash
export DVPN_LAB_ROOT="$(mktemp -d /tmp/dv.XXXXXX)"
python3 scripts/verify_open_lab.py --evidence "$DVPN_LAB_ROOT/open.json"
```

脚本独立创建一条链，调用网页使用的正式 HTTP 接口和节点、钱包命令，不附着已有演示。它把六位签名人的密钥放在 Lab 运行目录外。为了可重复选中第六节点，脚本只在本次隔离运行里临时停掉预设节点 3、4、5。程序照常生成签名目录、分配票据、建立三跳并和 Bob 通信。结束时停止自己启动的进程，保留私有测试目录。公开摘要需指定新文件名。

[一次实际运行的节选](evidence/open-lab-anvil-20261224.json)包含总量、各类动作的代表交易和对应块前后的读数。该链已停，重跑会产生新哈希。相同的合约地址可能出现在不同 Anvil 上，需同时核对部署块、代码哈希和当前链。

### 六台都在线时的演示

```bash
python3 scripts/verify_open_lab.py --live-pool
```

这条命令先让 Alice 通过五台预设节点中的三台向 Bob 发送 HTTPS 消息，保持原连接，再登记、质押并启动独立节点。原通道再次发送成功且锁仓不变后，才断开重连。六台都在线时按正常分配结果试至多六次，保留六张券给退出后的最后一次建连。六次都未入选会明确报出该结果，不固定位置或改写抽签。该场次专门验证热加入、实际收款和退出后重新选路，停服直退在前一条命令中验证。

## 课堂现场

```bash
bash scripts/run_lab_e2e.sh --no-autostart
```

打开终端给出的总控台，选择「本地链 + 三跳」。需要在课堂上等到退款时，先在「高级参数」将 24 小时改为 30 秒。启动后可以直接在 Alice 页购买 12 张、建立连接、发 HTTPS 消息，在 Bob 页确认收件，在监督页核对三跳收益。默认代签账户和自动管理的 Anvil 方便快速演示。**若要展示停服退款，从下一节的启动命令开始**，普通模式停止 Lab 会一并停掉它启动的链。

网页的「全自动验收」独占一场全新演示，会主动推进测试链时间检查退款。自持钱包用上面的独立验收脚本或手动操作。不要在已买券的场次重跑全自动验收。

### 自持钱包与独立链

终端一单独运行空白 Anvil。此处 18545 为示例空闲端口。独立链须保留历史状态，使用自动出块、每块一笔交易。

```bash
anvil --host 127.0.0.1 --port 18545 --chain-id 31337 --silent --preserve-historical-states
```

终端二创建钱包。只把公开文件路径传给 Lab。保留此终端中的 `WALLET`，购券日志和网络信息都会写入这个私有目录。换部署请另建钱包。

```bash
PRIVATE="$(mktemp -d /tmp/dv.XXXXXX)"
WALLET="$PRIVATE/wallet"
go run ./cmd/dvpnctl wallet -dir "$WALLET"
export DVPN_LAB_ROOT="$(mktemp -d /tmp/dv.XXXXXX)"
export DVPN_WALLET_PUBLIC="$WALLET/public.json"
export DVPN_LAB_RPC=http://127.0.0.1:18545
bash scripts/run_lab_e2e.sh --no-autostart
```

在网页启动。到总控台「独立节点如何加入」复制首行的 `RUN=...`，在另一个仓库终端设置 `RUN` 和刚才的 `WALLET` 目录。Alice 页的「生成购券命令」显示所选张数与唯一请求号。也可用下例。

```bash
"$RUN/bin/dvpnctl" buy -run "$RUN" -dir "$WALLET" -source buyer -count 12 -id first
```

同一购买重试用原编号。换新购买换编号。过期退款进入退款账户，可用 `-source refund` 再购。购券完成后等 Alice 页可用张数更新再连接。独立钱包持有 EVM 买券和退款私钥。客户端要为当前线路签授权，因此交给它的盲券及其一次性兑换密钥保存在 `RUN/client`，要信任该进程和本机文件权限。不要把整个运行目录或钱包当作报告附件。

### 让组员现场加入第六节点

在本机另一终端设置同一个 `RUN`，保管好 `NODE`。只有 `serve` 需要在前台持续运行。

```bash
NODE="$(mktemp -d /tmp/dv.XXXXXX)/relay-6"
relay6() { "$RUN/bin/dvpnctl" relay -run "$RUN" -id relay-6 -dir "$NODE" -action "$@"; }
ACCOUNT="$(relay6 init)"
printf '%s\n' "$ACCOUNT"
relay6 register
```

在总控台可以看到「质押不足」。在指定账户栏填入上面打印的公开地址，金额填 2000，点击「生成发放提案」。两位管理人各自设置 `RUN` 和 `OWNER_KEY`，分别执行页面给出的同一条命令。默认模拟的签名文件位于 `$RUN/keys/owner-1.key` 至 `owner-3.key`。下面仅示意首次操作，后续应以页面生成的轮次为准。

```bash
"$RUN/bin/dvpnctl" vote -run "$RUN" -key "$OWNER_KEY" -nonce 0 -action credit -to "$ACCOUNT" -amount 2000
```

第一票只有 Vote 事件。不同管理人对相同参数和轮次投第二票才增加发行量。生成命令本身不会改变积分。节点账户有余额后，在节点终端执行。

```bash
relay6 stake -amount 999
# 等候页面显示 999 μCR，仍不可选
relay6 stake -amount 1001
# 此时已锁定 2000 μCR，进程未启动，仍离线
relay6 serve
```

等总控台显示「可选」。独立进程使用自己的 EVM、X25519 和 Ed25519 密钥。只有公有描述符进入 `joins/`，链上登记其摘要与所属账户。控制面核对登记、质押和退出状态，再发 UDP 随机挑战。**新建连接**才按当时合格的节点重签目录、运行原选路和票据流程。已建通道不自动换路。六台同时可选时入选结果随机。专用演示场次可在三个预设节点页暂时停止进程，保留 1、2、6，再连 Alice。总控台无需重启。

Alice 发送消息，确认 HTTP 200 和 Bob 收件。自动结算可直接观察收益，也可手动提交收据。先断开，保留运行目录。可在节点终端用 Ctrl+C 停止服务后执行下列命令，或在另一终端设置相同的 `RUN`、`NODE` 和函数。

```bash
relay6 status
relay6 exit
relay6 collect
# 超过 release 所示 Unix 秒后
relay6 unlock
relay6 status
```

`exit` 立即禁止新授权，已有授权仍受原期限约束。停进程只会离线，不会申请退出。解锁需严格晚于「退出时刻加 10 秒」与所有旧授权结算截止时刻的最大值。`collect` 将待提收益转入登记账户。退出与结算互不代替。节点编号和登记在本次运行内不复用，另一个实例可用 relay-7 等未使用编号。

### 独立管理人与验证者

默认在本机模拟六位签名者并自动启动三个验证进程。同一操作系统用户可访问这些文件。若要分开持有，部署前每位成员各自运行一次 `go run ./cmd/dvpnctl key -key "$MY_NEW_KEY_FILE"`，只交回打印的地址。按顺序设置 `DVPN_LAB_OWNERS` 和 `DVPN_LAB_VALIDATORS`，每项是三个逗号分隔的地址，两组互不重叠。可单独覆盖任一组。

提供验证者地址时 Lab 不再自动启动该组。每人在本机独立终端设置 `RUN`、自己的 `MY_KEY_FILE` 及与地址顺序对应的 `INDEX`（0、1、2），然后运行。

```bash
"$RUN/bin/dvpnctl" review -run "$RUN" -index "$INDEX" -key "$MY_KEY_FILE"
```

页面中的「可达」表示本地套接字连通，不代表已同意业务。验证者各自查链、验授权或双签和计量字段。停一人仍可建连结算。只剩一人时不能为新请求凑足签名，恢复第二人再提交原收据即可。已收集到两份有效签名的动作不因签名人下线失效。管理投票与验证票分开，见[信任边界](SCHEME_A_EVM_TRUST_BOUNDARIES.md)。

### 停服退款与查链

结算并断开后，可在总控台生成暂停提案并由两人分别签署。停止 Lab 及独立验证者，保持终端一 Anvil 运行。从仓库根目录执行下列命令，无须提供 `RUN`、平台令牌或验证签名。

```bash
go run ./cmd/dvpnctl refund -dir "$WALLET"
```

合约以出块时间为准。每份授权到期加原宽限期的最后一秒仍可结算，下一秒才可退款。命令会报告 `waiting`、`refunded`、`amount` 和 `already`。仅退已授权的剩余锁仓，未兑换的盲券仍在储备中。暂停停止注册、追加质押、购券、授权和结算，仍允许退出、提取收益、解锁及到期直退。暂停不顺延宽限期，拖过截止时间的未付收据可能无法再领。自动验收会在专用链上加速时间，手动演示可自然等候。

从区块浏览页保存 `RPC`、`CONTRACT` 和待核对的 `TX`。以下独立读法全程不用 Lab。

```bash
go run ./cmd/dvpnctl inspect -rpc "$RPC" -contract "$CONTRACT" -q "$TX"
go run ./cmd/dvpnctl explore -rpc "$RPC" -contract "$CONTRACT"
# 可选，用装有 Foundry cast 的另一终端查看原始回执
cast receipt "$TX" --rpc-url "$RPC"
```

`explore` 打印本机只读网页地址。`inspect` 可用块号替换哈希，省略查询默认最近 20 块。余额顺序为发行、可用账户、盲券储备、服务锁仓、节点待提收益和节点质押，单位 μCR。回执原文可能含公开账户和业务标识，不要把原始输出与客户端路线拼接发布。

## 演示边界

实际验证为一台 Linux 上的独立进程，依赖本机用户与网络命名空间、共享的运行目录、Unix 套接字和回环 RPC。尚未跨主机联调。模拟 AS 标签不证明运营者独立。Anvil 能被本机控制者重置、改时钟或模拟账户，课程积分没有现实价值。未实现实体交付证明、完全自主收据结算、门限盲签、完整 DAO、争议裁决或自动罚没。
