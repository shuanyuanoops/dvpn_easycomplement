#!/usr/bin/env python3
"""Run a private, disposable local chain. Never attach to a running demo."""
import argparse
import http.client
import http.cookiejar
import json
import os
from pathlib import Path
import socket
import subprocess as sp
import tempfile
import time
import urllib.error
import urllib.request


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_for(fn, timeout=15):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            result = fn()
            if result:
                return result
        except (urllib.error.URLError, ConnectionError):
            pass
        time.sleep(.25)
    raise RuntimeError("condition timed out: " + fn.__name__)


def main():
    if not __debug__:
        raise SystemExit("run without -O so acceptance assertions stay active")
    options = argparse.ArgumentParser(description=__doc__)
    mode = options.add_mutually_exclusive_group()
    mode.add_argument("--live-pool", action="store_true", help="join during an existing connection and keep all presets online")
    mode.add_argument("--evidence", type=Path, help="write a new public summary, excluding paths, secrets and circuit IDs")
    args = options.parse_args()
    output = args.evidence
    budget = 4800000 if args.live_pool else 1200000
    work = Path(tempfile.mkdtemp(prefix="dv.", dir="/tmp"))
    os.umask(0o077)
    print("isolated run", work, flush=True)
    lab, ctl = work / "lab", work / "dvpnctl"
    for binary, package in ((lab, "dvpn-lab"), (ctl, "dvpnctl")):
        sp.run(["go", "build", "-o", binary, "./cmd/" + package], check=True)
    wallet, operator = work / "wallet", work / "operator"
    sp.check_output([ctl, "wallet", "-dir", wallet])
    ui_port = port()
    ui = "127.0.0.1:" + str(ui_port)
    rpc_port = port()
    while rpc_port == ui_port:
        rpc_port = port()
    rpc = "http://127.0.0.1:" + str(rpc_port)
    env = dict(os.environ, DVPN_WALLET_PUBLIC=str(wallet / "public.json"), DVPN_LAB_RPC=rpc)
    for role in ("owner", "validator"):
        env["DVPN_LAB_" + role.upper() + "S"] = ",".join(
            sp.check_output([ctl, "key", "-key", work / f"{role}-{i}.key"], text=True).strip()
            for i in (1, 2, 3))
    clients = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                         urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    procs = []
    log = (work / "process.log").open("wb")

    def start(args):
        p = sp.Popen(args, env=env, stdout=log, stderr=log)
        procs.append(p)
        return p

    def stop(p):
        if p.poll() is None:
            p.terminate()
            p.wait(timeout=45)

    def eth(method, *params):
        req = urllib.request.Request(rpc, json.dumps(dict(jsonrpc="2.0", id=1, method=method, params=params)).encode(),
                                     {"Content-Type": "application/json"})
        with clients.open(req, timeout=10) as result:
            return json.load(result)["result"]

    tokens = {}

    def api(role, path, body=None, reject=""):
        def request(endpoint, data=None):
            req = urllib.request.Request("http://" + ui + endpoint, data, {
                "Origin": "http://" + ui, "Content-Type": "application/json",
                "X-CSRF-Token": tokens.get(role, "")})
            with clients.open(req, timeout=120) as res:
                return res.read()
        if role not in tokens:
            request("/" + role)
            tokens[role] = json.loads(request("/api/" + role + "/session"))["csrf_token"]
        try:
            raw = request("/api/" + role + "/" + path, None if body is None else json.dumps(body).encode())
        except urllib.error.HTTPError as e:
            reason = json.load(e).get("error", "")
            if reject and reject in str(reason):
                return
            raise RuntimeError(f"{role} {path}: {str(reason)[:180]}") from None
        assert not reject, "unexpected approval"
        return json.loads(raw)

    try:
        start(["anvil", "--host", "127.0.0.1", "--silent", "--preserve-historical-states",
               "--port", str(rpc_port), "--chain-id", "31337"])
        assert wait_for(lambda: eth("eth_chainId")) == "0x7a69"
        platform = start([lab, "-listen", ui, "-run-root", work])
        wait_for(lambda: api("lab", "status"))
        run_id = api("lab", "runs", {"profile": "scheme-a-evm-local"})["run_id"]
        st = api("lab", f"runs/{run_id}/start", {
            "seed_alice": budget, "grant_ttl_sec": 60, "grace_sec": 8, "auto_settle": False,
            "transfer": dict(mode="demo", denomination=100000, grant_bytes=96000,
                             vouchers=12, pay_exit_forward=True, price_per_byte=1)})
        root = Path(st["run_dir"])
        assert root.parent == work and st["evm"]["rpc_url"] == rpc
        contract = st["evm"]["contract_address"]
        props = dict(run_id=run_id)

        def call(sig):
            selector = eth("web3_sha3", "0x" + sig.encode().hex())[:10]
            return int(eth("eth_call", {"to": contract, "data": selector}, "latest"), 16)

        def cmd(op, *args, reject=False):
            res = sp.run([ctl, op, "-run", root, *args], capture_output=True, text=True, timeout=55)
            if reject:
                assert res.returncode != 0
                return
            if res.returncode:
                raise RuntimeError(f"{op}: {res.stderr[:160]}")
            return res.stdout.strip()

        def vote(i, nonce, action, *extra):
            return json.loads(cmd("vote", "-key", work / f"owner-{i}.key", "-nonce", str(nonce),
                                  "-action", action, *extra))["executed"]

        assert not any((root / "keys").glob("validator-*.key"))
        assert not any((root / "keys").glob("owner-*.key"))

        def reviewer(i):
            return start([ctl, "review", "-run", root, "-key", work / f"validator-{i+1}.key", "-index", str(i)])

        def check_review(index, receipt):
            with socket.socket(socket.AF_UNIX) as sock:
                sock.settimeout(5)
                sock.connect(str(root / f"ipc/v{index}.sock"))
                body = json.dumps(dict(Receipt=receipt)).encode()
                sock.sendall(b"POST /review HTTP/1.1\r\nHost: member\r\nContent-Length: "
                             + str(len(body)).encode() + b"\r\n\r\n" + body)
                with http.client.HTTPResponse(sock) as response:
                    response.begin()
                    return response.status

        members = [reviewer(i) for i in range(3)]
        wait_for(lambda: api("lab", "status")["pool"]["reviewers"] == 3)

        def relay(action, *args, reject=False):
            return cmd("relay", "-dir", operator, "-id", "relay-6", "-action", action, *args, reject=reject)

        def sixth(state):
            rows = api("lab", "status")["pool"]["rows"] or []
            return next((row for row in rows if row["id"] == "relay-6" and row["state"] == state), None)

        def connect():
            r = api("client", "connect", dict(props, grant_ttl_sec=180, grant_bytes=96000))
            chosen = {x["relay_id"] for x in r["hops"]}
            assert len(chosen) == 3
            return chosen

        def message():
            result = api("client", "traffic", dict(props, target="inbox", to="bob", message="three hops", app_encrypt=True))
            assert result["ok"] and result["encrypted"] and result["http_status"] == 200
            return result

        if args.live_pool:
            # Reserve six grants each for the old path and the post-exit path.
            cmd("buy", "-dir", wallet, "-id", "live", "-count", "48")
            original = connect()
            message()
            before = call("totalGrantLocked()")
            assert "relay-6" not in original and before == 600000

        who = relay("init")
        relay("register")
        wait_for(lambda: sixth("质押不足"))
        credit = ("-amount", "2000", "-to", who)
        assert not vote(1, 0, "credit", *credit)
        cmd("vote", "-key", work / "owner-1.key", "-nonce", "0", "-action", "credit", *credit, reject=True)
        assert call("totalIssued()") == budget + 10000
        assert vote(3, 0, "credit", *credit)
        assert call("totalIssued()") == budget + 12000
        relay("stake", "-amount", "999")
        wait_for(lambda: (sixth("质押不足") or {}).get("stake") == 999)
        relay("stake", "-amount", "1001")
        wait_for(lambda: sixth("离线"))
        node = start([ctl, "relay", "-run", root, "-dir", operator, "-id", "relay-6", "-action", "serve"])
        wait_for(lambda: sixth("可选"))
        assert call("totalStaked()") == 12000
        print("registered, 999 excluded, 2000 offline, live challenge passed", flush=True)

        if args.live_pool:
            message()
            assert call("totalGrantLocked()") == before
            api("client", "disconnect", props)
            print("old circuit carried TLS before and after joining, no new grants", flush=True)
            for attempt in range(1, 7):
                assert sum(r["eligible"] for r in api("lab", "status")["pool"]["rows"]) == 6
                chosen = connect()
                message()
                api("client", "disconnect", props)
                if "relay-6" in chosen:
                    break
            else:
                raise RuntimeError("not selected in six random draws, no forced selection")
            payout = api("relay/relay-6", "settle", props)["delta_amount"]
            assert payout > 0 and json.loads(relay("status"))["balance"] == payout
            print("all six live, relay-6 selected on draw", attempt, "paid", payout, flush=True)
            relay("exit")
            wait_for(lambda: sixth("退出冷却"))
            assert "relay-6" not in connect() and node.poll() is None
            message()
            api("client", "disconnect", props)
            print("after exit five presets still served a fresh TLS request", flush=True)
            return

        # Guarantee one reproducible selection by taking three old relays offline.
        for i in (3, 4, 5):
            api(f"relay/relay-{i}", "control", dict(props, action="stop"))
        stop(members[2])
        wait_for(lambda: api("lab", "status")["pool"]["reviewers"] == 2)
        buy = json.loads(cmd("buy", "-dir", wallet, "-id", "first", "-count", "12"))
        assert buy["total_cost"] == 1200000
        assert call("totalIssuerReserve()") == 1200000
        route = api("client", "connect", dict(props, grant_ttl_sec=60, grant_bytes=96000))
        assert {x["relay_id"] for x in route["hops"]} == {"relay-1", "relay-2", "relay-6"}
        traffic = message()
        api("client", "disconnect", props)
        assert call("totalGrantLocked()") == 600000
        print("2/3 funded six grants, real TLS response bytes", traffic["body_bytes"], flush=True)
        with (root / "relays/relay-6/receipts.wal.jsonl").open() as f:
            receipt = json.loads(f.readline())
        for i in (0, 1):
            assert check_review(i, receipt) == 200
            assert check_review(i, dict(receipt, cum_bytes=receipt["cum_bytes"]+1)) == 422
        print("two independent reviewers rejected a changed receipt", flush=True)
        stop(members[1])
        wait_for(lambda: api("lab", "status")["pool"]["reviewers"] == 1)
        api("relay/relay-6", "settle", props, reject="quorum")
        assert call("totalRelayBalance()") == 0
        restart = reviewer(1)
        wait_for(lambda: api("lab", "status")["pool"]["reviewers"] == 2)
        relay("exit")
        wait_for(lambda: sixth("退出冷却"))
        api("client", "connect", dict(props, grant_ttl_sec=60, grant_bytes=96000), reject="不足三台")
        assert call("totalGrantLocked()") == 600000
        amounts = []
        for i in (6, 1, 2):
            res = api(f"relay/relay-{i}", "settle", props)
            amounts.append(res["delta_amount"])
        assert min(amounts) > 0 and len(set(amounts)) == 1, amounts
        assert api("relay/relay-6", "settle", props)["delta_amount"] == 0
        assert call("totalRelayBalance()") == sum(amounts)
        print("1/3 rejected, 2/3 paid", amounts, "replay 0", flush=True)
        assert not vote(1, 1, "pause") and call("paused()") == 0
        assert vote(2, 1, "pause") and call("paused()") == 1
        relay("collect")
        assert call("totalRelayBalance()") == sum(amounts[1:])
        wait_for(lambda: sixth("退出冷却") and sixth("退出冷却")["balance"] == 0)
        assert api("auditor", "state")["sum_settled_amount"] == sum(amounts)
        relay("unlock", reject=True)
        assert call("totalStaked()") == 12000
        api("client", "connect", dict(props, grant_ttl_sec=60, grant_bytes=96000), reject="账本暂停")
        stop(node)
        stop(restart)
        stop(members[0])
        stop(platform)
        assert call("paused()") == 1
        # No files in the manager directory are needed to claim.
        offline = work / "unavailable"
        root.rename(offline)

        def refund():
            return json.loads(sp.check_output([ctl, "refund", "-dir", wallet], cwd=work, timeout=30))

        early = refund()
        assert early["waiting"] == 6
        eth("evm_increaseTime", 90)
        eth("evm_mine")
        result = refund()
        assert result["refunded"] == 6 and result["amount"] == 600000 - sum(amounts)
        assert refund()["already"] == 6
        offline.rename(root)
        relay("unlock")
        relay("unlock", reject=True)
        assert call("totalStaked()") == 10000 and call("totalGrantLocked()") == 0
        totals = [call("total" + k + "()") for k in ("Issued", "AccountsBalance", "IssuerReserve",
                                                      "GrantLocked", "RelayBalance", "Staked")]
        assert totals[0] == sum(totals[1:])
        assert totals == [1212000, 2000 + amounts[0] + result["amount"], 600000, 0, sum(amounts[1:]), 10000]

        def inspect(*args):
            # No run directory, network manifest, process token or key.
            return json.loads(sp.check_output([ctl, "inspect", "-rpc", rpc, "-contract", contract, *args],
                                              cwd=work, timeout=20))

        page = inspect("-q", buy["tx_hash"])
        row = page["transactions"][0]
        assert row["hash"] == buy["tx_hash"] and row["method"] == "buyVoucherBatch"
        assert row["events"] == ["VoucherBatchPurchased"] and row["before"][1] - row["after"][1] == 1200000
        assert inspect("-q", str(row["block"]))["transactions"][0] == row
        assert page["balances"] == totals
        all_txs = []
        page = inspect()
        while True:
            all_txs.extend(page["transactions"])
            if not page["earlier"]:
                break
            page = inspect("-end", str(page["earlier"]))
        assert all_txs[-1]["method"] == "constructor"
        assert sum(t.get("action") == "settleReceipt" for t in all_txs) == 6
        assert sum("Verified" in t["events"] for t in all_txs) == 12
        assert sum(t["method"] == "refundExpired" for t in all_txs) == 6
        assert all(len(t["hash"]) == 66 and t["contract"] == contract and t["gas"] > 0 for t in all_txs)
        assert sum("Collected" in t["events"] for t in all_txs) == 1
        assert sum("Released" in t["events"] for t in all_txs) == 1
        assert all(t["status"] != 0 or t["before"] == t["after"] for t in all_txs)
        if output:
            selected = {}
            for tx in reversed(all_txs):
                kind = tx.get("action", tx["method"])
                if tx["status"]:
                    selected[kind] = {k: tx[k] for k in ("block", "hash", "method", "events", "status", "gas", "before", "after")}
            report = dict(chain_id=31337, contract=contract, code_hash=page["code_hash"],
                          observed=page["observed"], tx_count=len(all_txs),
                          balances_order=["issued", "accounts", "reserve", "locked", "relay", "staked"],
                          final_balances=totals, unit="microcredits", selected_transactions=selected,
                          status=dict(hops=len(route["hops"]), joined_selected=True, tls=traffic["encrypted"],
                                      http=traffic["http_status"], paid_per_hop=amounts, replay_delta=0,
                                      rejected_modified_receipt=2, paid_with_one_reviewer=0,
                                      stopped_refund=result["amount"], refunded_grants=result["refunded"],
                                      repeat_refund=0, released=2000))
            with output.open("x") as out:
                json.dump(report, out, indent=2)
                out.write("\n")
        print("RPC verified", len(all_txs), "transactions. Example buy", row["hash"], "block", row["block"])
        print("platform stopped, paused, direct refunds", result["amount"], "repeat 0, unlocked 2000, ledger", totals)
    finally:
        for process in reversed(procs):
            stop(process)
        log.close()


if __name__ == "__main__":
    main()
