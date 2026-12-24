#!/usr/bin/env python3
"""Run a private, disposable local chain. Never attach to a running demo."""
import http.cookiejar
import json
import os
from pathlib import Path
import signal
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
    work = Path(tempfile.mkdtemp(prefix="dv.", dir="/tmp"))
    os.umask(0o077)
    print("isolated run", work, flush=True)
    lab, ctl = work / "lab", work / "dvpnctl"
    for binary, package in ((lab, "dvpn-lab"), (ctl, "dvpnctl")):
        sp.run(["go", "build", "-o", binary, "./cmd/" + package], check=True)
    wallet, operator = work / "wallet", work / "operator"
    sp.check_output([ctl, "wallet", "-dir", wallet])
    ui = "127.0.0.1:" + str(port())
    rpc_port = port()
    rpc = "http://127.0.0.1:" + str(rpc_port)
    env = dict(os.environ, DVPN_WALLET_PUBLIC=str(wallet / "public.json"), DVPN_LAB_RPC=rpc)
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

    def api(role, path, body=None, reject=False):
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
            if reject and "quorum" in str(reason):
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
            "seed_alice": 1200000, "grant_ttl_sec": 60, "grace_sec": 8, "auto_settle": False,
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
            return json.loads(cmd("vote", "-key", root / "keys" / f"owner-{i}.key", "-nonce", str(nonce),
                                  "-action", action, *extra))["executed"]

        def member(i):
            # Only child validators of this script's freshly launched supervisor.
            pid = next(x["pid"] for x in api("lab", "status")["processes"] if x["name"] == f"validator-{i}")
            assert int(Path(f"/proc/{pid}/stat").read_text().split()[3]) == platform.pid
            return pid

        def relay(action, *args, reject=False):
            return cmd("relay", "-dir", operator, "-id", "relay-6", "-action", action, *args, reject=reject)

        def sixth(state):
            rows = api("lab", "status")["pool"]["rows"] or []
            return next((row for row in rows if row["id"] == "relay-6" and row["state"] == state), None)

        who = relay("init")
        relay("register")
        wait_for(lambda: sixth("质押不足"))
        credit = ("-amount", "2000", "-to", who)
        assert not vote(1, 0, "credit", *credit)
        assert call("totalIssued()") == 1210000
        assert vote(3, 0, "credit", *credit)
        assert call("totalIssued()") == 1212000
        relay("stake", "-amount", "999")
        wait_for(lambda: (sixth("质押不足") or {}).get("stake") == 999)
        relay("stake", "-amount", "1001")
        wait_for(lambda: sixth("离线"))
        node = start([ctl, "relay", "-run", root, "-dir", operator, "-id", "relay-6", "-action", "serve"])
        wait_for(lambda: sixth("可选"))
        assert call("totalStaked()") == 12000
        print("registered, 999 excluded, 2000 offline, live challenge passed", flush=True)

        # Guarantee one reproducible selection by taking three old relays offline.
        for i in (3, 4, 5):
            api(f"relay/relay-{i}", "control", dict(props, action="stop"))
        os.kill(member(3), signal.SIGTERM)
        buy = json.loads(cmd("buy", "-dir", wallet, "-id", "first", "-count", "12"))
        assert buy["total_cost"] == 1200000
        assert call("totalIssuerReserve()") == 1200000
        route = api("client", "connect", dict(props, grant_ttl_sec=60, grant_bytes=96000))
        assert {x["relay_id"] for x in route["hops"]} == {"relay-1", "relay-2", "relay-6"}
        traffic = api("client", "traffic", dict(props, target="inbox", to="bob", message="three hops", app_encrypt=True))
        assert traffic["ok"] and traffic["encrypted"] and traffic["http_status"] == 200
        api("client", "disconnect", props)
        assert call("totalGrantLocked()") == 600000
        print("2/3 funded six grants, real TLS response bytes", traffic["body_bytes"], flush=True)
        os.kill(member(2), signal.SIGTERM)
        time.sleep(.35)
        api("relay/relay-6", "settle", props, reject=True)
        assert call("totalRelayBalance()") == 0
        restart = start([ctl, "review", "-run", root, "-key", root / "keys/validator-2.key", "-index", "1"])
        wait_for(lambda: (root / "ipc/v1.sock").exists() and restart.poll() is None)
        time.sleep(.35)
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
        relay("exit")
        wait_for(lambda: sixth("退出冷却"))
        relay("unlock", reject=True)
        assert call("totalStaked()") == 12000
        stop(node)
        stop(restart)
        stop(platform)
        assert call("paused()") == 1
        early = json.loads(cmd("refund", "-dir", wallet))
        assert early["waiting"] == 6
        eth("evm_increaseTime", 90)
        eth("evm_mine")
        result = json.loads(cmd("refund", "-dir", wallet))
        assert result["refunded"] == 6 and result["amount"] == 600000 - sum(amounts)
        assert json.loads(cmd("refund", "-dir", wallet))["already"] == 6
        relay("unlock")
        relay("unlock", reject=True)
        assert call("totalStaked()") == 10000 and call("totalGrantLocked()") == 0
        totals = [call("total" + k + "()") for k in ("Issued", "AccountsBalance", "IssuerReserve",
                                                      "GrantLocked", "RelayBalance", "Staked")]
        assert totals[0] == sum(totals[1:])
        print("platform stopped, paused, direct refunds", result["amount"], "repeat 0, unlocked 2000, ledger", totals)
    finally:
        for process in reversed(procs):
            stop(process)
        log.close()


if __name__ == "__main__":
    main()
