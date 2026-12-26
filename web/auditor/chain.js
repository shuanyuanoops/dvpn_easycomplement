(() => {
  "use strict";
  const $ = id => document.getElementById(id);
  const { esc, fmtNum } = window.DVPN;
  const buckets = ["发行总量", "可用余额", "盲券储备", "服务锁仓", "节点收益", "节点质押"];
  const labels = {
    constructor:"部署与初始分配", vote:"多签投票", setPaused:"暂停设置", depositCredit:"发放积分",
    register:"节点登记", stake:"锁定质押", exit:"申请退出", unlock:"解锁质押", collect:"转出收益",
    buyVoucherBatch:"批量购券", redeemGrant:"授权锁仓", settleReceipt:"累计结算",
    refundExpired:"到期退款", refundUnusedVoucher:"未用券退款", setDefaultSettlementGrace:"宽限期设置"
  };
  const field = (label, value) => '<div><span class="muted">' + label + '</span><code>' + esc(value) + '</code></div>';
  function row(tx, open) {
    const method = tx.method + (tx.action ? " → " + tx.action : "");
    const events = tx.events || [];
    const title = (tx.method === "vote" && events.length === 1 ? "待联签 · " : "") + (labels[tx.action || tx.method] || method);
    const moves = tx.after.map((value, i) => {
      const diff = value - tx.before[i];
      if (!diff) return "";
      return '<div><span>' + buckets[i] + '</span> <code>' + fmtNum(tx.before[i]) + " → " + fmtNum(value) +
        '</code> <strong class="' + (diff > 0 ? "plus" : "minus") + '">' + (diff > 0 ? "+" : "−") + fmtNum(Math.abs(diff)) + "</strong></div>";
    }).join("");
    return '<details class="chain-entry"' + (open ? " open" : "") + '><summary><span class="mono">#' + tx.block +
      '</span><b>' + esc(title) + '</b><code>' + esc(method) + '</code><span class="pill ' +
      (tx.status === 1 ? 'ok">成功' : 'err">回滚') + '</span></summary><div class="chain-detail"><div class="chain-identity">' +
      field("交易哈希", tx.hash) + field("块哈希", tx.block_hash) + field("合约", tx.contract) +
      field("回执", "status " + tx.status + "  ·  gas " + fmtNum(tx.gas) + (tx.selector ? "  ·  " + tx.selector : "")) +
      field("事件", events.join("  ·  ") || "无") + '</div><div class="moves">' + (moves || "积分余额未变") + "</div></div></details>";
  }
  let sequence = 0;
  async function load(q, end) {
    const ticket = ++sequence;
    $("stamp").textContent = "正在查询 RPC…";
    $("fault").hidden = true;
    $("query").value = q;
    const params = new URLSearchParams(q ? { q } : end ? { end } : {});
    try {
      const resp = await fetch("/api/auditor/chain?" + params, { cache: "no-store" });
      const data = await resp.json();
      if (ticket !== sequence) return;
      if (!resp.ok) throw Error(data.error || "查询失败");
      history.replaceState(null, "", location.pathname + (params.size ? "?" + params : ""));
      $("stamp").textContent = "RPC 快照 · " + new Date(data.observed).toLocaleTimeString();
      $("identity").innerHTML = field("本地 RPC", data.rpc) + field("合约", data.contract) + field("代码哈希", data.code_hash);
      $("verify").textContent = "go run ./cmd/dvpnctl inspect -rpc " + data.rpc + " -contract " + data.contract;
      $("height").textContent = "· 最新 #" + data.height;
      $("buckets").innerHTML = data.balances.map((value, i) => '<div class="kpi"><div class="kpi-label">' + buckets[i] +
        '</div><div class="kpi-val mono">' + fmtNum(value) + "</div></div>").join("");
      $("transactions").innerHTML = (data.transactions || []).map((tx, i) => row(tx, i === 0)).join("") || '<p class="panel-body">该范围没有合约交易</p>';
      $("older").hidden = !data.earlier;
      $("older").onclick = () => load("", data.earlier);
    } catch (e) {
      if (ticket !== sequence) return;
      $("stamp").textContent = "未核验";
      for (const id of ["height", "identity", "buckets", "transactions", "verify"]) $(id).replaceChildren();
      $("older").hidden = true;
      $("fault").textContent = e.message;
      $("fault").hidden = false;
    }
  }
  $("lookup").onsubmit = e => { e.preventDefault(); load($("query").value.trim()); };
  $("latest").onclick = () => load("");
  const initial = new URLSearchParams(location.search);
  load(initial.get("q") || "", initial.get("end"));
})();
