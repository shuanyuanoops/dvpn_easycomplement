(function () {
  "use strict";
  const U = window.DVPN;

  // Derive isolated relay ID strictly from URL path /relay/<relay-id>.
  const parts = window.location.pathname.split("/").filter(Boolean);
  const relayID = parts[1] || "relay-1";
  const apiBase = "/api/relay/" + encodeURIComponent(relayID);
  const scopeName = "relay:" + relayID;

  document.title = relayID + " · dVPN-sim 中继节点";
  document.getElementById("r-brand").textContent = "dVPN-sim Relay · " + relayID;
  document.getElementById("r-role-tag").textContent = "角色：" + scopeName + "（单节点隔离）";

  let lastProcState = "";
  let lastRolesSig = "";
  let lastReceiptsSig = "";
  let lastGrantsSig = "";
  let lastDetailsVersion = -1;
  let lastSnapApplyMs = 0;

  const scheduler = U.createRefreshScheduler({
    fetchFn: async function () {
      const data = await U.apiGet(apiBase + "/state");
      render(data);
    },
    minIntervalMs: 1000,
    onError: function (e) {
      U.showToast("刷新节点状态失败：" + e.message, "err");
    },
  });

  function setTextIfChanged(id, txt) {
    const el = document.getElementById(id);
    if (el && el.textContent !== txt) el.textContent = txt;
  }

  function applyRelayCounters(r) {
    setTextIfChanged(
      "f-circs",
      (r.active_circuits || 0) + " / " + (r.circuits_created || 0) + " / " + (r.circuits_reaped || 0)
    );
    setTextIfChanged("f-fwd", (r.forward_frames || 0) + " 帧 / " + (r.forward_wire_bytes || 0) + " B");
    setTextIfChanged("f-rev", (r.reverse_frames || 0) + " 帧 / " + (r.reverse_wire_bytes || 0) + " B");
    setTextIfChanged("f-sec", (r.dropped_auth || 0) + " / " + (r.tickets_rejected || 0));
    setTextIfChanged("f-drops", (r.meter_dropped || 0) + " / " + (r.grant_dropped || 0));
    setTextIfChanged(
      "n-tun",
      r.exit_tun_active
        ? ("Exit TUN 已激活：" + (r.exit_tun_name || "dvpn-sa"))
        : "Exit TUN：未激活（仅承担 Exit 跳时按需开启）"
    );
  }

  function renderRoles(roles) {
    const arr = roles || [];
    const sig = arr.join(",");
    if (sig === lastRolesSig) return;
    lastRolesSig = sig;
    document.getElementById("n-roles").innerHTML = arr.length
      ? arr.map((x) => '<span class="pill ok" style="margin-right:4px;">' + U.esc(x) + "</span>").join("")
      : '<span class="muted">待电路分配</span>';
  }

  function render(data) {
    U.setActiveRunID(data.run_id || "");
    setTextIfChanged("r-run-badge", "Run: " + (data.run_id || "未启动"));
    const mode = data.transfer_mode;
    setTextIfChanged("r-chain-badge", (data.chain_badge || "本地模拟 / Test Only") +
      (mode === "stream" || mode === "control" ? " · " + mode + " · 后台结算" : " · 手动结算"));

    const r = data.relay || {};
    const ident = data.identity || {};
    const ls = data.last_settlement;
    lastDetailsVersion = Number(r.details_version || 0);

    const errBox = document.getElementById("r-err-box");
    const errMsg = r.last_error || (ls && ls.error) || "";
    if (errMsg) {
      errBox.style.display = "block";
      errBox.textContent = "最近错误：" + errMsg;
    } else {
      errBox.style.display = "none";
    }

    setTextIfChanged(
      "r-updated",
      "来源：" + (r.source || "onion-relay") + " · " + U.fmtTime(r.updated_at || data.updated_at)
    );
    setTextIfChanged("n-id", relayID);
    const pState = r.process_state || "STOPPED";
    if (pState !== lastProcState) {
      lastProcState = pState;
      document.getElementById("n-state").innerHTML = "进程：" + U.statePill(pState);
    }
    setTextIfChanged("n-listen", r.listen_addr || ident.listen_addr || "-");
    setTextIfChanged(
      "n-as",
      (ident.as || "-") + " · tier=" + (ident.tier || "-") + " · padding=" + (r.padding_mode || "-")
    );
    setTextIfChanged("n-pub", U.shortHex(r.node_pub_hex || ident.receipt_pub_hex, 12));
    setTextIfChanged("n-xpub", "x25519:" + U.shortHex(r.x25519_pub_hex || ident.x25519_pub_hex, 10));

    renderRoles(r.observed_roles || []);

    const runActive = data.run_state === "RUNNING";
    const hasDP = data.profile === "onion-local" || data.profile === "scheme-a-local" || data.profile === "scheme-a-evm-local";
    const alive = pState === "RUNNING";
    document.getElementById("btn-r-start").disabled = !runActive || !hasDP || alive;
    document.getElementById("btn-r-stop").disabled = !runActive || !hasDP || !alive;
    document.getElementById("btn-r-restart").disabled = !runActive || !hasDP;
    document.getElementById("btn-r-settle").disabled = !runActive || !hasDP;

    // Forwarding & security
    applyRelayCounters(r);

    // Receipts table (incremental: skip DOM rebuild when unchanged)
    const rcpts = r.receipts || [];
    const rcptsSig = JSON.stringify(rcpts) + "|" + !!r.receipts_truncated + "|" + (r.receipt_count || 0);
    if (rcptsSig !== lastReceiptsSig) {
      lastReceiptsSig = rcptsSig;
      const rBody = document.getElementById("tbl-r-receipts");
      if (rcpts.length === 0) {
        rBody.innerHTML = '<tr><td colspan="9" class="muted">暂无双签 Receipt（当客户端发起流量并完成批确认后显示）</td></tr>';
      } else {
        let rows = rcpts.map((x) =>
          "<tr>" +
          '<td class="mono">' + U.esc(U.shortHex(x.grant_hash, 10)) + "</td>" +
          '<td class="mono">' + U.esc(U.shortHex(x.link_id, 10)) + "</td>" +
          "<td>" + U.esc(x.direction) + "</td>" +
          '<td class="mono">' + U.esc(x.epoch) + "</td>" +
          '<td class="mono">' + U.esc(x.seq) + "</td>" +
          '<td class="mono">' + U.esc(x.cum_bytes) + " B</td>" +
          '<td class="mono">' + U.esc(x.price_per_byte || "-") + "</td>" +
          '<td class="mono">' + U.esc(x.price_per_byte ? (x.estimated_amount || 0) : "未核实") + "</td>" +
          "<td>" + U.statePill(x.dual_signed ? "VERIFIED" : "PENDING") + "</td>" +
          "</tr>"
        ).join("");
        if (r.receipts_truncated) {
          rows += '<tr><td colspan="9" class="muted">已截断展示：最近 ' + rcpts.length + ' 条（总计 ' + (r.receipt_count || rcpts.length) + ' 条）</td></tr>';
        }
        rBody.innerHTML = rows;
      }
    }

    // Grants table (incremental: skip DOM rebuild when unchanged)
    const grants = r.grants || [];
    const grantsSig = JSON.stringify(grants) + "|" + !!r.grants_truncated + "|" + (r.grant_count || 0);
    if (grantsSig !== lastGrantsSig) {
      lastGrantsSig = grantsSig;
      const gBody = document.getElementById("tbl-r-grants");
      if (grants.length === 0) {
        gBody.innerHTML = '<tr><td colspan="7" class="muted">暂无本节点 Grant</td></tr>';
      } else {
        let rows = grants.map((g) =>
          "<tr>" +
          '<td class="mono">' + U.esc(U.shortHex(g.grant_hash, 12)) + "</td>" +
          "<td>" + U.esc(g.direction) + "</td>" +
          '<td class="mono">' + U.esc(g.epoch) + "</td>" +
          '<td class="mono">' + U.esc(g.max_bytes) + " B</td>" +
          '<td class="mono">' + U.esc(g.price_per_byte) + "</td>" +
          "<td>" + U.statePill(g.escrow_backed ? "VERIFIED" : "LOCAL") + "</td>" +
          "<td>" + U.statePill(g.expired ? "EXPIRED" : "ACTIVE") + "</td>" +
          "</tr>"
        ).join("");
        if (r.grants_truncated) {
          rows += '<tr><td colspan="7" class="muted">已截断展示：最近 ' + grants.length + ' 条（总计 ' + (r.grant_count || grants.length) + ' 条）</td></tr>';
        }
        gBody.innerHTML = rows;
      }
    }

    // Income & settlement
    setTextIfChanged("inc-bytes", (data.confirmed_wire_bytes || 0) + " B");
    setTextIfChanged("inc-est", String(data.confirmed_amount ?? "未核实"));
    setTextIfChanged("inc-pending", String(data.settleable_amount ?? "未核实"));
    setTextIfChanged("inc-settled", data.settled_balance_status === "VERIFIED" && runActive ? String(data.settled_balance) : "未核实");
    document.getElementById("inc-status").innerHTML = "状态：" + U.statePill(data.settled_balance_status || "UNKNOWN");

    if (!ls) {
      setTextIfChanged("inc-delta", "—");
      setTextIfChanged("inc-idem", "—");
      setTextIfChanged("s-last-note", "尚未提交结算");
    } else {
      setTextIfChanged("inc-delta", "+" + (ls.delta_amount || 0) + " (新增 " + (ls.receipts_new || 0) + ")");
      setTextIfChanged("inc-idem", "幂等重放跳过：" + (ls.receipts_idempotent || 0) + " 条 · " + U.fmtTime(ls.timestamp));
      setTextIfChanged(
        "s-last-note",
        "最近结算：提交 " + ls.receipts_submitted + " 条，新增 " + ls.receipts_new +
        " 条，幂等 " + ls.receipts_idempotent + " 条，已过期或已退款跳过 " + (ls.receipts_closed || 0) + " 条，增量 +" + ls.delta_amount
      );
    }
  }

  // Zero-GET in-place update for high-frequency relay.metrics_snapshot SSE events.
  // Triggers a single coalesced GET ONLY when details_version advances or process state changes.
  function handleMetricsSnapshotSSE(p) {
    if (!p || typeof p !== "object") return;
    const detVer = Number(p.details_version || 0);
    const detailsChanged = detVer > lastDetailsVersion;
    const stateChanged = !!(p.process_state && p.process_state !== lastProcState);

    if (!document.hidden) {
      const now = Date.now();
      if (detailsChanged || stateChanged || now - lastSnapApplyMs >= 800) {
        lastSnapApplyMs = now;
        applyRelayCounters(p);
        renderRoles(p.observed_roles || []);
        setTextIfChanged(
          "r-updated",
          "来源：" + (p.source || "onion-relay") + " (SSE) · " + U.fmtTime(p.updated_at)
        );
        if (stateChanged) {
          lastProcState = p.process_state;
          document.getElementById("n-state").innerHTML = "进程：" + U.statePill(p.process_state);
        }
      }
    }

    if (detailsChanged || stateChanged) {
      scheduler.request();
    }
  }

  function bindHandlers() {
    document.getElementById("btn-r-refresh").onclick = () => scheduler.requestNow();

    ["start", "stop", "restart"].forEach((act) => {
      document.getElementById("btn-r-" + act).onclick = async () => {
        const rid = U.getActiveRunID();
        const ok = await U.confirmAction(
          "控制本节点：" + act,
          "目标 Run=" + rid + "，仅操作节点 " + relayID + "，不影响其他 Relay。"
        );
        if (!ok) return;
        try {
          const view = await U.apiPost(apiBase + "/control", { run_id: rid, action: act });
          render(view);
          U.showToast(relayID + " 执行 " + act + " 成功", "ok");
        } catch (e) {
          U.showToast("操作失败：" + e.message, "err");
        }
      };
    });

    document.getElementById("btn-r-settle").onclick = async () => {
      const rid = U.getActiveRunID();
      const ok = await U.confirmAction(
        "提交本节点 Receipt 结算",
        "Run=" + rid + "，仅提交 " + relayID + " 的双签 LinkReceipt 至结算后端；重复点击可验证幂等（不重复付款）。"
      );
      if (!ok) return;
      try {
        U.showToast("正在冲刷并提交 " + relayID + " 的双签 Receipt…", "");
        const res = await U.apiPost(apiBase + "/settle", { run_id: rid });
        const msg = res.receipts_new > 0
          ? ("结算成功：新增 +" + res.delta_amount + "（" + res.delta_bytes + " B），当前总收入=" + (res.balance_status === "VERIFIED" ? res.settled_balance : "未核实"))
          : ("本次新增 0（跳过 " + res.receipts_idempotent + " 条），当前总收入 " + (res.balance_status === "VERIFIED" ? res.settled_balance : "未核实"));
        U.showToast(msg, "ok");
        scheduler.requestNow();
      } catch (e) {
        U.showToast("结算失败：" + e.message, "err");
        scheduler.requestNow();
      }
    };
  }

  function start() {
    bindHandlers();
    U.initSession(apiBase + "/session", scopeName, function () {
      scheduler.requestNow();
      U.connectSSE(apiBase + "/events", function (evType, parsed) {
        scheduler.recordSSE();
        if (evType === "relay.metrics_snapshot" && parsed && parsed.payload) {
          handleMetricsSnapshotSSE(parsed.payload);
          return;
        }
        scheduler.request();
      }, function (state, isReconnect) {
        const el = document.getElementById("r-sse-pill");
        el.className = "pill " + (state === "CONNECTED" ? "ok" : "warn");
        el.textContent = "SSE " + state;
        if (state === "CONNECTED" && isReconnect) scheduler.request();
      });
    });
  }

  document.addEventListener("DOMContentLoaded", start);
})();
