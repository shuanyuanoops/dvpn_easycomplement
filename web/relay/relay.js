(function () {
  "use strict";
  const U = window.DVPN;

  const parts = window.location.pathname.split("/").filter(Boolean);
  const relayID = parts[1] || "relay-1";
  const apiBase = "/api/relay/" + encodeURIComponent(relayID);
  const scopeName = "relay:" + relayID;

  const relayNum = relayID.replace("relay-", "");
  if (Number(relayNum) > 5) {
    for (const act of ["start", "stop", "restart"]) document.getElementById("btn-r-" + act).hidden = true;
  }
  document.title = "节点 " + relayNum + " · dVPN-sim";
  document.getElementById("r-brand").innerHTML = '<span class="brand-dot"></span>中继节点 ' + U.esc(relayNum);

  let busy = false;
  let lastRunID = "";
  let lastData = null;
  let lastProcState = "";
  let lastRolesSig = null;
  let lastReceiptsSig = "";
  let lastGrantsSig = "";
  let lastObservedSig = "";
  let lastObservedSeq = 0;
  let lastDetailsVersion = -1;
  let lastSnapApplyMs = 0;
  const errState = { lastText: "", dismissedText: "" };

  const scheduler = U.createRefreshScheduler({
    fetchFn: async function () {
      const data = await U.apiGet(apiBase + "/state");
      render(data);
    },
    minIntervalMs: 900,
    onError: function (e) {
      U.showToast("刷新失败：" + e.message, "err");
    },
  });

  function setTextIfChanged(id, txt) {
    const el = document.getElementById(id);
    if (el && el.textContent !== txt) el.textContent = txt;
  }

  function applyButtons(data) {
    const r = (data && data.relay) || {};
    const runActive = !!(data && data.run_state === "RUNNING");
    const hasDP = !!(data && (data.profile === "onion-local" || data.profile === "scheme-a-local" || data.profile === "scheme-a-evm-local"));
    const alive = r.process_state === "RUNNING";
    document.getElementById("btn-r-start").disabled = busy || !runActive || !hasDP || alive;
    document.getElementById("btn-r-stop").disabled = busy || !runActive || !hasDP || !alive;
    document.getElementById("btn-r-restart").disabled = busy || !runActive || !hasDP;
    document.getElementById("btn-r-settle").disabled = busy || !runActive || !hasDP;
  }

  function applyRelayCounters(r) {
    setTextIfChanged("f-circs", (r.active_circuits || 0) + " / " + (r.circuits_created || 0));
    setTextIfChanged("f-fwd", U.fmtBytes(r.forward_wire_bytes));
    setTextIfChanged("f-rev", U.fmtBytes(r.reverse_wire_bytes));
    setTextIfChanged("f-sec", (r.dropped_auth || 0) + " / " + (r.tickets_rejected || 0));
    setTextIfChanged("f-drops", "配额 " + (r.meter_dropped || 0) + " / " + (r.grant_dropped || 0));
    setTextIfChanged("n-tun", r.exit_tun_active ? ("出口 " + (r.exit_tun_name || "dvpn-sa")) : "非出口");
    setTextIfChanged("r-gr-meta", (r.receipt_count || 0) + " / " + (r.grant_count || 0));
  }

  function renderRoles(roles) {
    const arr = roles || [];
    const sig = arr.join(",");
    if (sig === lastRolesSig) return;
    lastRolesSig = sig;
    document.getElementById("n-roles").innerHTML = arr.length
      ? arr.map((x) => '<span class="pill info" style="margin-left:6px;">' + U.esc(U.roleLabel(x)) + "</span>").join("")
      : '<span class="pill" style="margin-left:6px;">空闲</span>';
  }

  function render(data) {
    if (lastRunID && lastRunID !== (data.run_id || "")) {
      errState.dismissedText = "";
    }
    lastRunID = data.run_id || "";
    lastData = data;
    U.setActiveRunID(data.run_id || "");
    setTextIfChanged("r-run-badge", data.run_id ? "运行中" : "未启动");
    const isAutoSettle = !!data.auto_settle || data.transfer_mode === "stream" || data.transfer_mode === "control";
    const badgeBase = data.chain_badge && data.chain_badge.includes("Anvil") ? "本地链 31337" : "本地模拟";
    setTextIfChanged("r-chain-badge", badgeBase + (isAutoSettle ? " · 自动结算" : " · 手动结算"));

    const r = data.relay || {};
    const ident = data.identity || {};
    const ls = data.last_settlement;
    lastDetailsVersion = Number(r.details_version || 0);
    lastObservedSeq = Number(r.observed_seq || 0);

    const errMsg = r.last_error || (ls && ls.error) || "";
    U.renderErrorBox("r-err-box", errMsg, errState);

    setTextIfChanged("r-updated", U.fmtTime(r.updated_at || data.updated_at));
    setTextIfChanged("n-id", "中继节点 " + relayNum);
    const pState = r.process_state || "STOPPED";
    if (pState !== lastProcState) {
      lastProcState = pState;
      document.getElementById("n-state").innerHTML = U.statePill(pState);
    }
    setTextIfChanged("n-listen", r.listen_addr || ident.listen_addr || "-");
    setTextIfChanged("n-as", (ident.as || "-") + " · " + (r.padding_mode === "fixed" ? "1200 B" : (r.padding_mode || "-")));
    setTextIfChanged("n-pub", U.shortHex(r.node_pub_hex || ident.receipt_pub_hex, 12));

    renderRoles(r.observed_roles || []);
    applyButtons(data);
    applyRelayCounters(r);
    renderWireObservations(r);

    // Receipts table
    const rcpts = r.receipts || [];
    const rcptsSig = JSON.stringify(rcpts) + "|" + !!r.receipts_truncated + "|" + (r.receipt_count || 0);
    if (rcptsSig !== lastReceiptsSig) {
      lastReceiptsSig = rcptsSig;
      const rBody = document.getElementById("tbl-r-receipts");
      if (rcpts.length === 0) {
        rBody.innerHTML = '<tr><td colspan="9" class="muted">暂无</td></tr>';
      } else {
        rBody.innerHTML = rcpts.map((x) =>
          "<tr>" +
          '<td class="mono">' + U.esc(U.shortHex(x.grant_hash, 10)) + "</td>" +
          '<td class="mono">' + U.esc(U.shortHex(x.link_id, 10)) + "</td>" +
          "<td>" + U.esc(x.direction === "FORWARD" ? "上行" : "下行") + "</td>" +
          '<td class="mono">' + U.esc(x.epoch) + "</td>" +
          '<td class="mono">' + U.esc(x.seq) + "</td>" +
          '<td class="mono">' + U.esc(U.fmtBytes(x.cum_bytes)) + "</td>" +
          '<td class="mono">' + U.esc(x.price_per_byte || "-") + "</td>" +
          '<td class="mono">' + U.esc(x.price_per_byte ? U.fmtNum(x.estimated_amount || 0) : "-") + "</td>" +
          "<td>" + U.statePill(x.dual_signed ? "VERIFIED" : "PENDING") + "</td>" +
          "</tr>"
        ).join("");
      }
    }

    // Grants table
    const grants = r.grants || [];
    const grantsSig = JSON.stringify(grants) + "|" + !!r.grants_truncated + "|" + (r.grant_count || 0);
    if (grantsSig !== lastGrantsSig) {
      lastGrantsSig = grantsSig;
      const gBody = document.getElementById("tbl-r-grants");
      if (grants.length === 0) {
        gBody.innerHTML = '<tr><td colspan="7" class="muted">暂无</td></tr>';
      } else {
        gBody.innerHTML = grants.map((g) =>
          "<tr>" +
          '<td class="mono">' + U.esc(U.shortHex(g.grant_hash, 10)) + "</td>" +
          "<td>" + U.esc(g.direction === "FORWARD" ? "上行" : "下行") + "</td>" +
          '<td class="mono">' + U.esc(g.epoch) + "</td>" +
          '<td class="mono">' + U.esc(U.fmtBytes(g.max_bytes)) + "</td>" +
          '<td class="mono">' + U.esc(g.price_per_byte) + "</td>" +
          "<td>" + U.statePill(g.escrow_backed ? "VERIFIED" : "LOCAL") + "</td>" +
          "<td>" + U.statePill(g.expired ? "EXPIRED" : "ACTIVE") + "</td>" +
          "</tr>"
        ).join("");
      }
    }

    // Income & settlement
    const runActive = data.run_state === "RUNNING";
    setTextIfChanged("inc-bytes", U.fmtBytes(data.confirmed_wire_bytes));
    setTextIfChanged("inc-est", data.confirmed_amount !== undefined ? U.fmtCreditsDetail(data.confirmed_amount) : "-");
    setTextIfChanged("inc-pending", data.settleable_amount !== undefined && data.settleable_amount !== null ? U.fmtCredits(data.settleable_amount) : "-");

    let settledTxt = "-";
    if (data.settled_balance_status === "VERIFIED" && runActive) {
      settledTxt = U.fmtCreditsDetail(data.settled_balance);
    } else if (data.settled_balance_status === "STALE") {
      settledTxt = U.fmtCreditsDetail(data.settled_balance) + " (缓存)";
    }
    setTextIfChanged("inc-settled", settledTxt);

    if (!ls) {
      setTextIfChanged("inc-delta", "—");
      setTextIfChanged("s-last-note", "");
    } else {
      setTextIfChanged("inc-delta", "+" + U.fmtCredits(ls.delta_amount || 0));
      setTextIfChanged("s-last-note", "新增 " + (ls.receipts_new || 0) + " · 防重跳过 " + (ls.receipts_idempotent || 0));
    }
  }

  function renderWireObservations(r) {
    const roles = r.observed_roles || [];
    const frames = r.observed_frames || [];
    const hasExit = roles.includes("EXIT");
    const sig = roles.join(",") + "|" + JSON.stringify(frames);
    if (sig === lastObservedSig) return;
    lastObservedSig = sig;

    const pillEl = document.getElementById("obs-status-pill");
    const metaEl = document.getElementById("obs-meta");
    const tbody = document.getElementById("tbl-r-observed");
    if (!pillEl || !metaEl || !tbody) return;

    if (frames.length === 0) {
      metaEl.textContent = "0 帧";
      if (roles.length === 0) {
        pillEl.className = "pill ok";
        pillEl.textContent = "未入选 · 0 流量";
      } else {
        pillEl.className = "pill info";
        pillEl.textContent = "等待流量";
      }
      tbody.innerHTML = '<tr><td colspan="7" class="muted">暂无过境帧</td></tr>';
      return;
    }

    metaEl.textContent = (r.observed_seq || frames.length) + " 帧";
    if (!hasExit) {
      pillEl.className = "pill ok";
      pillEl.textContent = "✓ 仅见密文";
    } else {
      const anyTLS = frames.some((f) => f.exit_boundary && f.exit_encrypted);
      const anyPlain = frames.some((f) => f.exit_boundary && !f.exit_encrypted && f.exit_plain_preview && f.exit_plain_preview.indexOf("明文") >= 0);
      if (anyTLS && !anyPlain) {
        pillEl.className = "pill ok";
        pillEl.textContent = "🔒 仅见 TLS 1.3 密文";
      } else if (anyTLS && anyPlain) {
        pillEl.className = "pill warn";
        pillEl.textContent = "含密文与明文";
      } else {
        pillEl.className = "pill warn";
        pillEl.textContent = "⚠ 明文 HTTP";
      }
    }

    tbody.innerHTML = frames.map((f) => {
      const dirLabel = f.direction === "FORWARD" ? "上行 →" : "← 下行";
      const circTxt = f.in_circ_id && f.out_circ_id
        ? (f.in_circ_id + " → " + f.out_circ_id)
        : (f.in_circ_id ? (f.in_circ_id + " → 出口") : ("出口 → " + (f.out_circ_id || "-")));
      const inHexHtml = f.in_cipher_hex
        ? '<code class="cipher-hex">' + U.esc(f.in_cipher_hex) + "</code>"
        : '<span class="muted">出口回包</span>';
      const outHexHtml = f.out_cipher_hex
        ? '<code class="cipher-hex">' + U.esc(f.out_cipher_hex) + "</code>"
        : '<span class="muted">出站</span>';
      const ent = Number(f.entropy_bits || 0).toFixed(2);
      const entBadge = '<span class="pill ' + (Number(f.entropy_bits || 0) >= 7.0 ? "ok" : "info") + '">熵 ' + ent + "</span>";
      let contentCell = "";
      if (f.exit_boundary && f.exit_encrypted && f.exit_plain_preview) {
        contentCell =
          '<code class="cipher-ascii" style="background:#ecfdf5;border-color:#a7f3d0;color:#065f46;">' + U.esc(f.exit_plain_preview) + "</code>" +
          '<div style="margin-top:4px;"><span class="pill ok">🔒 TLS 1.3</span> ' + entBadge + "</div>";
      } else if (f.exit_boundary && f.exit_plain_preview) {
        contentCell =
          '<code class="cipher-ascii" style="background:#fffbeb;border-color:#fde68a;color:#92400e;">' + U.esc(f.exit_plain_preview) + "</code>" +
          '<div style="margin-top:4px;"><span class="pill warn">明文 HTTP</span> ' + entBadge + "</div>";
      } else {
        contentCell =
          '<code class="cipher-ascii">' + U.esc(f.ascii_preview || "-") + "</code>" +
          '<div style="margin-top:4px;"><span class="pill ok">密文</span> ' + entBadge + "</div>";
      }
      return (
        "<tr>" +
        '<td class="mono">#' + U.esc(f.seq) + '<div class="muted">' + U.esc(U.fmtTime(f.timestamp)) + "</div></td>" +
        '<td>' + U.esc(dirLabel) + ' <span class="pill info">' + U.esc(U.roleLabel(f.hop_role)) + "</span></td>" +
        '<td class="mono">' + U.esc(circTxt) + "</td>" +
        '<td class="mono">' + U.esc(U.fmtBytes(f.wire_bytes)) + "</td>" +
        "<td>" + inHexHtml + "</td>" +
        "<td>" + outHexHtml + "</td>" +
        "<td>" + contentCell + "</td>" +
        "</tr>"
      );
    }).join("");
  }

  function handleMetricsSnapshotSSE(p) {
    if (!p || typeof p !== "object") return;
    const detVer = Number(p.details_version || 0);
    const obsSeq = Number(p.observed_seq || 0);
    const detailsChanged = detVer > lastDetailsVersion || obsSeq > lastObservedSeq;
    const stateChanged = !!(p.process_state && p.process_state !== lastProcState);

    if (!document.hidden) {
      const now = Date.now();
      if (detailsChanged || stateChanged || now - lastSnapApplyMs >= 800) {
        lastSnapApplyMs = now;
        applyRelayCounters(p);
        renderRoles(p.observed_roles || []);
        setTextIfChanged("r-updated", U.fmtTime(p.updated_at));
        if (stateChanged) {
          lastProcState = p.process_state;
          document.getElementById("n-state").innerHTML = U.statePill(p.process_state);
        }
      }
    }

    if (detailsChanged || stateChanged) {
      scheduler.request();
    }
  }

  async function withBusy(fn) {
    if (busy) return;
    U.dismissErrorBox("r-err-box", errState);
    busy = true;
    applyButtons(lastData);
    try {
      await fn();
    } finally {
      busy = false;
      applyButtons(lastData);
    }
  }

  function bindHandlers() {
    document.getElementById("btn-r-refresh").onclick = () => {
      U.dismissErrorBox("r-err-box", errState);
      scheduler.requestNow();
    };

    const actNames = { start: "启动", stop: "停止", restart: "重启" };
    ["start", "stop", "restart"].forEach((act) => {
      document.getElementById("btn-r-" + act).onclick = () => withBusy(async () => {
        try {
          const view = await U.apiPost(apiBase + "/control", { run_id: U.getActiveRunID(), action: act });
          render(view);
          U.showToast("已" + actNames[act], "ok");
        } catch (e) {
          U.showToast("失败：" + e.message, "err");
        }
      });
    });

    document.getElementById("btn-r-settle").onclick = () => withBusy(async () => {
      try {
        const res = await U.apiPost(apiBase + "/settle", { run_id: U.getActiveRunID() });
        const msg = res.receipts_new > 0
          ? ("到账 +" + U.fmtCreditsDetail(res.delta_amount))
          : ("无新增（防重跳过 " + res.receipts_idempotent + " 条）");
        U.showToast(msg, "ok");
        scheduler.requestNow();
      } catch (e) {
        U.showToast("结算失败：" + e.message, "err");
        scheduler.requestNow();
      }
    });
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
        el.textContent = state === "CONNECTED" ? "在线" : "重连中";
        if (state === "CONNECTED" && isReconnect) scheduler.request();
      });
    });
  }

  document.addEventListener("DOMContentLoaded", start);
})();
