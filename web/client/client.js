(function () {
  "use strict";
  const U = window.DVPN;

  let busy = false;
  let lastRun = "";
  let lastHopsSig = "";
  let lastReceiptsSig = "";
  let lastGrantsSig = "";
  let lastCircuitState = "";
  let lastProcState = "";
  let lastDetailsVersion = -1;
  let lastSnapApplyMs = 0;

  const scheduler = U.createRefreshScheduler({
    fetchFn: async function () {
      const data = await U.apiGet("/api/client/state");
      render(data);
    },
    minIntervalMs: 1000,
    onError: function (e) {
      U.showToast("刷新客户端状态失败：" + e.message, "err");
    },
  });

  function setTextIfChanged(id, txt) {
    const el = document.getElementById(id);
    if (el && el.textContent !== txt) el.textContent = txt;
  }

  function render(data) {
    U.setActiveRunID(data.run_id || "");
    setTextIfChanged("cli-run-badge", "Run: " + (data.run_id || "未启动"));
    setTextIfChanged("cli-chain-badge", data.chain_badge || "本地模拟 / Test Only");

    const c = data.client || {};
    const w = data.wallet || {};
    lastDetailsVersion = Number(c.details_version || 0);

    const errBox = document.getElementById("cli-err-box");
    const errText = c.last_error || w.last_error || "";
    if (errText) {
      errBox.style.display = "block";
      errBox.textContent = "最近错误：" + errText;
    } else {
      errBox.style.display = "none";
    }

    setTextIfChanged(
      "cli-updated",
      "来源：" + (c.source || "client-agent") + " · " + U.fmtTime(c.updated_at || data.updated_at)
    );
    const cState = c.circuit_state || "DISCONNECTED";
    if (cState !== lastCircuitState) {
      lastCircuitState = cState;
      document.getElementById("c-circuit-state").innerHTML = U.statePill(cState);
    }
    const pState = c.process_state || "STOPPED";
    if (pState !== lastProcState) {
      lastProcState = pState;
      document.getElementById("c-proc-state").innerHTML = "进程：" + U.statePill(pState);
    }
    setTextIfChanged("c-transport", c.transport || "-");
    setTextIfChanged("c-padding", "Padding: " + (c.padding_mode || "-"));
    setTextIfChanged("c-tun", c.tun_name ? (c.tun_name + " (" + (c.tun_ip || "") + ")") : "未打开");
    setTextIfChanged("c-circ-id", c.circ_id ? ("circ=" + U.shortHex(c.circ_id, 12) + " ep=" + (c.epoch || 1)) : "-");

    const tr = data.last_traffic;
    if (tr) {
      document.getElementById("c-traffic-ok").innerHTML = U.statePill(tr.ok ? "PASS" : "FAIL") + " HTTP " + U.esc(tr.http_status || 0);
      setTextIfChanged(
        "c-traffic-detail",
        "应用净数据 " + tr.payload_bytes + " B · 正文 " + tr.body_bytes + " B · 响应头 " +
        (tr.headers_us / 1000).toFixed(3) + " ms · 读完正文 " + (tr.total_us / 1000).toFixed(3) + " ms"
      );
    } else {
      setTextIfChanged("c-traffic-ok", "尚未探测");
      setTextIfChanged("c-traffic-detail", "经由真实 Client TUN → 3跳洋葱 → Exit TUN");
    }

    const hops = c.hops || [];
    const hopsSig = JSON.stringify(hops) + "|" + (c.tun_ip || "");
    if (hopsSig !== lastHopsSig) {
      lastHopsSig = hopsSig;
      const chainEl = document.getElementById("c-hop-chain");
      if (hops.length === 0) {
        chainEl.innerHTML = '<span class="muted">等待 Lab 启动数据面并分配盲化三跳路径…</span>';
      } else {
        chainEl.innerHTML =
          '<div class="hop-node"><strong>Client TUN</strong><div class="mono muted">' + U.esc(c.tun_ip || "10.97.0.2/24") + "</div></div>" +
          hops.map((h) =>
            '<span class="hop-arrow">→</span>' +
            '<div class="hop-node"><strong>Hop ' + h.index + " · " + U.esc(h.role) + "</strong>" +
            '<div class="mono">' + U.esc(h.as) + " · " + U.esc(h.addr) + "</div>" +
            '<div class="mono muted">pub:' + U.esc(U.shortHex(h.receipt_pub_hex, 10)) + "</div></div>"
          ).join("") +
          '<span class="hop-arrow">→</span>' +
          '<div class="hop-node"><strong>本地 HTTP 目标</strong><div class="mono muted">10.97.0.1</div></div>';
      }
    }

    const connected = cState === "ESTABLISHED" && pState === "RUNNING";
    const ttl = document.getElementById("sel-cli-ttl");
    const t = data.transfer || {};
    const streaming = t.mode === "stream" || t.mode === "control";
    if (lastRun !== data.run_id) {
      lastRun = data.run_id;
      const payload = document.getElementById("sel-payload-bytes");
      const buy = document.getElementById("sel-buy-count");
      for (const el of [ttl, payload, buy]) {
        el.querySelectorAll("[data-stream]").forEach(o => o.remove());
      }
      function select(el, n, label) {
        if (!Array.from(el.options).some(o => o.value === String(n))) {
          const opt = new Option(label, String(n));
          opt.dataset.stream = "1";
          el.add(opt);
        }
        el.value = String(n);
      }
      if (streaming) {
        select(ttl, t.ttl_sec, t.ttl_sec + " s");
        select(buy, t.vouchers, t.vouchers + " 张（持续传输）");
        select(payload, 16384, "16 KiB 净数据");
        select(payload, t.payload_bytes, t.payload_bytes + " B 净数据");
      } else {
        buy.value = "10";
        payload.value = "6400";
      }
      ttl.value = String(data.grant_ttl_sec || 120);
      if (!ttl.value) ttl.value = "120";
    }
    ttl.disabled = streaming || busy || data.wallet_in_use;
    setTextIfChanged("current-ttl", data.wallet_in_use ? "建连授权 " + data.grant_ttl_sec + " 秒" : "");
    const runRunning = data.run_state === "RUNNING";
    const hasDP = data.profile === "onion-local" || data.profile === "scheme-a-local" || data.profile === "scheme-a-evm-local";
    const hasEscrow = data.profile === "evm-local" || data.profile === "scheme-a-local" || data.profile === "scheme-a-evm-local";
    const inUse = data.wallet_in_use || connected;
    const scheme = hasDP && hasEscrow;
    document.getElementById("capacity-note").hidden = !scheme || streaming;
    document.getElementById("stream-note").hidden = !streaming;
    if (streaming) setTextIfChanged("stream-note",
      (t.mode === "stream" ? (t.double_buffer ? "双缓冲（预取即锁定积分，未用也要等到期退款）" : "单缓冲") + (t.reverse_cap === "half" ? " · 反向上限 1/2" : " · 反向上限 1/3") : "固定阈值对照") + " · 后台结算 · 虚拟预算 " + t.budget +
      " · 票面 " + t.denomination + " · 授权 " + t.grant_bytes + " B · 每链路未确认上限 " + t.window_bytes +
      " B · 宽限 " + t.grace_sec + " 秒。建连用 5 张，正向续期每轮用 2 张，反向用 3 张。缺券会停传，断开后才能补购。");
    const canConnect = !busy && runRunning && hasDP && !inUse && (!scheme || w.available_vouchers >= 5);
    document.getElementById("btn-connect").disabled = !canConnect;
    document.getElementById("btn-reconnect").disabled = !canConnect;
    document.getElementById("btn-disconnect").disabled = busy || !runRunning || !inUse;
    document.getElementById("btn-send-traffic").disabled = busy || !connected || !runRunning;
    for (const id of ["buy-vouchers", "recover-wallet", "claim-refund"]) {
      document.getElementById("btn-" + id).disabled = busy || !runRunning || !hasEscrow || inUse;
    }

    // Wallet summary
    setTextIfChanged("w-updated", "来源：" + (w.source || "client-wallet") + " · " + U.fmtTime(w.updated_at));
    setTextIfChanged("w-account", w.account || "-");
    setTextIfChanged("w-ledger-mode", "账本模式：" + (w.ledger_mode || "-"));
    setTextIfChanged("w-balance", w.balance_status === "VERIFIED" ? String(w.balance) : "未核实");
    document.getElementById("w-bal-status").innerHTML = "状态：" + U.statePill(w.balance_status || "UNKNOWN");
    setTextIfChanged("w-vouchers", (w.available_vouchers ?? 0) + " / " + (w.total_vouchers ?? 0));
    setTextIfChanged("w-voucher-sub", "已花 " + (w.spent_vouchers ?? 0) + " · Pending " + (w.pending_vouchers ?? 0));
    setTextIfChanged("w-denom", String(w.denomination || "-"));
    setTextIfChanged("w-keyid", w.active_key_id ? ("key=" + U.shortHex(w.active_key_id, 10) + " (" + (w.key_set_status || "") + ")") : "-");
    document.getElementById("w-last-status").innerHTML = w.last_purchase_status ? U.statePill(w.last_purchase_status) : '<span class="muted">未购买</span>';
    setTextIfChanged("w-last-tx", w.last_tx_hash ? ("tx=" + U.shortHex(w.last_tx_hash, 12)) : (w.last_batch_id ? ("batch=" + U.shortHex(w.last_batch_id, 12)) : "-"));

    // Metering counters
    applyMeterCounters(c, w.funded_grants_total || 0);

    // Receipts table (incremental: skip DOM rebuild when unchanged)
    const rcpts = c.receipts || [];
    const rcptsSig = JSON.stringify(rcpts) + "|" + !!c.receipts_truncated + "|" + (c.receipt_count || 0);
    if (rcptsSig !== lastReceiptsSig) {
      lastReceiptsSig = rcptsSig;
      const rBody = document.getElementById("tbl-cli-receipts");
      if (rcpts.length === 0) {
        rBody.innerHTML = '<tr><td colspan="8" class="muted">暂无 Link-0 双签 Receipt（发送测试流量后更新）</td></tr>';
      } else {
        let rows = rcpts.map((r) =>
          "<tr>" +
          '<td class="mono">' + U.esc(U.shortHex(r.grant_hash, 12)) + "</td>" +
          "<td>" + U.esc(r.direction) + "</td>" +
          '<td class="mono">' + U.esc(r.seq) + "</td>" +
          '<td class="mono">' + U.esc(r.cum_bytes) + " B</td>" +
          '<td class="mono">' + U.esc(r.max_bytes) + " B</td>" +
          '<td class="mono">' + U.esc(r.price_per_byte || "-") + "</td>" +
          '<td class="mono">' + U.esc(r.price_per_byte ? (r.estimated_amount || 0) : "未核实") + "</td>" +
          "<td>" + U.statePill(r.dual_signed ? "VERIFIED" : "PENDING") + "</td>" +
          "</tr>"
        ).join("");
        if (c.receipts_truncated) {
          rows += '<tr><td colspan="8" class="muted">已截断展示：最近 ' + rcpts.length + ' 条（总计 ' + (c.receipt_count || rcpts.length) + ' 条）</td></tr>';
        }
        rBody.innerHTML = rows;
      }
    }

    // Billing & Refunds
    const verified = w.grant_balance_status === "VERIFIED" && runRunning;
    setTextIfChanged("b-locked", verified ? w.initial_funding + " / " + w.current_locked : "未核实");
    setTextIfChanged("b-refunded", verified ? "已退 " + w.refunded_grants_count + " 条 / " + w.refunded_amount : "已退金额未核实");
    setTextIfChanged("b-jconf", String(w.confirmed_journal_count || 0));
    setTextIfChanged("b-jpend", String(w.pending_journal_count || 0));
    setTextIfChanged("b-refundable", verified ? w.refundable_grants_count + " / " + w.refundable_amount : "未核实");
    setTextIfChanged("b-refund-bal", w.refund_balance_status === "VERIFIED" && runRunning ? String(w.refund_balance) : "未核实");
    setTextIfChanged("b-refund-dest", "退款目标：" + (w.refund_dest || "-"));

    if (data.last_refund) {
      const rf = data.last_refund;
      setTextIfChanged(
        "ref-summary",
        "最近退款：已退 " + rf.grants_refunded + "/" + rf.grants_checked + " 条，金额 " + rf.refunded_amount +
        "，剩余锁仓 " + (rf.remaining_locked ?? "未核实") + "，跳过 " + (rf.skipped_reasons || []).length + " 条"
      );
    } else {
      setTextIfChanged("ref-summary", "本次运行尚未退款");
    }

    // Grants table (incremental: skip DOM rebuild when unchanged)
    const grants = c.grants || [];
    const grantsSig = JSON.stringify(grants) + "|" + !!c.grants_truncated + "|" + (c.grant_count || 0);
    if (grantsSig !== lastGrantsSig) {
      lastGrantsSig = grantsSig;
      const gBody = document.getElementById("tbl-cli-grants");
      if (grants.length === 0) {
        gBody.innerHTML = '<tr><td colspan="7" class="muted">暂无 Grant 记录</td></tr>';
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
        if (c.grants_truncated) {
          rows += '<tr><td colspan="7" class="muted">已截断展示：最近 ' + grants.length + ' 条（总计 ' + (c.grant_count || grants.length) + ' 条）</td></tr>';
        }
        gBody.innerHTML = rows;
      }
    }
  }

  function applyMeterCounters(c, fallbackFunded) {
    setTextIfChanged("m-fwd", (c.forward_frames || 0) + " 帧 / " + (c.forward_wire_bytes || 0) + " B");
    setTextIfChanged("m-rev", (c.reverse_frames || 0) + " 帧 / " + (c.reverse_wire_bytes || 0) + " B");
    setTextIfChanged("m-gr", (c.grant_count || 0) + " / " + (c.receipt_count || 0));
    setTextIfChanged("m-funded", "全链已出资 Grant：" + (c.funded_grant_count || fallbackFunded || 0));
    setTextIfChanged("m-drops", (c.meter_dropped || 0) + " / " + (c.grant_dropped || 0));
    setTextIfChanged("m-bp", "Backpressure 收到：" + (c.backpressure_recv || 0));
  }

  // Zero-GET in-place counter update for high-frequency client.meter_snapshot SSE events.
  // Triggers a single coalesced GET ONLY when details_version advances (new Grants/Receipts).
  function handleMeterSnapshotSSE(p) {
    if (!p || typeof p !== "object") return;
    const detVer = Number(p.details_version || 0);
    const detailsChanged = detVer > lastDetailsVersion;
    const stateChanged =
      (p.circuit_state && p.circuit_state !== lastCircuitState) ||
      (p.process_state && p.process_state !== lastProcState);

    if (!document.hidden) {
      const now = Date.now();
      if (detailsChanged || stateChanged || now - lastSnapApplyMs >= 800) {
        lastSnapApplyMs = now;
        applyMeterCounters(p, 0);
        setTextIfChanged(
          "cli-updated",
          "来源：" + (p.source || "onion-client") + " (SSE) · " + U.fmtTime(p.updated_at)
        );
        if (p.circuit_state && p.circuit_state !== lastCircuitState) {
          lastCircuitState = p.circuit_state;
          document.getElementById("c-circuit-state").innerHTML = U.statePill(p.circuit_state);
        }
        if (p.process_state && p.process_state !== lastProcState) {
          lastProcState = p.process_state;
          document.getElementById("c-proc-state").innerHTML = "进程：" + U.statePill(p.process_state);
        }
        if (p.tun_name) {
          setTextIfChanged("c-tun", p.tun_name + " (" + (p.tun_ip || "") + ")");
        }
        if (p.circ_id) {
          setTextIfChanged("c-circ-id", "circ=" + U.shortHex(p.circ_id, 12) + " ep=" + (p.epoch || 1));
        }
      }
    }

    if (detailsChanged || stateChanged) {
      scheduler.request();
    }
  }

  function bindHandlers() {
    document.getElementById("btn-cli-refresh").onclick = () => scheduler.requestNow();

    document.getElementById("btn-buy-vouchers").onclick = async () => {
      const count = parseInt(document.getElementById("sel-buy-count").value, 10) || 5;
      const rid = U.getActiveRunID();
      const ok = await U.confirmAction(
        "购买盲券批次",
        "Run=" + rid + "，将在本地 Go Client 后端执行 RFC 9474 盲化、链上/账本购买与反盲化（" + count + " 张），私钥与盲化随机数不经过浏览器。"
      );
      if (!ok) return;
      try {
        U.showToast("正在购买并盲签 " + count + " 张盲券…", "");
        // Keep only an opaque request ID. A lost reply must resume the same batch.
        const key = "dvpn-buy-" + rid + "-" + count;
        const requestID = sessionStorage.getItem(key) || U.newRequestID("buy");
        sessionStorage.setItem(key, requestID);
        const res = await U.apiPost("/api/client/vouchers/buy", { run_id: rid, count }, requestID);
        sessionStorage.removeItem(key);
        U.showToast("购买完成：可用盲券=" + res.wallet_available + (res.tx_hash ? " · tx=" + U.shortHex(res.tx_hash, 10) : ""), "ok");
        scheduler.requestNow();
      } catch (e) {
        U.showToast("购买未确认，请在本页选择相同张数重试。" + e.message, "err");
        scheduler.requestNow();
      }
    };

    document.getElementById("btn-recover-wallet").onclick = async () => {
      try {
        const res = await U.apiPost("/api/client/wallet/recover", { run_id: U.getActiveRunID() });
        U.showToast("Journal 同步完成：已确认 " + res.confirmed_total + " 条，恢复 " + res.recovered_grants + " 条", "ok");
        scheduler.requestNow();
      } catch (e) {
        U.showToast("恢复失败：" + e.message, "err");
      }
    };

    document.getElementById("btn-connect").onclick = async () => {
      const ttl = parseInt(document.getElementById("sel-cli-ttl").value, 10) || 120;
      const rid = U.getActiveRunID();
      try {
        U.showToast("正在建立三跳 PFS 洋葱电路（TLS 1.3 + ECH）…", "");
        await U.apiPost("/api/client/connect", { run_id: rid, grant_ttl_sec: ttl, refresh_route: false });
        U.showToast("三跳洋葱电路已建立！", "ok");
        scheduler.requestNow();
      } catch (e) {
        U.showToast("连接失败：" + e.message, "err");
        scheduler.requestNow();
      }
    };

    document.getElementById("btn-reconnect").onclick = async () => {
      const ttl = parseInt(document.getElementById("sel-cli-ttl").value, 10) || 120;
      const rid = U.getActiveRunID();
      const ok = await U.confirmAction(
        "重新洗牌并重连",
        "Run=" + rid + "，将重新获取 HopTicket 并建立电路。出口可能与上次相同。"
      );
      if (!ok) return;
      try {
        U.showToast("正在重新洗牌并建立新电路…", "");
        await U.apiPost("/api/client/connect", { run_id: rid, grant_ttl_sec: ttl, refresh_route: true });
        U.showToast("新三跳电路已建立！", "ok");
        scheduler.requestNow();
      } catch (e) {
        U.showToast("重连失败：" + e.message, "err");
        scheduler.requestNow();
      }
    };

    document.getElementById("btn-disconnect").onclick = async () => {
      const rid = U.getActiveRunID();
      try {
        await U.apiPost("/api/client/disconnect", { run_id: rid });
        U.showToast("已断开电路并冲刷最终 Receipt", "ok");
        scheduler.requestNow();
      } catch (e) {
        U.showToast("断开失败：" + e.message, "err");
      }
    };

    document.getElementById("btn-send-traffic").onclick = async () => {
      const sz = parseInt(document.getElementById("sel-payload-bytes").value, 10) || 6400;
      try {
        U.showToast("正在经由真实三跳 TUN 隧道发送 HTTP 请求…", "");
        const res = await U.apiPost("/api/client/traffic", { run_id: U.getActiveRunID(), payload_bytes: sz });
        U.showToast("HTTP " + res.http_status + " 成功：收到 " + res.body_bytes + " B，耗时 " + res.latency_ms + " ms", "ok");
        scheduler.requestNow();
      } catch (e) {
        U.showToast("流量测试失败：" + e.message, "err");
        scheduler.requestNow();
      }
    };

    document.getElementById("btn-claim-refund").onclick = async () => {
      const rid = U.getActiveRunID();
      const ok = await U.confirmAction(
        "申请过期 Grant 退款",
        "Run=" + rid + "，将为已过期并超过宽限期的授权申请退款至独立地址。Anvil 空闲时最新块可能滞后，实际结果由合约按交易所在块判断。"
      );
      if (!ok) return;
      try {
        const res = await U.apiPost("/api/client/refunds/claim", { run_id: rid });
        U.showToast("已退 " + res.grants_refunded + " 条，退回 " + res.refunded_amount + "，跳过 " +
          (res.skipped_reasons || []).length + " 条，剩余锁仓 " + (res.remaining_locked ?? "未核实"),
          res.skipped_reasons?.length ? "warn" : "ok");
        scheduler.requestNow();
      } catch (e) {
        U.showToast("退款失败：" + e.message, "err");
      }
    };
  }

  function start() {
    bindHandlers();
    const buttons = document.querySelectorAll("button[id^=btn-]:not(#btn-cli-refresh)");
    for (const button of buttons) {
      const action = button.onclick;
      if (!action) continue;
      button.disabled = true;
      button.onclick = async () => {
        if (busy) return;
        busy = true;
        buttons.forEach((el) => { el.disabled = true; });
        try { await action(); }
        finally {
          busy = false;
          scheduler.requestNow();
        }
      };
    }
    U.initSession("/api/client/session", "client", function () {
      scheduler.requestNow();
      U.connectSSE("/api/client/events", function (evType, parsed) {
        scheduler.recordSSE();
        if (evType === "client.meter_snapshot" && parsed && parsed.payload) {
          handleMeterSnapshotSSE(parsed.payload);
          return;
        }
        scheduler.request();
      }, function (state, isReconnect) {
        const el = document.getElementById("cli-sse-pill");
        el.className = "pill " + (state === "CONNECTED" ? "ok" : "warn");
        el.textContent = "SSE " + state;
        if (state === "CONNECTED" && isReconnect) scheduler.request();
      });
    });
  }

  document.addEventListener("DOMContentLoaded", start);
})();
