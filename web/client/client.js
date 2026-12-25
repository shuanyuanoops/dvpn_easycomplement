(function () {
  "use strict";
  const U = window.DVPN;

  let busy = false;
  let lastRun = "";
  let lastData = null;
  let lastUsersSig = "";
  let lastPoolSig = "";
  let lastChatSig = "";
  let lastHopsSig = "";
  let lastReceiptsSig = "";
  let lastGrantsSig = "";
  let lastCircuitState = "";
  let lastProcState = "";
  let lastErrorText = "";
  let lastDetailsVersion = -1;
  let lastSnapApplyMs = 0;
  let activeGrantExpiryUnix = 0;
  const errState = { lastText: "", dismissedText: "" };

  function fmtCountdownSec(sec) {
    if (sec <= 0) return "0s";
    const m = Math.floor(sec / 60);
    const s = sec % 60;
    return m > 0 ? (m + "m " + s + "s") : (s + "s");
  }

  function updateGrantCountdown() {
    const el = document.getElementById("c-grant-countdown");
    if (!el) return;
    const c = (lastData && lastData.client) || {};
    const connected = c.circuit_state === "ESTABLISHED" && c.process_state === "RUNNING";
    if (!connected || !activeGrantExpiryUnix) {
      if (el.textContent !== "") el.textContent = "";
      return;
    }
    const rem = Math.floor(activeGrantExpiryUnix - Date.now() / 1000);
    if (rem <= 0) {
      el.style.color = "#dc2626";
      el.textContent = "授权已到期";
    } else if (rem <= 300) {
      el.style.color = "#d97706";
      el.textContent = "剩余 " + fmtCountdownSec(rem);
    } else {
      el.style.color = "";
      if (el.textContent !== "") el.textContent = "";
    }
  }

  const scheduler = U.createRefreshScheduler({
    fetchFn: async function () {
      const data = await U.apiGet("/api/client/state");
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

  function fmtStatusCredits(status, val, runActive) {
    if (status === "VERIFIED" && runActive !== false) return U.fmtCredits(val);
    if (status === "STALE") return U.fmtCredits(val) + " (缓存)";
    return "-";
  }

  function cleanUserName(u) {
    return String((u && u.name) || "Alice").replace(/\s*\(默认用户\)\s*$/, "");
  }

  function render(data) {
    if (lastRun && lastRun !== (data.run_id || "")) {
      errState.dismissedText = "";
    }
    lastData = data;
    U.setActiveRunID(data.run_id || "");
    setTextIfChanged("cli-run-badge", data.run_id ? "运行中" : "未启动");
    setTextIfChanged("cli-chain-badge", data.chain_badge && data.chain_badge.includes("Anvil") ? "本地链 31337" : "本地模拟");

    const activeUser = data.active_user || { id: "alice", name: "Alice" };
    const uName = cleanUserName(activeUser);
    document.title = uName + " · dVPN-sim 客户端";
    const brandEl = document.getElementById("cli-brand");
    if (brandEl) {
      const wantBrand = '<span class="brand-dot"></span>客户端 · ' + U.esc(uName);
      if (brandEl.innerHTML !== wantBrand) brandEl.innerHTML = wantBrand;
    }

    const users = data.users || [activeUser];
    const usersSig = JSON.stringify(users) + "|" + (activeUser.id || "alice");
    if (usersSig !== lastUsersSig) {
      lastUsersSig = usersSig;
      const selUser = document.getElementById("sel-demo-user");
      if (selUser) {
        selUser.innerHTML = users.map((u) =>
          '<option value="' + U.esc(u.id) + '">' + U.esc(cleanUserName(u)) + "</option>"
        ).join("");
        selUser.value = activeUser.id || "alice";
      }
    }

    const selTo = document.getElementById("sel-chat-to");
    if (selTo && usersSig === JSON.stringify(users) + "|" + (activeUser.id || "alice")) {
      const prevTo = selTo.value;
      const opts = [];
      const seen = {};
      const addOpt = (val, label) => {
        if (!seen[val]) {
          seen[val] = true;
          opts.push('<option value="' + U.esc(val) + '">' + U.esc(label) + "</option>");
        }
      };
      if (activeUser.id !== "bob") addOpt("bob", "发给 Bob");
      users.forEach((u) => {
        if (u.id && u.id !== activeUser.id) addOpt(u.id, "发给 " + cleanUserName(u));
      });
      addOpt("public", "公共频道");
      const nextHtml = opts.join("");
      if (selTo.innerHTML !== nextHtml) {
        selTo.innerHTML = nextHtml;
        if (prevTo && seen[prevTo]) selTo.value = prevTo;
      }
    }
    const chosenTo = (selTo && selTo.value) || (activeUser.id === "bob" ? "alice" : "bob");
    const chosenOpt = selTo && selTo.options[selTo.selectedIndex];
    const peerName = chosenOpt ? chosenOpt.text.replace(/^发给\s*/, "") : (chosenTo === "bob" ? "Bob" : chosenTo);
    setTextIfChanged("chat-peer-name", peerName);

    const c = data.client || {};
    const w = data.wallet || {};
    const t = data.transfer || {};
    const price = Number(t.price_per_byte || 3);
    lastDetailsVersion = Number(c.details_version || 0);

    const errText = c.last_error || w.last_error || "";
    lastErrorText = errText;
    U.renderErrorBox("cli-err-box", errText, errState);

    setTextIfChanged("cli-updated", U.fmtTime(c.updated_at || data.updated_at));

    const cState = c.circuit_state || "DISCONNECTED";
    if (cState !== lastCircuitState) {
      lastCircuitState = cState;
      document.getElementById("c-circuit-state").innerHTML = U.statePill(cState);
    }
    const pState = c.process_state || "STOPPED";
    lastProcState = pState;

    setTextIfChanged("c-transport", c.transport || "-");
    setTextIfChanged("c-padding", c.padding_mode === "fixed" ? "固定 1200 B" : (c.padding_mode || "-"));
    setTextIfChanged("c-tun", c.tun_name ? (c.tun_name + " (" + (c.tun_ip || "") + ")") : "-");
    setTextIfChanged("c-circ-id", c.circ_id ? U.shortHex(c.circ_id, 10) : "-");

    // Chat thread (Alice <-> Bob bubbles)
    const msgs = data.inbox || [];
    const chatSig = JSON.stringify(msgs) + "|" + uName;
    if (chatSig !== lastChatSig) {
      lastChatSig = chatSig;
      setTextIfChanged("chat-count", msgs.length + " 条");
      const feed = document.getElementById("cli-chat-feed");
      if (feed) {
        if (msgs.length === 0) {
          feed.innerHTML = '<div class="muted" style="text-align:center;padding:24px 0;">暂无消息</div>';
        } else {
          feed.innerHTML = msgs.map((m) => {
            const proto = m.encrypted
              ? '<span class="pill ok">🔒 TLS 1.3</span>'
              : '<span class="pill warn">HTTP 明文</span>';
            const from = String(m.from_label || uName).replace(/\s*\(默认用户\)\s*$/, "");
            const replyHtml = m.reply_body
              ? '<div class="chat-row incoming">' +
                '  <div class="chat-meta"><strong>' + U.esc(peerName) + '</strong><span>' + U.esc(m.received_at || "") + '</span></div>' +
                '  <div class="chat-bubble">' + U.esc(m.reply_body) + '</div>' +
                '</div>'
              : "";
            return (
              '<div class="chat-row outgoing">' +
              '  <div class="chat-meta">' + proto + '<strong>' + U.esc(from) + '</strong><span>' + U.esc(m.received_at || "") + '</span></div>' +
              '  <div class="chat-bubble">' + U.esc(m.body) + '</div>' +
              '</div>' + replyHtml
            );
          }).join("");
          feed.scrollTop = feed.scrollHeight;
        }
      }
    }

    const tr = data.last_traffic;
    const respBox = document.getElementById("c-response-box");
    if (tr) {
      const protoPill = tr.encrypted
        ? '<span class="pill ok">🔒 TLS 1.3</span>'
        : '<span class="pill warn">HTTP</span>';
      document.getElementById("c-traffic-ok").innerHTML = U.statePill(tr.ok ? "PASS" : "FAIL") + " " + protoPill;
      setTextIfChanged("c-traffic-detail", (tr.total_us / 1000).toFixed(0) + " ms");
      if (respBox) {
        if (tr.target !== "inbox" && tr.response_text) {
          respBox.style.display = "block";
          respBox.textContent = tr.response_text;
        } else {
          respBox.style.display = "none";
        }
      }
    } else {
      setTextIfChanged("c-traffic-ok", "-");
      setTextIfChanged("c-traffic-detail", "");
      if (respBox) respBox.style.display = "none";
    }

    // Relay pool strip
    const hops = cState === "ESTABLISHED" && pState === "RUNNING" ? (c.hops || []) : [];
    const pool = data.relay_pool || [];
    const selectedByAddr = {};
    hops.forEach((h) => { selectedByAddr[h.addr] = h; });
    const poolSig = JSON.stringify(pool) + "|" + JSON.stringify(hops);
    if (poolSig !== lastPoolSig) {
      lastPoolSig = poolSig;
      const poolEl = document.getElementById("c-relay-pool");
      if (poolEl) {
        if (pool.length === 0) {
          poolEl.innerHTML = '<span class="muted" style="font-size:12px;">等待节点就绪…</span>';
        } else {
          poolEl.innerHTML = pool.map((p) => {
            const hit = selectedByAddr[p.listen_addr];
            const num = String(p.relay_id || "").replace("relay-", "");
            const cls = hit ? "pool-chip selected" : "pool-chip";
            const label = hit ? ("✓ 节点 " + num + " · " + U.roleLabel(hit.role)) : ("节点 " + num);
            return '<a class="' + cls + '" href="/relay/' + encodeURIComponent(p.relay_id) + '" target="_blank" rel="noopener">' + U.esc(label) + ' ↗</a>';
          }).join("");
        }
      }
    }

    // 3-hop path
    const appEncMode = (document.getElementById("sel-app-encrypt") && document.getElementById("sel-app-encrypt").value) || "https";
    const hopsSig = JSON.stringify(hops) + "|" + uName + "|" + appEncMode;
    if (hopsSig !== lastHopsSig) {
      lastHopsSig = hopsSig;
      const chainEl = document.getElementById("c-hop-chain");
      if (hops.length === 0) {
        chainEl.innerHTML = '<span class="muted">未连接</span>';
      } else {
        const roleClass = (role) => {
          const u = String(role || "").toUpperCase();
          if (u === "ENTRY") return "hop-entry";
          if (u === "MIDDLE") return "hop-middle";
          if (u === "EXIT") return "hop-exit";
          return "";
        };
        const isHTTPS = appEncMode === "https";
        chainEl.innerHTML =
          '<div class="hop-node hop-client">' +
          '<div class="hop-node-role">客户端</div>' +
          '<div class="hop-node-name">' + U.esc(uName) + '</div>' +
          '<div class="hop-node-meta">' + (isHTTPS ? "🔒 TLS 1.3" : "HTTP 明文") + '</div></div>' +
          hops.map((h) => {
            const rid = h.relay_id || "";
            const num = rid.replace("relay-", "");
            return (
              '<span class="hop-arrow">→</span>' +
              '<a class="hop-node ' + roleClass(h.role) + '" href="/relay/' + encodeURIComponent(rid) + '" target="_blank" rel="noopener" style="text-decoration:none;color:inherit;">' +
              '<div class="hop-node-role">第 ' + (h.index + 1) + ' 跳 · ' + U.esc(U.roleLabel(h.role)) + '</div>' +
              '<div class="hop-node-name">节点 ' + U.esc(num) + '</div>' +
              '<div class="hop-node-meta">' + U.esc(h.as) + ' ↗</div></a>'
            );
          }).join("") +
          '<span class="hop-arrow">→</span>' +
          '<a class="hop-node hop-target" href="/dest" target="_blank" rel="noopener" style="text-decoration:none;color:inherit;">' +
          '<div class="hop-node-role">对端</div>' +
          '<div class="hop-node-name">' + U.esc(peerName) + '</div>' +
          '<div class="hop-node-meta">' + (isHTTPS ? "🔒 HTTPS ↗" : "HTTP ↗") + '</div></a>';
      }
    }

    const connected = cState === "ESTABLISHED" && pState === "RUNNING";
    const payExitFwd = !!(data.pay_exit_forward || (t && t.pay_exit_forward));
    const minV = Number(data.min_vouchers || (payExitFwd ? 6 : 5));
    const ttl = document.getElementById("sel-cli-ttl");
    const streaming = t.mode === "stream" || t.mode === "control";
    if (lastRun !== data.run_id) {
      lastRun = data.run_id;
      const payload = document.getElementById("sel-payload-bytes");
      const buy = document.getElementById("sel-buy-count");
      for (const el of [ttl, payload, buy]) {
        el.querySelectorAll("[data-stream]").forEach((o) => o.remove());
      }
      function select(el, n, label) {
        if (!Array.from(el.options).some((o) => o.value === String(n))) {
          const opt = new Option(label, String(n));
          opt.dataset.stream = "1";
          el.add(opt);
        }
        el.value = String(n);
      }
      if (streaming) {
        select(ttl, t.ttl_sec, t.ttl_sec + "s");
        select(buy, t.vouchers, t.vouchers + " 张");
        select(payload, t.payload_bytes, U.fmtBytes(t.payload_bytes));
      } else {
        buy.value = payExitFwd ? "12" : "10";
        if (!buy.value) buy.value = "12";
        payload.value = "6400";
      }
      if (!streaming) {
        const seconds = data.grant_ttl_sec || 86400;
        select(ttl, seconds, seconds + " 秒");
      }
    }
    ttl.disabled = streaming || busy || data.wallet_in_use;

    const runRunning = data.run_state === "RUNNING";
    const hasDP = data.profile === "onion-local" || data.profile === "scheme-a-local" || data.profile === "scheme-a-evm-local";
    const hasEscrow = data.profile === "evm-local" || data.profile === "scheme-a-local" || data.profile === "scheme-a-evm-local";
    const inUse = data.wallet_in_use || connected;
    const scheme = hasDP && hasEscrow;

    const canConnect = !busy && runRunning && hasDP && !inUse && (!scheme || w.available_vouchers >= minV);
    document.getElementById("btn-connect").disabled = !canConnect;
    document.getElementById("btn-reconnect").disabled = !canConnect;
    document.getElementById("btn-disconnect").disabled = busy || !runRunning || !inUse;
    document.getElementById("btn-send-traffic").disabled = busy || !connected || !runRunning;
    document.getElementById("sel-demo-user").disabled = busy || !runRunning || inUse;
    document.getElementById("btn-create-user").disabled = busy || !runRunning || inUse;
    document.getElementById("sel-grant-cap").disabled = streaming || busy || inUse;
    for (const id of ["buy-vouchers", "recover-wallet", "claim-refund"]) {
      document.getElementById("btn-" + id).disabled = busy || !runRunning || !hasEscrow || inUse;
    }

    setTextIfChanged("wallet-mode", activeUser.external ? "用户独立签名" : "演示账户");
    setTextIfChanged("btn-buy-vouchers", activeUser.external ? "生成购券命令" : "购买盲券");
    setTextIfChanged("btn-claim-refund", activeUser.external ? "生成退款命令" : "领取过期退款");
    if (!activeUser.external) {
      document.getElementById("wallet-command").hidden = true;
      document.getElementById("refund-command").hidden = true;
    }
    // Wallet summary
    setTextIfChanged("w-updated", U.fmtTime(w.updated_at));
    setTextIfChanged("w-account", w.account || "-");
    setTextIfChanged("w-balance", fmtStatusCredits(w.balance_status, w.balance, true));
    setTextIfChanged("w-vouchers", (w.available_vouchers ?? 0) + " / " + (w.total_vouchers ?? 0));
    setTextIfChanged("w-vouchers-top", (w.available_vouchers ?? 0) + " 张");
    const denomNum = Number(w.denomination || 0);
    setTextIfChanged("w-denom", denomNum ? U.fmtCredits(denomNum) : "-");
    if (denomNum > 0) {
      const buyCount = parseInt(document.getElementById("sel-buy-count").value, 10) || 12;
      setTextIfChanged("w-buy-hint", "需 " + U.fmtCredits(buyCount * denomNum) + " · 建链需 " + minV + " 张");
    }

    applyMeterCounters(c, w.funded_grants_total || 0);

    // Receipts table
    const rcpts = c.receipts || [];
    const rcptsSig = JSON.stringify(rcpts) + "|" + !!c.receipts_truncated + "|" + (c.receipt_count || 0);
    if (rcptsSig !== lastReceiptsSig) {
      lastReceiptsSig = rcptsSig;
      const rBody = document.getElementById("tbl-cli-receipts");
      if (rcpts.length === 0) {
        rBody.innerHTML = '<tr><td colspan="8" class="muted">暂无</td></tr>';
      } else {
        rBody.innerHTML = rcpts.map((r) =>
          "<tr>" +
          '<td class="mono">' + U.esc(U.shortHex(r.grant_hash, 10)) + "</td>" +
          "<td>" + U.esc(r.direction === "FORWARD" ? "上行" : "下行") + "</td>" +
          '<td class="mono">' + U.esc(r.seq) + "</td>" +
          '<td class="mono">' + U.esc(U.fmtBytes(r.cum_bytes)) + "</td>" +
          '<td class="mono">' + U.esc(U.fmtBytes(r.max_bytes)) + "</td>" +
          '<td class="mono">' + U.esc(r.price_per_byte || "-") + "</td>" +
          '<td class="mono">' + U.esc(r.price_per_byte ? U.fmtNum(r.estimated_amount || 0) : "-") + "</td>" +
          "<td>" + U.statePill(r.dual_signed ? "VERIFIED" : "PENDING") + "</td>" +
          "</tr>"
        ).join("");
      }
    }

    // Billing & Refunds
    const grantKnown = (w.grant_balance_status === "VERIFIED" && runRunning) || w.grant_balance_status === "STALE";
    setTextIfChanged("b-locked", grantKnown ? U.fmtCredits(w.current_locked) : "-");
    setTextIfChanged("b-refunded", grantKnown ? ("已退 " + U.fmtCredits(w.refunded_amount)) : "-");
    setTextIfChanged("b-refundable", grantKnown ? (w.refundable_grants_count + " 条 / " + U.fmtCredits(w.refundable_amount)) : "-");
    setTextIfChanged("b-refund-bal", fmtStatusCredits(w.refund_balance_status, w.refund_balance, runRunning));
    setTextIfChanged("b-refund-dest", w.refund_dest ? ("退款 " + U.shortHex(w.refund_dest, 10)) : "-");

    if (data.last_refund) {
      const rf = data.last_refund;
      setTextIfChanged("ref-summary", "已退 " + rf.grants_refunded + " 条 · " + U.fmtCredits(rf.refunded_amount));
    } else {
      setTextIfChanged("ref-summary", "");
    }

    // Grants table + active countdown
    const grants = c.grants || [];
    let latestExp = 0;
    for (const g of grants) {
      if (g && g.expires_at && Number(g.expires_at) > latestExp) {
        latestExp = Number(g.expires_at);
      }
    }
    activeGrantExpiryUnix = latestExp;
    updateGrantCountdown();

    const grantsSig = JSON.stringify(grants) + "|" + !!c.grants_truncated + "|" + (c.grant_count || 0);
    if (grantsSig !== lastGrantsSig) {
      lastGrantsSig = grantsSig;
      const gBody = document.getElementById("tbl-cli-grants");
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
  }

  function applyMeterCounters(c, fallbackFunded) {
    setTextIfChanged("m-fwd", U.fmtBytes(c.forward_wire_bytes));
    setTextIfChanged("m-rev", U.fmtBytes(c.reverse_wire_bytes));
    setTextIfChanged("m-gr", (c.grant_count || 0) + " / " + (c.receipt_count || 0));
    setTextIfChanged("cli-gr-meta", (c.grant_count || 0) + " / " + (c.receipt_count || 0));
    setTextIfChanged("m-funded", "已出资 " + (c.funded_grant_count || fallbackFunded || 0));
  }

  function handleMeterSnapshotSSE(p) {
    if (!p || typeof p !== "object") return;
    const detVer = Number(p.details_version || 0);
    const detailsChanged = detVer > lastDetailsVersion;
    const stateChanged =
      (p.circuit_state && p.circuit_state !== lastCircuitState) ||
      (p.process_state && p.process_state !== lastProcState) ||
      (typeof p.last_error === "string" && p.last_error !== lastErrorText);

    if (!document.hidden) {
      const now = Date.now();
      if (detailsChanged || stateChanged || now - lastSnapApplyMs >= 800) {
        lastSnapApplyMs = now;
        applyMeterCounters(p, 0);
        setTextIfChanged("cli-updated", U.fmtTime(p.updated_at));
        if (typeof p.last_error === "string" && p.last_error !== lastErrorText) {
          lastErrorText = p.last_error;
          U.renderErrorBox("cli-err-box", p.last_error, errState);
        }
        if (p.circuit_state && p.circuit_state !== lastCircuitState) {
          lastCircuitState = p.circuit_state;
          document.getElementById("c-circuit-state").innerHTML = U.statePill(p.circuit_state);
        }
      }
    }

    if (detailsChanged || stateChanged) {
      scheduler.request();
    }
  }

  function resolveSelectedGrantCap() {
    const val = document.getElementById("sel-grant-cap").value;
    if (val === "full" && lastData && lastData.wallet && lastData.wallet.denomination) {
      const price = Number((lastData.transfer && lastData.transfer.price_per_byte) || 3);
      return Math.floor(Number(lastData.wallet.denomination) / price / 1200) * 1200;
    }
    const n = parseInt(val, 10);
    return isFinite(n) && n > 0 ? n : 0;
  }

  function syncTargetInputs() {
    const tgt = document.getElementById("sel-traffic-target").value;
    document.getElementById("wrap-payload-bytes").style.display = tgt === "probe" ? "inline-flex" : "none";
  }

  function bindHandlers() {
    document.getElementById("btn-cli-refresh").onclick = () => {
      U.dismissErrorBox("cli-err-box", errState);
      scheduler.requestNow();
    };
    document.getElementById("sel-traffic-target").onchange = syncTargetInputs;
    const selAppEnc = document.getElementById("sel-app-encrypt");
    if (selAppEnc) {
      selAppEnc.onchange = () => {
        lastHopsSig = "";
        if (lastData) render(lastData);
      };
    }
    const msgInp = document.getElementById("inp-echo-msg");
    if (msgInp) {
      msgInp.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter" && !ev.shiftKey) {
          const btn = document.getElementById("btn-send-traffic");
          if (btn && !btn.disabled) {
            ev.preventDefault();
            btn.click();
          }
        }
      });
    }
    syncTargetInputs();
    document.getElementById("sel-buy-source").onchange = () => { if (lastData) render(lastData); };
    document.getElementById("sel-buy-count").onchange = () => { if (lastData) render(lastData); };

    document.getElementById("sel-demo-user").onchange = async () => {
      if (busy) return;
      U.dismissErrorBox("cli-err-box", errState);
      const uid = document.getElementById("sel-demo-user").value;
      const rid = U.getActiveRunID();
      busy = true;
      if (lastData) render(lastData);
      try {
        const res = await U.apiPost("/api/client/users/select", { run_id: rid, user_id: uid });
        U.showToast("已切换：" + (res.user ? cleanUserName(res.user) : uid), "ok");
      } catch (e) {
        U.showToast("切换失败：" + e.message, "err");
      } finally {
        busy = false;
        if (lastData) render(lastData);
        scheduler.requestNow();
      }
    };

    const selTo = document.getElementById("sel-chat-to");
    if (selTo) {
      selTo.onchange = () => { if (lastData) render(lastData); };
    }
    document.getElementById("btn-create-user").onclick = async () => {
      const inp = document.getElementById("inp-new-user");
      const name = (inp.value || "").trim();
      if (!name) {
        U.showToast("请输入用户名", "warn");
        return;
      }
      try {
        const res = await U.apiPost("/api/client/users", { run_id: U.getActiveRunID(), name });
        inp.value = "";
        U.showToast("已新建：" + res.user.name, "ok");
      } catch (e) {
        U.showToast("新建失败：" + e.message, "err");
      }
    };

    document.getElementById("btn-buy-vouchers").onclick = async () => {
      const count = parseInt(document.getElementById("sel-buy-count").value, 10) || 12;
      const source = document.getElementById("sel-buy-source").value || "buyer";
      const uid = (lastData && lastData.active_user && lastData.active_user.id) || "alice";
      const rid = U.getActiveRunID();
      if (lastData?.active_user?.external) {
        const el = document.getElementById("wallet-command");
        el.textContent = '在钱包终端执行，重试时沿用同一编号。\n"$RUN/bin/dvpnctl" buy -run "$RUN" -dir "$WALLET" -source ' + source + " -count " + count + " -id " + U.newRequestID("buy");
        el.hidden = false;
        return;
      }
      const key = "dvpn-buy-" + rid + "-" + uid + "-" + source + "-" + count;
      try {
        const requestID = sessionStorage.getItem(key) || U.newRequestID("buy");
        sessionStorage.setItem(key, requestID);
        const res = await U.apiPost("/api/client/vouchers/buy", { run_id: rid, count, source }, requestID);
        sessionStorage.removeItem(key);
        U.showToast("已购 " + count + " 张 · 可用 " + res.wallet_available + " 张", "ok");
      } catch (e) {
        if (e && (e.status === 400 || e.status === 409)) {
          sessionStorage.removeItem(key);
        }
        U.showToast("购券失败：" + e.message, "err");
      }
    };

    document.getElementById("btn-recover-wallet").onclick = async () => {
      try {
        const res = await U.apiPost("/api/client/wallet/recover", { run_id: U.getActiveRunID() });
        U.showToast("已同步 " + res.confirmed_total + " 条", "ok");
      } catch (e) {
        U.showToast("同步失败：" + e.message, "err");
      }
    };

    document.getElementById("btn-connect").onclick = async () => {
      const ttl = parseInt(document.getElementById("sel-cli-ttl").value, 10) || 86400;
      const grantBytes = resolveSelectedGrantCap();
      try {
        U.showToast("正在建立三跳连接…", "");
        await U.apiPost("/api/client/connect", { run_id: U.getActiveRunID(), grant_ttl_sec: ttl, grant_bytes: grantBytes, refresh_route: false });
        U.showToast("三跳已连通", "ok");
      } catch (e) {
        U.showToast("连接失败：" + e.message, "err");
      }
    };

    document.getElementById("btn-reconnect").onclick = async () => {
      const ttl = parseInt(document.getElementById("sel-cli-ttl").value, 10) || 86400;
      const grantBytes = resolveSelectedGrantCap();
      try {
        U.showToast("正在换路重连…", "");
        await U.apiPost("/api/client/connect", { run_id: U.getActiveRunID(), grant_ttl_sec: ttl, grant_bytes: grantBytes, refresh_route: true });
        U.showToast("新三跳已连通", "ok");
      } catch (e) {
        U.showToast("重连失败：" + e.message, "err");
      }
    };

    document.getElementById("btn-disconnect").onclick = async () => {
      try {
        await U.apiPost("/api/client/disconnect", { run_id: U.getActiveRunID() });
        U.showToast("已断开", "ok");
      } catch (e) {
        U.showToast("断开失败：" + e.message, "err");
      }
    };

    document.getElementById("btn-send-traffic").onclick = async () => {
      const target = document.getElementById("sel-traffic-target").value || "inbox";
      const sz = parseInt(document.getElementById("sel-payload-bytes").value, 10) || 6400;
      const msg = (document.getElementById("inp-echo-msg").value || "").trim();
      const uid = (lastData && lastData.active_user && lastData.active_user.id) || "alice";
      const toSel = document.getElementById("sel-chat-to");
      const to = (toSel && toSel.value) || (uid === "bob" ? "alice" : "bob");
      const appEncrypt = !document.getElementById("sel-app-encrypt") || document.getElementById("sel-app-encrypt").value === "https";
      const fromLabel = cleanUserName(lastData && lastData.active_user);
      try {
        const res = await U.apiPost("/api/client/traffic", {
          run_id: U.getActiveRunID(),
          target,
          payload_bytes: sz,
          message: msg,
          to,
          from_label: fromLabel,
          app_encrypt: appEncrypt,
        });
        const ms = res.total_us ? (res.total_us / 1000).toFixed(0) : String(res.latency_ms || 0);
        U.showToast((appEncrypt ? "🔒 HTTPS" : "HTTP") + " 已送达 · " + ms + " ms", "ok");
      } catch (e) {
        U.showToast("发送失败：" + e.message, "err");
      }
    };

    document.getElementById("btn-claim-refund").onclick = async () => {
      if (lastData?.active_user?.external) {
        const el = document.getElementById("refund-command");
        el.textContent = '链可用且已过宽限期即可领取。\ngo run ./cmd/dvpnctl refund -dir "$WALLET"';
        el.hidden = false;
        return;
      }
      try {
        const res = await U.apiPost("/api/client/refunds/claim", { run_id: U.getActiveRunID() });
        const skipped = res.skipped_reasons || [];
        const msg = "已退 " + res.grants_refunded + " 条 · " + U.fmtCredits(res.refunded_amount);
        U.showToast(skipped.length ? (msg + "（" + skipped[0] + "）") : msg, skipped.length ? "warn" : "ok");
      } catch (e) {
        U.showToast("退款失败：" + e.message, "err");
      }
    };
  }

  function start() {
    bindHandlers();
    setInterval(updateGrantCountdown, 1000);
    const buttons = document.querySelectorAll("button[id^=btn-]:not(#btn-cli-refresh)");
    for (const button of buttons) {
      const action = button.onclick;
      if (!action) continue;
      button.disabled = true;
      button.onclick = async () => {
        if (busy) return;
        U.dismissErrorBox("cli-err-box", errState);
        busy = true;
        buttons.forEach((el) => { el.disabled = true; });
        try { await action(); }
        finally {
          busy = false;
          if (lastData) render(lastData);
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
        el.textContent = state === "CONNECTED" ? "在线" : "重连中";
        if (state === "CONNECTED" && isReconnect) scheduler.request();
      });
    });
  }

  document.addEventListener("DOMContentLoaded", start);
})();
