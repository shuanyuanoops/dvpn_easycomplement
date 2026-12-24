(function () {
  "use strict";
  const U = window.DVPN;

  let currentSnap = null;
  let lastRelaysSig = "";
  let lastBenchSig = "";
  let lastEventsSig = "";
  let busy = false;

  const STRATEGY_LABELS = {
    balanced: "综合均衡 (balanced)",
    low_latency: "低时延优先 (low_latency)",
    low_cost: "低成本优先 (low_cost)",
    load_balanced: "负载均衡 (load_balanced)",
    high_stability: "高稳定优先 (high_stability)",
    random: "随机基线 (random)",
  };

  const STATUS_STYLE = {
    NORMAL: ["ok", "NORMAL"],
    WATCH: ["warn", "WATCH"],
    RESTRICTED: ["err", "RESTRICTED"],
    OFFLINE: ["err", "OFFLINE"],
  };

  const LOG_KIND_STYLE = {
    strategy: ["info", "选路"],
    quote: ["info", "报价"],
    hysteresis_suppressed: ["warn", "防抖抑制"],
    reputation: ["warn", "信誉治理"],
    failover: ["err", "故障切换"],
    recover: ["ok", "节点恢复"],
    benchmark: ["ok", "基准测试"],
  };

  function makeEl(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function makePill(cls, text) {
    return makeEl("span", "pill" + (cls ? " " + cls : ""), text);
  }

  function setTextIfChanged(id, text) {
    const node = document.getElementById(id);
    if (node && node.textContent !== text) {
      node.textContent = text;
    }
  }

  function showErrorBanner(msg) {
    const el = document.getElementById("m-err-banner");
    if (!el) return;
    const text = String(msg || "").trim();
    if (!text) {
      el.style.display = "none";
      el.className = "notice err err-banner";
      el.replaceChildren();
      return;
    }
    el.className = "notice err err-banner open";
    el.style.display = "";
    const span = makeEl("span", "", text);
    const closeBtn = makeEl("button", "err-close", "×");
    closeBtn.type = "button";
    closeBtn.setAttribute("aria-label", "关闭");
    closeBtn.onclick = function () { showErrorBanner(""); };
    el.replaceChildren(span, closeBtn);
  }

  function fmtFloat(v, digits) {
    const n = Number(v);
    if (!isFinite(n)) return "-";
    return n.toFixed(digits === undefined ? 2 : digits);
  }

  function fmtPct(v) {
    const n = Number(v);
    if (!isFinite(n)) return "-";
    return (n * 100).toFixed(1) + "%";
  }

  function fmtClock(iso) {
    if (!iso) return "-";
    const d = new Date(iso);
    if (isNaN(d.getTime())) return String(iso);
    return d.toISOString().replace("T", " ").slice(11, 19) + " UTC";
  }

  function syncRelaySelector(relays) {
    const sel = document.getElementById("sel-relay");
    if (!sel) return;
    const prev = sel.value;
    const opts = [];
    for (let i = 0; i < relays.length; i++) {
      const r = relays[i];
      const opt = document.createElement("option");
      opt.value = r.relay_id;
      opt.textContent = r.relay_id + " (" + r.as + " · " + r.tier + " · " + r.price_per_byte + " μCR/B)";
      opts.push(opt);
    }
    sel.replaceChildren.apply(sel, opts);
    if (prev && relays.some(function (r) { return r.relay_id === prev; })) {
      sel.value = prev;
    }
    syncQuoteInputsForSelectedRelay();
  }

  function syncQuoteInputsForSelectedRelay() {
    if (!currentSnap || !currentSnap.relays) return;
    const sel = document.getElementById("sel-relay");
    const modeSel = document.getElementById("sel-quote-mode");
    const priceInp = document.getElementById("inp-quote-price");
    const loadInp = document.getElementById("inp-quote-load");
    const wrapPrice = document.getElementById("wrap-manual-price");
    const wrapLoad = document.getElementById("wrap-load-ratio");
    if (!sel || !modeSel) return;

    const isManual = modeSel.value === "manual";
    if (wrapPrice) wrapPrice.style.display = isManual ? "" : "none";
    if (wrapLoad) wrapLoad.style.display = isManual ? "none" : "";

    const target = currentSnap.relays.find(function (r) { return r.relay_id === sel.value; });
    if (target && priceInp) {
      priceInp.min = String(target.tier_min_price || 1);
      priceInp.max = String(target.tier_max_price || 12);
      if (document.activeElement !== priceInp) {
        priceInp.value = String(target.price_per_byte || target.tier_min_price || 1);
      }
    }
    if (target && loadInp && document.activeElement !== loadInp) {
      loadInp.value = fmtFloat(target.load_ratio, 2);
    }
  }

  function renderPrimaryChain(primary) {
    const chain = document.getElementById("m-primary-chain");
    if (!chain) return;
    if (!primary || !primary.hops || primary.hops.length === 0) {
      chain.replaceChildren(makeEl("span", "muted", "当前策略与预算条件下无可用三跳主路径"));
      return;
    }
    const nodes = [];
    const roleClass = { ENTRY: "hop-entry", MIDDLE: "hop-middle", EXIT: "hop-exit" };
    for (let i = 0; i < primary.hops.length; i++) {
      const h = primary.hops[i];
      if (i > 0) {
        nodes.push(makeEl("div", "hop-arrow", "→"));
      }
      const box = makeEl("div", "hop-node " + (roleClass[h.role] || ""));
      box.appendChild(makeEl("div", "hop-node-role", U.roleLabel(h.role) + " · " + h.as + " · " + h.tier));
      box.appendChild(makeEl("div", "hop-node-name", h.relay_id + " (" + h.price_per_byte + " μCR/B)"));
      box.appendChild(makeEl("div", "hop-node-meta",
        "RTT " + fmtFloat(h.rtt_ms, 1) + "ms · 负载 " + fmtPct(h.load_ratio) + " · 信誉 " + fmtFloat(h.reputation_score, 1)
      ));
      nodes.push(box);
    }
    chain.replaceChildren.apply(chain, nodes);
  }

  function renderBreakdown(routing, primary, backup) {
    const tbody = document.getElementById("tbl-m-breakdown");
    if (!tbody) return;
    const w = (routing && routing.weights) || {};
    const pNorm = (primary && primary.normalized) || {};
    const bNorm = (backup && backup.normalized) || {};

    const dims = [
      {
        label: "时延与抖动 (Latency)",
        weight: w.latency,
        pRaw: primary ? fmtFloat(primary.raw_latency_ms, 1) + " ms" : "-",
        pNorm: primary ? fmtFloat(pNorm.latency, 3) : "-",
        bRaw: backup ? fmtFloat(backup.raw_latency_ms, 1) + " ms" : "-",
        bNorm: backup ? fmtFloat(bNorm.latency, 3) : "-",
      },
      {
        label: "路径双向单价 (Cost)",
        weight: w.cost,
        pRaw: primary ? primary.raw_bi_price + " μCR/B" : "-",
        pNorm: primary ? fmtFloat(pNorm.cost, 3) : "-",
        bRaw: backup ? backup.raw_bi_price + " μCR/B" : "-",
        bNorm: backup ? fmtFloat(bNorm.cost, 3) : "-",
      },
      {
        label: "瓶颈与均值负载 (Load)",
        weight: w.load,
        pRaw: primary ? fmtPct(primary.raw_load) : "-",
        pNorm: primary ? fmtFloat(pNorm.load, 3) : "-",
        bRaw: backup ? fmtPct(backup.raw_load) : "-",
        bNorm: backup ? fmtFloat(bNorm.load, 3) : "-",
      },
      {
        label: "丢包与信誉风险 (Risk)",
        weight: w.risk,
        pRaw: primary ? fmtPct(primary.raw_risk) : "-",
        pNorm: primary ? fmtFloat(pNorm.risk, 3) : "-",
        bRaw: backup ? fmtPct(backup.raw_risk) : "-",
        bNorm: backup ? fmtFloat(bNorm.risk, 3) : "-",
      },
    ];

    const trs = dims.map(function (d) {
      const tr = document.createElement("tr");
      tr.appendChild(makeEl("td", "", d.label));
      tr.appendChild(makeEl("td", "mono", fmtFloat(d.weight, 2)));
      tr.appendChild(makeEl("td", "mono", d.pRaw));
      tr.appendChild(makeEl("td", "mono", d.pNorm));
      tr.appendChild(makeEl("td", "mono", d.bRaw));
      tr.appendChild(makeEl("td", "mono", d.bNorm));
      return tr;
    });

    const totalTr = document.createElement("tr");
    const tdLabel = document.createElement("td");
    tdLabel.appendChild(makeEl("strong", "", "综合加权代价 (Score，越低越优)"));
    totalTr.appendChild(tdLabel);
    totalTr.appendChild(makeEl("td", "mono", "1.00"));
    totalTr.appendChild(makeEl("td", "muted", primary ? primary.route_id : "-"));
    totalTr.appendChild(makeEl("td", "mono", primary ? fmtFloat(primary.composite_score, 4) : "-"));
    totalTr.appendChild(makeEl("td", "muted", backup ? backup.route_id : "-"));
    totalTr.appendChild(makeEl("td", "mono", backup ? fmtFloat(backup.composite_score, 4) : "-"));
    trs.push(totalTr);

    tbody.replaceChildren.apply(tbody, trs);
  }

  function renderBackupStrip(backup, backupNote) {
    const strip = document.getElementById("m-backup-strip");
    if (!strip) return;
    if (!backup || !backup.hops || backup.hops.length === 0) {
      strip.className = "notice warn";
      strip.replaceChildren(
        makeEl("strong", "", "节点不交叠备用路径："),
        document.createTextNode(backupNote || "当前筛选条件下无节点不交叠备用路径")
      );
      return;
    }
    strip.className = "notice ok";
    const hopText = backup.hops.map(function (h) {
      return h.relay_id + " (" + h.as + ", " + h.price_per_byte + " μCR/B)";
    }).join(" → ");
    strip.replaceChildren(
      makeEl("strong", "", "节点不交叠备用路径（已就绪）："),
      document.createTextNode(hopText + " · 双向 " + backup.raw_bi_price + " μCR/B · 时延 " + fmtFloat(backup.raw_latency_ms, 1) + " ms · 评分 " + fmtFloat(backup.composite_score, 3))
    );
  }

  function renderRelays(relays, summary) {
    const sig = JSON.stringify(relays);
    if (sig === lastRelaysSig) return;
    lastRelaysSig = sig;

    const s = summary || {};
    setTextIfChanged(
      "m-relays-meta",
      (s.online_relays || 0) + "/" + (s.total_relays || 0) + " 在线 · NORMAL " + (s.normal_count || 0) +
      " / WATCH " + (s.watch_count || 0) + " / RESTRICTED " + (s.restricted_count || 0) + " / SLASHED " + (s.slashed_count || 0)
    );

    syncRelaySelector(relays);

    const tbody = document.getElementById("tbl-m-relays");
    if (!tbody) return;
    if (!relays || relays.length === 0) {
      const tr = document.createElement("tr");
      const td = makeEl("td", "muted", "暂无中继");
      td.colSpan = 9;
      tr.appendChild(td);
      tbody.replaceChildren(tr);
      return;
    }

    const rows = relays.map(function (r) {
      const tr = document.createElement("tr");

      // Node + AS
      const tdName = document.createElement("td");
      tdName.appendChild(makeEl("strong", "", r.relay_id));
      tdName.appendChild(document.createTextNode(" "));
      tdName.appendChild(makeEl("span", "muted", r.as));
      tr.appendChild(tdName);

      // Tier
      const tdTier = document.createElement("td");
      tdTier.appendChild(makePill("info", r.tier));
      tr.appendChild(tdTier);

      // Status + online
      const tdStatus = document.createElement("td");
      const st = STATUS_STYLE[r.status] || ["", r.status || "-"];
      tdStatus.appendChild(makePill(st[0], st[1]));
      if (!r.online) {
        tdStatus.appendChild(document.createTextNode(" "));
        tdStatus.appendChild(makePill("err", "离线"));
      }
      tr.appendChild(tdStatus);

      // Price / Nonce
      const tdPrice = makeEl("td", "mono", r.price_per_byte + " μCR/B (n=" + r.quote_nonce + ")");
      tdPrice.title = "Tier 价格带 [" + r.tier_min_price + ", " + r.tier_max_price + "]";
      tr.appendChild(tdPrice);

      // Load
      tr.appendChild(makeEl("td", "mono", fmtPct(r.load_ratio)));

      // RTT / Jitter / Loss
      tr.appendChild(makeEl("td", "mono",
        fmtFloat(r.rtt_ms, 1) + " / " + fmtFloat(r.jitter_ms, 1) + " ms · " + fmtPct(r.loss_rate)
      ));

      // Reputation score
      tr.appendChild(makeEl("td", "mono", fmtFloat(r.reputation_score, 1)));

      // Route membership
      const tdRole = document.createElement("td");
      let roleCls = "";
      if (String(r.route_membership || "").indexOf("PRIMARY") === 0) roleCls = "ok";
      else if (String(r.route_membership || "").indexOf("BACKUP") === 0) roleCls = "info";
      else if (r.route_membership === "EXCLUDED") roleCls = "err";
      tdRole.appendChild(makePill(roleCls, r.route_membership || "STANDBY"));
      tr.appendChild(tdRole);

      // Quote / evidence short hash
      const tdHash = makeEl("td", "mono muted",
        "Q:" + (r.quote_hash_short || "-") + (r.last_evidence_hash ? (" · E:" + r.last_evidence_hash) : "")
      );
      tr.appendChild(tdHash);

      return tr;
    });
    tbody.replaceChildren.apply(tbody, rows);
  }

  function renderBenchmark(bench) {
    const sig = JSON.stringify(bench);
    if (sig === lastBenchSig) return;
    lastBenchSig = sig;

    const b = bench || {};
    setTextIfChanged(
      "m-bench-meta",
      "第 " + (b.run_count || 0) + " 次运行 · " + (b.relay_count || 0) + " 节点 × " + (b.client_count || 0) +
      " 客户端 · 耗时 " + (b.duration_ms || 0) + " ms"
    );

    const tbody = document.getElementById("tbl-m-benchmark");
    if (!tbody) return;
    const list = b.rows || [];
    if (list.length === 0) {
      const tr = document.createElement("tr");
      const td = makeEl("td", "muted", "暂无基准数据");
      td.colSpan = 9;
      tr.appendChild(td);
      tbody.replaceChildren(tr);
      return;
    }

    const trs = list.map(function (row) {
      const tr = document.createElement("tr");
      tr.appendChild(makeEl("td", "", STRATEGY_LABELS[row.strategy] || row.strategy));
      tr.appendChild(makeEl("td", "mono", fmtFloat(row.avg_latency_ms, 1) + " ms"));
      tr.appendChild(makeEl("td", "mono", fmtFloat(row.avg_bi_price_per_byte, 2) + " μCR/B"));
      tr.appendChild(makeEl("td", "mono", fmtFloat(row.load_gini, 3)));
      tr.appendChild(makeEl("td", "mono", fmtFloat(row.max_to_mean_ratio, 2) + "×"));
      tr.appendChild(makeEl("td", "mono", fmtPct(row.max_node_utilization)));
      tr.appendChild(makeEl("td", "mono", fmtPct(row.avg_risk)));
      tr.appendChild(makeEl("td", "mono", fmtPct(row.budget_satisfaction_rate)));
      const tdHard = document.createElement("td");
      tdHard.appendChild(makePill(row.hard_constraints_passed ? "ok" : "err", row.hard_constraints_passed ? "通过" : "失败"));
      tr.appendChild(tdHard);
      return tr;
    });
    tbody.replaceChildren.apply(tbody, trs);
  }

  function renderEventLog(logEntries) {
    const sig = JSON.stringify(logEntries);
    if (sig === lastEventsSig) return;
    lastEventsSig = sig;

    const list = logEntries || [];
    setTextIfChanged("m-log-summary", "故障切换、防抖抑制与治理审计日志（" + list.length + " 条）");

    const tbody = document.getElementById("tbl-m-events");
    if (!tbody) return;
    if (list.length === 0) {
      const tr = document.createElement("tr");
      const td = makeEl("td", "muted", "暂无记录");
      td.colSpan = 5;
      tr.appendChild(td);
      tbody.replaceChildren(tr);
      return;
    }

    const trs = list.slice().reverse().map(function (ev) {
      const tr = document.createElement("tr");
      tr.appendChild(makeEl("td", "mono", "#" + ev.seq));
      tr.appendChild(makeEl("td", "mono muted", fmtClock(ev.sim_time)));
      const tdKind = document.createElement("td");
      const st = LOG_KIND_STYLE[ev.kind] || ["", ev.kind || "-"];
      tdKind.appendChild(makePill(st[0], st[1]));
      tr.appendChild(tdKind);
      tr.appendChild(makeEl("td", "mono", ev.relay_id || ev.circuit_id || "-"));
      tr.appendChild(makeEl("td", "", ev.summary || "-"));
      return tr;
    });
    tbody.replaceChildren.apply(tbody, trs);
  }

  function render(snap) {
    if (!snap) return;
    currentSnap = snap;

    const routing = snap.routing || {};
    const summary = snap.summary || {};
    const failover = snap.failover || {};
    const budget = snap.budget_estimate || {};

    setTextIfChanged("m-topo-badge", (summary.total_relays || 8) + " 节点 / " + (summary.as_count || 6) + " AS 沙箱");
    setTextIfChanged("m-simtime-badge", fmtClock(snap.sim_time));
    setTextIfChanged("m-updated", "快照 v" + (snap.version || 0) + " · " + U.fmtTime(snap.updated_at));
    setTextIfChanged("m-strategy-pill", STRATEGY_LABELS[routing.strategy] || routing.strategy || "-");

    // Sync strategy inputs unless user is actively editing them.
    const selStrategy = document.getElementById("sel-strategy");
    if (selStrategy && document.activeElement !== selStrategy && routing.strategy) {
      selStrategy.value = routing.strategy;
    }
    const selTier = document.getElementById("sel-tier");
    if (selTier && document.activeElement !== selTier && routing.required_tier) {
      selTier.value = routing.required_tier;
    }
    const inpMaxPrice = document.getElementById("inp-max-price");
    if (inpMaxPrice && document.activeElement !== inpMaxPrice) {
      inpMaxPrice.value = String(routing.max_path_price_per_byte || 0);
    }
    const chkExit = document.getElementById("chk-pay-exit");
    if (chkExit && document.activeElement !== chkExit) {
      chkExit.checked = !!routing.pay_exit_forward;
    }

    // KPIs
    setTextIfChanged(
      "m-kpi-circuit",
      (snap.active_circuit_id || "-") + (snap.primary_route ? (" · " + fmtFloat(snap.primary_route.composite_score, 3)) : "")
    );
    setTextIfChanged("m-kpi-score-sub", "Epoch " + (snap.epoch || 1) + " · " + (routing.required_tier || "basic"));

    if (budget && budget.path_price_per_byte) {
      setTextIfChanged("m-kpi-cost", budget.path_price_per_byte + " μCR/B · " + U.fmtCredits(budget.estimated_fee_credits));
      setTextIfChanged(
        "m-kpi-cost-sub",
        "正向 " + budget.forward_price_per_byte + " + 反向 " + budget.reverse_price_per_byte +
        " · 预计退款 " + U.fmtCredits(budget.estimated_refund_credits)
      );
      setTextIfChanged("m-kpi-vouchers", budget.required_vouchers + " 券 · " + U.fmtBytes(budget.round_bytes) + "/轮");
      setTextIfChanged(
        "m-kpi-vouchers-sub",
        "首轮 " + budget.initial_vouchers + " 券 · 锁仓峰值 " + U.fmtCredits(budget.required_voucher_credits)
      );
    } else {
      setTextIfChanged("m-kpi-cost", "-");
      setTextIfChanged("m-kpi-cost-sub", budget.error_message || "等待路径估算");
      setTextIfChanged("m-kpi-vouchers", "-");
      setTextIfChanged("m-kpi-vouchers-sub", "-");
    }

    setTextIfChanged(
      "m-kpi-failover",
      (failover.total_failovers || 0) + " 切换 · " + (failover.suppressed_count || 0) + " 抑制 · " + (failover.retired_circuits_preserved || 0) + " 退役"
    );
    setTextIfChanged(
      "m-kpi-failover-sub",
      "硬故障阈值 " + (failover.policy_hard_fail_threshold || 3) + " · 滞后 " +
      fmtPct(failover.policy_min_improvement_ratio || 0.15) + " · 证据包 " + (failover.evidence_packs_verified || 0)
    );

    renderPrimaryChain(snap.primary_route);
    renderBreakdown(routing, snap.primary_route, snap.backup_route);
    renderBackupStrip(snap.backup_route, snap.backup_note);
    renderRelays(snap.relays || [], summary);
    renderBenchmark(snap.benchmark);
    renderEventLog(snap.event_log || []);
  }

  const scheduler = U.createRefreshScheduler({
    fetchFn: async function () {
      const data = await U.apiGet("/api/market/state");
      render(data);
    },
    minIntervalMs: 1200,
    onError: function (e) {
      showErrorBanner("刷新状态失败：" + e.message);
    },
  });

  async function runAction(btnId, fn) {
    if (busy) return;
    busy = true;
    const btn = document.getElementById(btnId);
    if (btn) btn.disabled = true;
    showErrorBanner("");
    try {
      await fn();
    } catch (e) {
      showErrorBanner(e.message || String(e));
      U.showToast(e.message || String(e), "err");
    } finally {
      busy = false;
      if (btn) btn.disabled = false;
    }
  }

  function bindControls() {
    const refreshBtn = document.getElementById("btn-m-refresh");
    if (refreshBtn) refreshBtn.onclick = function () { scheduler.requestNow(); };

    const relaySel = document.getElementById("sel-relay");
    if (relaySel) relaySel.onchange = syncQuoteInputsForSelectedRelay;

    const modeSel = document.getElementById("sel-quote-mode");
    if (modeSel) modeSel.onchange = syncQuoteInputsForSelectedRelay;

    const strategyBtn = document.getElementById("btn-apply-strategy");
    if (strategyBtn) {
      strategyBtn.onclick = function () {
        runAction("btn-apply-strategy", async function () {
          const payload = {
            strategy: document.getElementById("sel-strategy").value,
            required_tier: document.getElementById("sel-tier").value,
            max_path_price_per_byte: Math.max(0, parseInt(document.getElementById("inp-max-price").value || "0", 10) || 0),
            pay_exit_forward: !!document.getElementById("chk-pay-exit").checked,
          };
          const res = await U.apiPost("/api/market/strategy", payload);
          if (res && res.snapshot) render(res.snapshot);
          U.showToast("已切换策略为 " + payload.strategy, "ok");
        });
      };
    }

    const quoteBtn = document.getElementById("btn-update-quote");
    if (quoteBtn) {
      quoteBtn.onclick = function () {
        runAction("btn-update-quote", async function () {
          const relayID = document.getElementById("sel-relay").value;
          const mode = document.getElementById("sel-quote-mode").value;
          const payload = { relay_id: relayID, mode: mode };
          if (mode === "manual") {
            payload.price_per_byte = parseInt(document.getElementById("inp-quote-price").value || "0", 10) || 0;
          } else {
            const loadVal = parseFloat(document.getElementById("inp-quote-load").value || "0.5");
            payload.load_ratio = Math.max(0, Math.min(1, isFinite(loadVal) ? loadVal : 0.5));
          }
          const res = await U.apiPost("/api/market/quote", payload);
          if (res && res.snapshot) render(res.snapshot);
          U.showToast(relayID + " 报价已更新：" + res.old_price + " → " + res.new_price + " μCR/B (nonce=" + res.quote_nonce + ")", "ok");
        });
      };
    }

    const faultActions = [
      ["btn-fault-jitter", "jitter", "瞬时抖动"],
      ["btn-fault-loss", "high_loss", "持续高丢包"],
      ["btn-fault-outage", "outage", "节点宕机"],
      ["btn-fault-recover", "recover", "恢复正常"],
    ];
    faultActions.forEach(function (entry) {
      const btn = document.getElementById(entry[0]);
      if (!btn) return;
      btn.onclick = function () {
        runAction(entry[0], async function () {
          const relayID = document.getElementById("sel-relay").value;
          const res = await U.apiPost("/api/market/simulate-fault", {
            relay_id: relayID,
            action: entry[1],
          });
          if (res && res.snapshot) render(res.snapshot);
          U.showToast(res.detail || (relayID + " · " + entry[2] + " 已执行"), res.failover_triggered ? "warn" : "ok");
        });
      };
    });

    const benchBtn = document.getElementById("btn-run-benchmark");
    if (benchBtn) {
      benchBtn.onclick = function () {
        runAction("btn-run-benchmark", async function () {
          const res = await U.apiPost("/api/market/benchmark", {});
          if (res && res.snapshot) render(res.snapshot);
          U.showToast("6 策略基准测试已完成（" + ((res.benchmark && res.benchmark.duration_ms) || 0) + " ms）", "ok");
        });
      };
    }
  }

  function start() {
    bindControls();
    syncQuoteInputsForSelectedRelay();
    U.initSession("/api/market/session", "market", function () {
      scheduler.requestNow();
      U.connectSSE("/api/market/events", function () {
        scheduler.recordSSE();
        scheduler.request();
      }, function (state, isReconnect) {
        const el = document.getElementById("m-sse-pill");
        if (el) {
          el.className = "pill " + (state === "CONNECTED" ? "ok" : "warn");
          el.textContent = state === "CONNECTED" ? "在线" : "重连中";
        }
        if (state === "CONNECTED" && isReconnect) scheduler.request();
      });
    });
  }

  document.addEventListener("DOMContentLoaded", start);
})();
