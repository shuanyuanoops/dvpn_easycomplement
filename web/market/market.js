(function () {
  "use strict";
  const U = window.DVPN;

  let currentSnap = null;
  let lastRoutingSig = "";
  let lastRelaysSig = "";
  let lastBenchSig = "";
  let lastEventsSig = "";
  let busy = false;
  let clockOffsetSec = 0;

  const STRATEGY_LABELS = {
    balanced: "综合均衡",
    low_latency: "最低时延",
    low_cost: "最低成本",
    load_balanced: "负载均衡",
    high_stability: "最高稳定",
    random: "随机基线",
  };

  const STRATEGY_DESCS = {
    balanced: "综合权衡时延、单价、节点负载与信誉分，兼顾体验与开销。",
    low_latency: "优先挑选往返时延最低的三跳组合，适合实时交互场景。",
    low_cost: "优先压低每字节带宽单价，在健康与跨自治域约束下最省钱。",
    load_balanced: "优先把流量导向负载较低的空闲节点，避免热点拥堵。",
    high_stability: "优先选择低丢包、高信誉的稳健节点，减少链路波动。",
    random: "对照组：不做多目标打分，仅在合规节点中随机抽取三跳。",
  };

  const TIER_LABELS = {
    basic: "基础",
    standard: "标准",
    high_assurance: "高保障",
  };

  const STATUS_STYLE = {
    NORMAL: ["ok", "正常"],
    WATCH: ["warn", "观察"],
    RESTRICTED: ["err", "已限流"],
    OFFLINE: ["err", "离线"],
  };

  const LOG_KIND_STYLE = {
    strategy: ["info", "策略切换"],
    quote: ["info", "报价更新"],
    hysteresis_suppressed: ["warn", "防抖拦截"],
    reputation: ["warn", "信誉治理"],
    failover: ["err", "故障切路"],
    recover: ["ok", "节点恢复"],
    benchmark: ["ok", "策略测算"],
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

  function fmtPct(v, digits) {
    const n = Number(v);
    if (!isFinite(n)) return "-";
    return (n * 100).toFixed(digits === undefined ? 1 : digits) + "%";
  }

  function pad2(n) {
    return n < 10 ? "0" + n : String(n);
  }

  function fmtLocalHMS(dateObj) {
    if (!dateObj || isNaN(dateObj.getTime())) return "--:--:--";
    return pad2(dateObj.getHours()) + ":" + pad2(dateObj.getMinutes()) + ":" + pad2(dateObj.getSeconds());
  }

  function fmtLocalClock(iso) {
    if (!iso) return "-";
    const d = new Date(iso);
    if (isNaN(d.getTime())) return String(iso);
    return fmtLocalHMS(d);
  }

  function fmtOffsetSuffix(sec) {
    const s = Math.round(Number(sec) || 0);
    if (s <= 0) return "";
    if (s < 60) return " (+" + s + "s)";
    const m = Math.floor(s / 60);
    const rem = s % 60;
    return rem > 0 ? " (+" + m + "m" + rem + "s)" : " (+" + m + "m)";
  }

  function tickLiveClock() {
    const now = new Date(Date.now() + clockOffsetSec * 1000);
    setTextIfChanged("m-clock-text", fmtLocalHMS(now) + fmtOffsetSuffix(clockOffsetSec));
  }

  function formatMembership(raw) {
    const s = String(raw || "STANDBY");
    if (s === "EXCLUDED") return ["err", "已剔除"];
    if (s === "STANDBY") return ["", "待命"];
    if (s.indexOf("PRIMARY") === 0) {
      if (s.indexOf("ENTRY") >= 0) return ["ok", "主路 · 入口"];
      if (s.indexOf("MIDDLE") >= 0) return ["ok", "主路 · 中继"];
      if (s.indexOf("EXIT") >= 0) return ["ok", "主路 · 出口"];
      return ["ok", "主路"];
    }
    if (s.indexOf("BACKUP") === 0) {
      if (s.indexOf("ENTRY") >= 0) return ["info", "备路 · 入口"];
      if (s.indexOf("MIDDLE") >= 0) return ["info", "备路 · 中继"];
      if (s.indexOf("EXIT") >= 0) return ["info", "备路 · 出口"];
      return ["info", "备路"];
    }
    return ["", s];
  }

  function updateStrategyHint(strategyKey) {
    setTextIfChanged(
      "m-strategy-desc",
      STRATEGY_DESCS[strategyKey] || STRATEGY_DESCS.balanced
    );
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
      const tierText = TIER_LABELS[r.tier] || r.tier;
      opt.textContent = r.relay_id + " · " + r.as + " · " + tierText + " (" + r.price_per_byte + " μCR/B)";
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
    if (target) {
      const minP = target.tier_min_price || 1;
      const maxP = target.tier_max_price || 12;
      setTextIfChanged("m-tier-band-hint", "μCR/B（区间 " + minP + "–" + maxP + "）");
      if (priceInp) {
        priceInp.min = String(minP);
        priceInp.max = String(maxP);
        if (document.activeElement !== priceInp) {
          priceInp.value = String(target.price_per_byte || minP);
        }
      }
      if (loadInp && document.activeElement !== loadInp) {
        loadInp.value = String(Math.round((Number(target.load_ratio) || 0) * 100));
      }
    }
  }

  function makeHopStat(k, v) {
    const cell = makeEl("div", "m-hop-stat");
    cell.appendChild(makeEl("span", "m-hop-stat-k", k));
    cell.appendChild(makeEl("span", "m-hop-stat-v", v));
    return cell;
  }

  function renderPrimaryChain(primary) {
    const chain = document.getElementById("m-primary-chain");
    if (!chain) return;
    if (!primary || !primary.hops || primary.hops.length === 0) {
      chain.replaceChildren(makeEl("div", "m-hop-empty", "当前策略、档位或预算约束下暂无可用三跳主路径，请放宽条件或恢复异常节点。"));
      return;
    }
    const nodes = [];
    const roleClass = { ENTRY: "hop-entry", MIDDLE: "hop-middle", EXIT: "hop-exit" };
    for (let i = 0; i < primary.hops.length; i++) {
      const h = primary.hops[i];
      if (i > 0) {
        nodes.push(makeEl("div", "m-hop-arrow", "→"));
      }
      const card = makeEl("div", "m-hop-card " + (roleClass[h.role] || ""));

      const top = makeEl("div", "m-hop-top");
      top.appendChild(makeEl("span", "m-hop-role", U.roleLabel(h.role) + " · " + h.as + " · " + (TIER_LABELS[h.tier] || h.tier)));
      top.appendChild(makeEl("span", "m-hop-price", h.price_per_byte + " μCR/B"));
      card.appendChild(top);

      card.appendChild(makeEl("div", "m-hop-name", h.relay_id));

      const stats = makeEl("div", "m-hop-stats");
      stats.appendChild(makeHopStat("时延", fmtFloat(h.rtt_ms, 0) + " ms"));
      stats.appendChild(makeHopStat("负载", fmtPct(h.load_ratio, 0)));
      stats.appendChild(makeHopStat("信誉", fmtFloat(h.reputation_score, 1)));
      card.appendChild(stats);

      nodes.push(card);
    }
    chain.replaceChildren.apply(chain, nodes);
  }

  function renderBreakdown(routing, primary, backup) {
    const pScore = primary ? fmtFloat(primary.composite_score, 3) : "-";
    const bScore = backup ? fmtFloat(backup.composite_score, 3) : "-";
    setTextIfChanged(
      "m-breakdown-summary",
      "四因子评分明细（主路代价 " + pScore + " · 备路代价 " + bScore + "，越低越优）"
    );

    const tbody = document.getElementById("tbl-m-breakdown");
    if (!tbody) return;
    const w = (routing && routing.weights) || {};
    const pNorm = (primary && primary.normalized) || {};
    const bNorm = (backup && backup.normalized) || {};

    const dims = [
      {
        label: "时延与抖动",
        weight: w.latency,
        pRaw: primary ? fmtFloat(primary.raw_latency_ms, 1) + " ms" : "-",
        pNorm: primary ? fmtFloat(pNorm.latency, 3) : "-",
        bRaw: backup ? fmtFloat(backup.raw_latency_ms, 1) + " ms" : "-",
        bNorm: backup ? fmtFloat(bNorm.latency, 3) : "-",
      },
      {
        label: "路径单价",
        weight: w.cost,
        pRaw: primary ? primary.raw_bi_price + " μCR/B" : "-",
        pNorm: primary ? fmtFloat(pNorm.cost, 3) : "-",
        bRaw: backup ? backup.raw_bi_price + " μCR/B" : "-",
        bNorm: backup ? fmtFloat(bNorm.cost, 3) : "-",
      },
      {
        label: "节点负载",
        weight: w.load,
        pRaw: primary ? fmtPct(primary.raw_load) : "-",
        pNorm: primary ? fmtFloat(pNorm.load, 3) : "-",
        bRaw: backup ? fmtPct(backup.raw_load) : "-",
        bNorm: backup ? fmtFloat(bNorm.load, 3) : "-",
      },
      {
        label: "丢包与信誉风险",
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
      tr.appendChild(makeEl("td", "m-num", fmtPct(d.weight, 0)));
      tr.appendChild(makeEl("td", "m-num", d.pRaw));
      tr.appendChild(makeEl("td", "m-num", d.pNorm));
      tr.appendChild(makeEl("td", "m-num", d.bRaw));
      tr.appendChild(makeEl("td", "m-num", d.bNorm));
      return tr;
    });

    const totalTr = document.createElement("tr");
    const tdLabel = document.createElement("td");
    tdLabel.appendChild(makeEl("strong", "", "加权总代价"));
    totalTr.appendChild(tdLabel);
    totalTr.appendChild(makeEl("td", "m-num", "100%"));
    totalTr.appendChild(makeEl("td", "m-num muted", primary ? primary.route_id : "-"));
    totalTr.appendChild(makeEl("td", "m-num", primary ? fmtFloat(primary.composite_score, 3) : "-"));
    totalTr.appendChild(makeEl("td", "m-num muted", backup ? backup.route_id : "-"));
    totalTr.appendChild(makeEl("td", "m-num", backup ? fmtFloat(backup.composite_score, 3) : "-"));
    trs.push(totalTr);

    tbody.replaceChildren.apply(tbody, trs);
  }

  function renderBackupStrip(backup, backupNote) {
    const strip = document.getElementById("m-backup-strip");
    if (!strip) return;
    if (!backup || !backup.hops || backup.hops.length === 0) {
      strip.className = "m-backup-bar warn";
      const left = makeEl("span");
      left.appendChild(makeEl("strong", "", "备用路径："));
      left.appendChild(document.createTextNode(backupNote || "当前条件下暂无不交叠备用路径"));
      strip.replaceChildren(left);
      return;
    }
    strip.className = "m-backup-bar ok";
    const hopText = backup.hops.map(function (h) {
      return h.relay_id + " (" + h.as + ")";
    }).join(" → ");
    const left = makeEl("span");
    left.appendChild(makeEl("strong", "", "热备路径（节点互不重叠）："));
    left.appendChild(makeEl("span", "m-backup-hops", hopText));
    const right = makeEl(
      "span",
      "m-backup-meta",
      backup.raw_bi_price + " μCR/B · " + fmtFloat(backup.raw_latency_ms, 0) + " ms · 代价 " + fmtFloat(backup.composite_score, 3)
    );
    strip.replaceChildren(left, right);
  }

  function renderRelays(relays, summary) {
    const sig = JSON.stringify(relays);
    if (sig === lastRelaysSig) return;
    lastRelaysSig = sig;

    const s = summary || {};
    setTextIfChanged(
      "m-relays-meta",
      "在线 " + (s.online_relays || 0) + "/" + (s.total_relays || 0) +
      " · 正常 " + (s.normal_count || 0) +
      " · 观察 " + (s.watch_count || 0) +
      " · 限流 " + (s.restricted_count || 0)
    );

    syncRelaySelector(relays);

    const tbody = document.getElementById("tbl-m-relays");
    if (!tbody) return;
    if (!relays || relays.length === 0) {
      const tr = document.createElement("tr");
      const td = makeEl("td", "muted", "暂无中继节点");
      td.colSpan = 8;
      tr.appendChild(td);
      tbody.replaceChildren(tr);
      return;
    }

    const rows = relays.map(function (r) {
      const tr = document.createElement("tr");

      // Node + AS
      const tdName = document.createElement("td");
      const wrap = makeEl("span", "m-node-cell");
      wrap.appendChild(makeEl("strong", "", r.relay_id));
      wrap.appendChild(makeEl("span", "m-as-tag", r.as));
      tdName.appendChild(wrap);
      tr.appendChild(tdName);

      // Tier
      const tdTier = document.createElement("td");
      tdTier.appendChild(makePill("info", TIER_LABELS[r.tier] || r.tier));
      tr.appendChild(tdTier);

      // Status
      const tdStatus = document.createElement("td");
      const st = STATUS_STYLE[r.status] || ["", r.status || "-"];
      if (!r.online) {
        const offlineLabel = r.status === "RESTRICTED" ? "限流 · 离线" : "离线";
        const pill = makePill("err", offlineLabel);
        pill.title = "节点当前离线（原治理状态：" + st[1] + "）";
        tdStatus.appendChild(pill);
      } else {
        tdStatus.appendChild(makePill(st[0], st[1]));
      }
      tr.appendChild(tdStatus);

      // Price + nonce
      const tdPrice = makeEl("td", "m-num");
      tdPrice.appendChild(document.createTextNode(r.price_per_byte + " μCR/B"));
      tdPrice.appendChild(makeEl("span", "m-nonce", "v" + r.quote_nonce));
      tdPrice.title = "档位价格带 [" + r.tier_min_price + ", " + r.tier_max_price + "] μCR/B · 报价摘要 " + (r.quote_hash_short || "-");
      tr.appendChild(tdPrice);

      // Load
      tr.appendChild(makeEl("td", "m-num", fmtPct(r.load_ratio, 0)));

      // Latency / Loss
      const tdNet = makeEl("td", "m-num", fmtFloat(r.rtt_ms, 0) + " ms · " + fmtPct(r.loss_rate, 1));
      tdNet.title = "RTT " + fmtFloat(r.rtt_ms, 1) + " ms · 抖动 " + fmtFloat(r.jitter_ms, 1) + " ms · 丢包 " + fmtPct(r.loss_rate, 2);
      tr.appendChild(tdNet);

      // Reputation score
      const repVal = Number(r.reputation_score) || 0;
      const repCls = repVal >= 85 ? "m-num m-score-hi" : (repVal >= 65 ? "m-num m-score-mid" : "m-num m-score-lo");
      const tdRep = makeEl("td", repCls, fmtFloat(repVal, 1));
      if (r.last_evidence_hash) {
        tdRep.title = "最近脱敏证据摘要：" + r.last_evidence_hash;
      }
      tr.appendChild(tdRep);

      // Route role
      const tdRole = document.createElement("td");
      const m = formatMembership(r.route_membership);
      tdRole.appendChild(makePill(m[0], m[1]));
      tr.appendChild(tdRole);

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
      (b.relay_count || 0) + " 节点 × " + (b.client_count || 0) + " 客户端 · 第 " + (b.run_count || 0) + " 轮 (" + (b.duration_ms || 0) + " ms)"
    );

    const tbody = document.getElementById("tbl-m-benchmark");
    if (!tbody) return;
    const list = b.rows || [];
    if (list.length === 0) {
      const tr = document.createElement("tr");
      const td = makeEl("td", "muted", "暂无测算数据");
      td.colSpan = 7;
      tr.appendChild(td);
      tbody.replaceChildren(tr);
      return;
    }

    const trs = list.map(function (row) {
      const tr = document.createElement("tr");
      tr.appendChild(makeEl("td", "", STRATEGY_LABELS[row.strategy] || row.strategy));
      tr.appendChild(makeEl("td", "m-num", fmtFloat(row.avg_latency_ms, 1) + " ms"));
      tr.appendChild(makeEl("td", "m-num", fmtFloat(row.avg_bi_price_per_byte, 2) + " μCR/B"));
      tr.appendChild(makeEl("td", "m-num", fmtFloat(row.load_gini, 3)));
      tr.appendChild(makeEl("td", "m-num", fmtPct(row.max_node_utilization, 0)));
      tr.appendChild(makeEl("td", "m-num", fmtPct(row.budget_satisfaction_rate, 0)));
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
    setTextIfChanged("m-log-summary", "演练与治理日志（" + list.length + " 条）");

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
      tr.appendChild(makeEl("td", "mono muted", "#" + ev.seq));
      tr.appendChild(makeEl("td", "mono muted", fmtLocalClock(ev.sim_time)));
      const tdKind = document.createElement("td");
      const st = LOG_KIND_STYLE[ev.kind] || ["", ev.kind || "-"];
      tdKind.appendChild(makePill(st[0], st[1]));
      tr.appendChild(tdKind);
      tr.appendChild(makeEl("td", "mono", ev.relay_id || ev.circuit_id || "-"));
      tr.appendChild(makeEl("td", "m-wrap", ev.summary || "-"));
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

    clockOffsetSec = Number(snap.clock_offset_sec) || 0;
    tickLiveClock();

    setTextIfChanged("m-topo-badge", (summary.total_relays || 8) + " 节点 · " + (summary.as_count || 6) + " 自治域");
    const updEl = document.getElementById("m-updated");
    if (updEl) {
      const updText = "v" + (snap.version || 0) + " · 最近变更 " + fmtLocalClock(snap.updated_at);
      if (updEl.textContent !== updText) updEl.textContent = updText;
    }
    setTextIfChanged("m-strategy-pill", STRATEGY_LABELS[routing.strategy] || routing.strategy || "-");
    // Sync routing inputs ONLY when server routing config actually changes so
    // background polls never overwrite unapplied user edits before clicking "应用策略".
    const routingSig = JSON.stringify([
      routing.strategy || "",
      routing.required_tier || "",
      routing.max_path_price_per_byte || 0,
      !!routing.pay_exit_forward,
    ]);
    if (routingSig !== lastRoutingSig) {
      lastRoutingSig = routingSig;
      updateStrategyHint(routing.strategy);
      const selStrategy = document.getElementById("sel-strategy");
      if (selStrategy && routing.strategy) selStrategy.value = routing.strategy;
      const selTier = document.getElementById("sel-tier");
      if (selTier && routing.required_tier) selTier.value = routing.required_tier;
      const inpMaxPrice = document.getElementById("inp-max-price");
      if (inpMaxPrice && document.activeElement !== inpMaxPrice) {
        inpMaxPrice.value = String(routing.max_path_price_per_byte || 0);
      }
      const chkExit = document.getElementById("chk-pay-exit");
      if (chkExit) chkExit.checked = !!routing.pay_exit_forward;
    }

    // 4 Clean KPI Cards (single bold value + single concise subtitle)
    setTextIfChanged("m-kpi-circuit", snap.active_circuit_id || "未建链");
    if (snap.primary_route) {
      setTextIfChanged(
        "m-kpi-score-sub",
        "综合代价 " + fmtFloat(snap.primary_route.composite_score, 3) + " · " + (TIER_LABELS[routing.required_tier] || "不限") + "档"
      );
    } else {
      setTextIfChanged("m-kpi-score-sub", "当前无可用三跳路径");
    }

    if (budget && budget.path_price_per_byte) {
      setTextIfChanged("m-kpi-cost", budget.path_price_per_byte + " μCR/B");
      setTextIfChanged(
        "m-kpi-cost-sub",
        "预估 " + U.fmtCredits(budget.estimated_fee_credits) + " · 退还 " + U.fmtCredits(budget.estimated_refund_credits)
      );
      setTextIfChanged("m-kpi-vouchers", budget.required_vouchers + " 张盲券");
      setTextIfChanged(
        "m-kpi-vouchers-sub",
        "首轮 " + budget.initial_vouchers + " 张 · " + U.fmtBytes(budget.round_bytes) + "/轮"
      );
    } else {
      setTextIfChanged("m-kpi-cost", "-");
      setTextIfChanged("m-kpi-cost-sub", budget.error_message || "等待路径估算");
      setTextIfChanged("m-kpi-vouchers", "-");
      setTextIfChanged("m-kpi-vouchers-sub", "-");
    }

    setTextIfChanged("m-kpi-failover", (failover.total_failovers || 0) + " 次切路");
    setTextIfChanged(
      "m-kpi-failover-sub",
      "防抖拦截 " + (failover.suppressed_count || 0) + " 次 · 退役保留 " + (failover.retired_circuits_preserved || 0) + " 条"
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

    const stratSel = document.getElementById("sel-strategy");
    if (stratSel) stratSel.onchange = function () { updateStrategyHint(stratSel.value); };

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
          U.showToast("已应用策略：" + (STRATEGY_LABELS[payload.strategy] || payload.strategy), "ok");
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
            const pctVal = parseFloat(document.getElementById("inp-quote-load").value || "50");
            const clampedPct = Math.max(0, Math.min(100, isFinite(pctVal) ? pctVal : 50));
            payload.load_ratio = clampedPct / 100;
          }
          const res = await U.apiPost("/api/market/quote", payload);
          if (res && res.snapshot) render(res.snapshot);
          U.showToast(relayID + " 报价已更新：" + res.old_price + " → " + res.new_price + " μCR/B", "ok");
        });
      };
    }

    const faultActions = [
      ["btn-fault-jitter", "jitter", "瞬时抖动"],
      ["btn-fault-loss", "high_loss", "持续高丢包"],
      ["btn-fault-outage", "outage", "节点断线"],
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
          U.showToast(relayID + " · " + entry[2] + (res.failover_triggered ? "（已切换至备路）" : "已执行"), res.failover_triggered ? "warn" : "ok");
        });
      };
    });

    const benchBtn = document.getElementById("btn-run-benchmark");
    if (benchBtn) {
      benchBtn.onclick = function () {
        runAction("btn-run-benchmark", async function () {
          const res = await U.apiPost("/api/market/benchmark", {});
          if (res && res.snapshot) render(res.snapshot);
          U.showToast("6 策略横向测算完成（" + ((res.benchmark && res.benchmark.duration_ms) || 0) + " ms）", "ok");
        });
      };
    }
  }

  function start() {
    bindControls();
    syncQuoteInputsForSelectedRelay();
    tickLiveClock();
    setInterval(tickLiveClock, 1000);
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
