(function () {
  "use strict";
  const U = window.DVPN;
  let lastStatus = null;
  let lastProcsSig = "";
  let lastKeysetsSig = "";
  let lastRunsSig = "";
  let lastAccountsSig = "";
  let lastLoadedReportKey = "";
  const errState = { lastText: "", dismissedText: "" };

  const statusScheduler = U.createRefreshScheduler({
    fetchFn: async function () {
      const st = await U.apiGet("/api/lab/status");
      renderStatus(st);
      if (st.run_id && st.has_report) {
        const rKey = st.run_id + ":" + String(st.report_passed);
        if (rKey !== lastLoadedReportKey) {
          try {
            const rep = await U.apiGet("/api/lab/runs/" + encodeURIComponent(st.run_id) + "/report");
            renderReport(rep);
            lastLoadedReportKey = rKey;
          } catch (_) {}
        }
      }
    },
    minIntervalMs: 1200,
    onError: function (e) {
      U.showToast("刷新失败：" + e.message, "err");
    },
  });

  function setTextIfChanged(id, txt) {
    const el = document.getElementById(id);
    if (el && el.textContent !== txt) el.textContent = txt;
  }

  let busy = false;
  function setBusy(value) {
    busy = value;
    const st = lastStatus || {};
    const running = st.state === "RUNNING";
    const active = running || st.state === "CREATED";
    const admin = running && st.escrow_reachable === "VERIFIED";
    const fixed = busy || active || ["STARTING", "STOPPING"].includes(st.state);
    for (const id of ["sel-profile", "sel-padding", "sel-transfer", "sel-grant-ttl"]) {
      document.getElementById(id).disabled = fixed;
    }
    const prediction = document.getElementById("sel-transfer").value === "stream";
    const isDemoMode = document.getElementById("sel-transfer").value === "demo";
    document.getElementById("sel-billing-tier").disabled = fixed || !isDemoMode;
    document.getElementById("sel-auto-settle").disabled = fixed || !isDemoMode;
    const exitFwdEl = document.getElementById("use-exit-fwd");
    if (exitFwdEl) exitFwdEl.disabled = fixed || !isDemoMode;
    document.getElementById("sel-reverse-cap").disabled = fixed || !prediction;
    document.getElementById("use-buffer").disabled = fixed || !prediction;
    document.getElementById("btn-stop").disabled = busy || !active;
    document.getElementById("btn-run-scenario").disabled = busy || !st.scenario_ready;
    document.getElementById("btn-create-start").disabled = busy || active || ["STARTING", "STOPPING"].includes(st.state);
    document.getElementById("btn-issue-credit").disabled = busy || !admin;
    document.getElementById("btn-toggle-pause").disabled = busy || !admin;
  }

  function ledgerFriendlyLabel(mode) {
    if (mode === "evm-anvil-31337") return "本地链 31337";
    if (mode === "local-go-json") return "轻量账本";
    if (mode === "onion-local") return "本地收据";
    return "未启用";
  }

  function updateConservationBar(c) {
    const total = Number(c.total_deposited || 0);
    const pct = (v) => total > 0 ? Math.max(0, Math.min(100, (Number(v || 0) / total) * 100)).toFixed(2) + "%" : "0%";
    document.getElementById("seg-stake").style.width = pct(c.staked);
    document.getElementById("seg-acct").style.width = pct(c.accounts_total);
    document.getElementById("seg-res").style.width = pct(c.issuer_reserve);
    document.getElementById("seg-lock").style.width = pct(c.grant_locked_total);
    document.getElementById("seg-relay").style.width = pct(c.relay_balance_total);
  }

  function renderPool(st) {
    const evm = !!st.evm?.enabled;
    const p = st.pool || {};
    const stale = st.state !== "RUNNING" || p.error || !p.observed || Date.now() - Date.parse(p.observed) > 12000;
    const proposal = document.getElementById("gov-action");
    if (stale || proposal.dataset.generation !== st.run_id + "/" + p.nonce) proposal.hidden = true;
    document.getElementById("legacy-keys").hidden = evm;
    setTextIfChanged("btn-issue-credit", evm ? "生成发放提案" : "发放积分");
    setTextIfChanged("gov-note", evm ? "管理需 2/3 联签。网页只生成命令，管理人各自核对合约、轮次和参数后签名。" : "");
    const panel = document.getElementById("sec-pool");
    panel.hidden = st.profile !== "scheme-a-evm-local";
    if (!evm) return;
    if (stale) {
      document.getElementById("btn-issue-credit").disabled = true;
      document.getElementById("btn-toggle-pause").disabled = true;
    }
    if (panel.hidden) return;
    const rows = p.rows || [];
    const count = rows.filter(r => r.eligible).length;
    setTextIfChanged("pool-health", stale ? p.error || "等待在线核验 · 旧数据仅供参考" :
      (p.paused ? "已暂停新授权" : count + "/" + rows.length + " 可选") + " · 目录 #" + p.epoch + " · 验证服务 " + p.reviewers + "/3 可达 · " + U.fmtTime(p.observed));
    const html = rows.map(r => {
      const release = r.exiting && r.stake ? '<div class="muted">解锁需晚于 ' + U.esc(new Date(r.release * 1000).toLocaleString()) + '</div>' : "";
      const name = !r.external || r.eligible || r.exiting ? '<a href="/relay/' + encodeURIComponent(r.id) + '" target="_blank" rel="noopener">' + U.esc(r.id) + '</a>' : U.esc(r.id);
      return '<tr><td>' + name + (r.external ? ' <span class="pill info">独立</span>' : "") +
        '</td><td class="mono">' + U.esc(r.owner) + '</td><td>' + U.fmtNum(r.stake) +
        '</td><td><span class="pill ' + (stale ? "" : r.eligible && !p.paused ? "ok" : "warn") + '">' +
        U.esc(stale ? "待核验" : p.paused && r.eligible ? "暂停接入" : r.state) + '</span>' + release + '</td><td>' + U.fmtNum(r.balance) + '</td></tr>';
    }).join("") || '<tr><td colspan="5">等待登记信息</td></tr>';
    const tbody = document.getElementById("pool-rows");
    if (tbody.innerHTML !== html) tbody.innerHTML = html;
    setTextIfChanged("join-guide", [
      "RUN='" + String(st.run_dir || "").replaceAll("'", "'\\''") + "'",
      'NODE=$(mktemp -d)/relay-6',
      'relay6() { "$RUN/bin/dvpnctl" relay -run "$RUN" -dir "$NODE" -id relay-6 -action "$@"; }',
      'relay6 init', 'relay6 register',
      '# 在下方指定登记账户，发放 2000 μCR，等两位管理人签署后再继续。',
      'relay6 stake -amount 2000', 'relay6 serve'
    ].join("\n"));
  }

  function propose(action) {
    const p = lastStatus.pool;
    if (!p || p.error || lastStatus.state !== "RUNNING") return;
    const el = document.getElementById("gov-action");
    el.textContent = '等待两名管理人在各自终端执行。RUN 指向本次运行目录，OWNER_KEY 指向各自的密钥文件。\n' +
      '"$RUN/bin/dvpnctl" vote -run "$RUN" -key "$OWNER_KEY" -nonce ' + p.nonce + ' -action ' + action;
    el.dataset.generation = lastStatus.run_id + "/" + p.nonce;
    el.hidden = false;
  }

  function renderStatus(st) {
    if (lastStatus && st.run_id !== lastStatus.run_id) {
      lastLoadedReportKey = "";
      errState.dismissedText = "";
      setTextIfChanged("rep-meta", "无");
      document.getElementById("tbl-report").innerHTML = '<tr><td colspan="6" class="muted">暂无</td></tr>';
    }
    lastStatus = st;
    U.setActiveRunID(st.run_id || "");

    U.renderErrorBox("lab-error-box", st.last_error || "", errState);
    setTextIfChanged("lab-env-badge", (st.evm && st.evm.enabled) ? "本地链 31337" : "本地模拟");
    setTextIfChanged("lab-updated", U.fmtTime(st.updated_at));
    setTextIfChanged("kpi-run-id", st.run_id || "-");
    setTextIfChanged("kpi-run-dir", st.run_dir || "-");
    document.getElementById("kpi-run-state").innerHTML = U.statePill(st.state || "IDLE");
    setTextIfChanged("kpi-profile", st.profile || "未启动");

    const accounts = st.accounts || [];
    const acctSig = JSON.stringify(accounts);
    if (acctSig !== lastAccountsSig) {
      lastAccountsSig = acctSig;
      const selUser = document.getElementById("sel-credit-user");
      if (selUser) {
        const prevVal = selUser.value;
        selUser.innerHTML = accounts.length
          ? accounts.map((a) => '<option value="' + U.esc(a.account) + '">' + U.esc(String(a.name || "Alice").replace(/\s*\(默认用户\)\s*$/, "")) + "</option>").join("")
          : '<option value="">Alice</option>';
        if (prevVal && Array.from(selUser.options).some((o) => o.value === prevVal)) {
          selUser.value = prevVal;
        }
      }
    }

    const t = st.transfer || {};
    const bg = st.background || {};
    const streaming = t.mode === "stream" || t.mode === "control";
    const autoSettle = !!st.auto_settle || streaming;
    setTextIfChanged("kpi-ledger", ledgerFriendlyLabel(st.ledger_mode));
    document.getElementById("kpi-escrow-reach").innerHTML = U.statePill(st.escrow_reachable || "N/A");
    setTextIfChanged("transfer-live", autoSettle ? ("自动已付 " + U.fmtCredits(bg.paid || 0)) : "手动结算");

    if (st.has_report) {
      document.getElementById("kpi-report-state").innerHTML = U.statePill(st.report_passed ? "PASS" : "FAIL");
    } else {
      setTextIfChanged("kpi-report-state", "未执行");
    }

    // A run may have been started from another tab or the CLI.
    const ttl = document.getElementById("sel-grant-ttl");
    if (st.state === "RUNNING") {
      const seconds = String(streaming ? t.ttl_sec : st.grant_ttl_sec);
      if (!Array.from(ttl.options).some(o => o.value === seconds)) {
        const opt = new Option(seconds + " 秒", seconds);
        opt.dataset.custom = "1";
        ttl.add(opt);
      }
      ttl.value = seconds;
      document.getElementById("sel-profile").value = st.profile;
      document.getElementById("sel-padding").value = st.padding_mode;
      document.getElementById("sel-transfer").value = t.mode || "demo";
      document.getElementById("sel-auto-settle").value = autoSettle ? "auto" : "manual";
      document.getElementById("use-exit-fwd").checked = !!t.pay_exit_forward;
      document.getElementById("use-buffer").checked = !!t.double_buffer;
      document.getElementById("sel-reverse-cap").value = t.reverse_cap || "third";
      document.getElementById("sel-billing-tier").value =
        ({60000: "standard", 100000: "balanced", 1000000: "highcap"})[t.denomination] || "";
    } else if (st.state === "STOPPED") {
      ttl.querySelectorAll("[data-custom]").forEach(o => o.remove());
      const tier = document.getElementById("sel-billing-tier");
      if (!tier.value) tier.value = "balanced";
    }
    setBusy(busy);
    renderPool(st);

    const procs = st.processes || [];
    const runningCount = procs.filter((p) => p.state === "RUNNING").length;
    const failedCount = procs.filter((p) => p.state === "FAILED").length;
    if (procs.length === 0) {
      setTextIfChanged("kpi-procs-summary", "未启动");
      setTextIfChanged("procs-drawer-meta", "0");
    } else if (failedCount > 0) {
      document.getElementById("kpi-procs-summary").innerHTML = U.statePill("FAILED") + " " + runningCount + "/" + procs.length;
      setTextIfChanged("procs-drawer-meta", runningCount + "/" + procs.length);
    } else {
      setTextIfChanged("kpi-procs-summary", runningCount + " / " + procs.length + " 正常");
      setTextIfChanged("procs-drawer-meta", runningCount + "/" + procs.length);
    }

    const procsSig = JSON.stringify(procs);
    if (procsSig !== lastProcsSig) {
      lastProcsSig = procsSig;
      const tbody = document.getElementById("tbl-processes");
      if (procs.length === 0) {
        tbody.innerHTML = '<tr><td colspan="7" class="muted">无</td></tr>';
      } else {
        tbody.innerHTML = procs.map((p) =>
          "<tr>" +
          '<td class="mono">' + U.esc(p.name) + "</td>" +
          "<td>" + U.esc(p.role) + "</td>" +
          "<td>" + U.statePill(p.state) + "</td>" +
          '<td class="mono">' + (p.pid || "-") + "</td>" +
          '<td class="mono">' + U.esc(p.listen_addr || "-") + "</td>" +
          '<td class="mono">' + U.esc(p.log_file || "-") + "</td>" +
          '<td class="muted">' + U.esc(p.last_error || "-") + "</td>" +
          "</tr>"
        ).join("");
      }
    }

    const evmBox = document.getElementById("evm-info-box");
    if (st.evm && st.evm.enabled) {
      evmBox.style.display = "block";
      evmBox.className = "notice " + (st.evm.verified ? "ok" : "warn");
      evmBox.innerHTML = "合约 <span class=\"mono\">" + U.esc(st.evm.contract_address) + "</span> · 块 #" + U.esc(st.evm.deploy_block);
    } else {
      evmBox.style.display = "none";
    }

    const escSt = st.escrow_status;
    const consBanner = document.getElementById("cons-banner");
    const ksBody = document.getElementById("tbl-keysets");
    const isStale = st.escrow_reachable !== "VERIFIED";

    if (!escSt) {
      consBanner.innerHTML = '<span class="muted">未启动</span>';
      updateConservationBar({});
      ["c-stake", "c-deposited", "c-accounts", "c-reserve", "c-locked", "c-relays"].forEach((id) => setTextIfChanged(id, "-"));
      if (lastKeysetsSig !== "EMPTY") {
        lastKeysetsSig = "EMPTY";
        ksBody.innerHTML = '<tr><td colspan="5" class="muted">无</td></tr>';
      }
    } else {
      const c = escSt.conservation || {};
      updateConservationBar(c);
      consBanner.innerHTML =
        U.statePill(c.conserved ? "TRUE" : "FALSE") + " " +
        U.statePill(escSt.paused ? "PAUSED" : "ACTIVE") +
        (isStale ? ' <span class="pill warn">缓存</span>' : "");
      setTextIfChanged("c-stake", U.fmtCredits(c.staked ?? 0));
      setTextIfChanged("c-deposited", U.fmtCredits(c.total_deposited ?? 0));
      setTextIfChanged("c-accounts", U.fmtCredits(c.accounts_total ?? 0));
      setTextIfChanged("c-reserve", U.fmtCredits(c.issuer_reserve ?? 0));
      setTextIfChanged("c-locked", U.fmtCredits(c.grant_locked_total ?? 0));
      setTextIfChanged("c-relays", U.fmtCredits(c.relay_balance_total ?? 0));
      setTextIfChanged("btn-toggle-pause", st.evm?.enabled ? (escSt.paused ? "生成恢复提案" : "生成暂停提案") : escSt.paused ? "恢复账本" : "暂停账本");

      const kss = escSt.key_sets || [];
      const ksSig = JSON.stringify(kss);
      if (ksSig !== lastKeysetsSig) {
        lastKeysetsSig = ksSig;
        ksBody.innerHTML = kss.length === 0
          ? '<tr><td colspan="5" class="muted">无</td></tr>'
          : kss.map((k) =>
              "<tr>" +
              '<td class="mono">' + U.esc(k.key_id) + "</td>" +
              "<td>" + U.statePill(k.status) + "</td>" +
              '<td class="mono">' + U.fmtNum(k.denomination) + "</td>" +
              '<td class="mono">' + new Date(k.not_before * 1000).toLocaleString() + "</td>" +
              '<td class="mono">' + new Date(k.expires_at * 1000).toLocaleString() + "</td>" +
              "</tr>"
            ).join("");
      }
    }
  }

  function renderReport(rep) {
    setTextIfChanged("rep-meta", rep.passed ? "全部通过" : "存在失败");
    const dr = document.getElementById("drawer-report");
    if (dr) dr.open = true;
    const tbody = document.getElementById("tbl-report");
    const checks = rep.checks || [];
    tbody.innerHTML = checks.length === 0
      ? '<tr><td colspan="6" class="muted">无</td></tr>'
      : checks.map((c) =>
          "<tr>" +
          '<td class="mono">' + U.esc(c.id) + "</td>" +
          "<td>" + U.esc(c.name) + "</td>" +
          '<td class="mono">' + U.esc(c.category) + "</td>" +
          "<td>" + U.statePill(c.passed ? "PASS" : "FAIL") + "</td>" +
          '<td class="mono">' + U.esc(c.duration || "-") + "</td>" +
          '<td class="mono" style="word-break:break-word;">' + U.esc(c.detail || "-") + "</td>" +
          "</tr>"
        ).join("");
  }

  async function refreshRuns() {
    try {
      const data = await U.apiGet("/api/lab/runs");
      const runs = data.runs || [];
      const sig = JSON.stringify(runs) + "|" + (data.active_run_id || "");
      if (sig === lastRunsSig) return;
      lastRunsSig = sig;
      const tbody = document.getElementById("tbl-runs");
      if (runs.length === 0) {
        tbody.innerHTML = '<tr><td colspan="6" class="muted">无</td></tr>';
        return;
      }
      tbody.innerHTML = runs.map((r) =>
        "<tr>" +
        '<td class="mono">' + U.esc(r.run_id) + (r.run_id === data.active_run_id ? " (当前)" : "") + "</td>" +
        '<td class="mono">' + U.esc(r.profile || "-") + "</td>" +
        "<td>" + U.statePill(r.status) + "</td>" +
        '<td class="mono">' + U.esc(r.created_at ? new Date(r.created_at).toLocaleString() : "-") + "</td>" +
        "<td>" + (r.has_report ? U.statePill(r.passed ? "PASS" : "FAIL") : "-") + "</td>" +
        "<td>" + (r.has_report ? '<button type="button" class="subtle" data-view-report="' + U.esc(r.run_id) + '">查看</button>' : "-") + "</td>" +
        "</tr>"
      ).join("");
      tbody.querySelectorAll("[data-view-report]").forEach((btn) => {
        btn.onclick = async () => {
          try {
            const rep = await U.apiGet("/api/lab/runs/" + encodeURIComponent(btn.dataset.viewReport) + "/report");
            renderReport(rep);
          } catch (e) {
            U.showToast("读取失败：" + e.message, "err");
          }
        };
      });
    } catch (e) {
      U.showToast("刷新失败：" + e.message, "err");
    }
  }

  function bindHandlers() {
    document.getElementById("inp-credit-key").value = U.newRequestID("lab-credit");
    document.getElementById("btn-new-credit-key").onclick = () => {
      document.getElementById("inp-credit-key").value = U.newRequestID("lab-credit");
    };
    document.getElementById("btn-refresh").onclick = () => {
      U.dismissErrorBox("lab-error-box", errState);
      lastLoadedReportKey = "";
      statusScheduler.requestNow();
      refreshRuns();
    };
    document.getElementById("btn-refresh-runs").onclick = () => {
      lastRunsSig = "";
      refreshRuns();
    };

    document.getElementById("sel-transfer").onchange = () => setBusy(busy);
    setBusy(busy);

    document.getElementById("btn-create-start").onclick = async () => {
      if (busy) return;
      U.dismissErrorBox("lab-error-box", errState);
      const profile = document.getElementById("sel-profile").value;
      const paddingMode = document.getElementById("sel-padding").value;
      const grantTTL = Number(document.getElementById("sel-grant-ttl").value) || 86400;
      const mode = document.getElementById("sel-transfer").value;
      const tier = document.getElementById("sel-billing-tier").value;
      const autoSettle = mode !== "demo" || document.getElementById("sel-auto-settle").value === "auto";
      const payExitFwd = mode === "demo" && (!document.getElementById("use-exit-fwd") || document.getElementById("use-exit-fwd").checked);
      const demoVouchers = payExitFwd ? 12 : 10;
      let transfer = { mode, pay_exit_forward: payExitFwd };
      let seedAlice = 0;
      if (mode === "stream") {
        transfer = {
          mode,
          double_buffer: document.getElementById("use-buffer").checked,
          reverse_cap: document.getElementById("sel-reverse-cap").value,
        };
      } else if (mode === "demo" && tier === "balanced") {
        transfer = { mode: "demo", pay_exit_forward: payExitFwd, denomination: 100000, price_per_byte: 1, grant_bytes: 96000, vouchers: demoVouchers };
        seedAlice = demoVouchers * 100000;
      } else if (mode === "demo" && tier === "highcap") {
        transfer = { mode: "demo", pay_exit_forward: payExitFwd, denomination: 1000000, price_per_byte: 1, grant_bytes: 960000, vouchers: demoVouchers };
        seedAlice = demoVouchers * 1000000;
      } else if (mode === "demo") {
        transfer = { mode: "demo", pay_exit_forward: payExitFwd, denomination: 60000, price_per_byte: 3, grant_bytes: 9600, vouchers: demoVouchers };
        seedAlice = demoVouchers * 60000;
      }
      if (mode !== "demo" && (!profile.startsWith("scheme-a-") || paddingMode !== "fixed")) {
        U.showToast("持续/对照模式需要三跳账本方案和固定填充", "err");
        return;
      }
      setBusy(true);
      try {
        U.showToast("正在启动环境…", "");
        const created = await U.apiPost("/api/lab/runs", { profile: profile, padding_mode: paddingMode });
        const st = await U.apiPost("/api/lab/runs/" + encodeURIComponent(created.run_id) + "/start", {
          profile: profile,
          padding_mode: paddingMode,
          grant_ttl_sec: grantTTL,
          seed_alice: seedAlice,
          auto_settle: autoSettle,
          transfer,
        });
        lastLoadedReportKey = "";
        renderStatus(st);
        refreshRuns();
        U.showToast("环境已就绪", "ok");
      } catch (e) {
        U.showToast("启动失败：" + e.message, "err");
        statusScheduler.requestNow();
      } finally {
        setBusy(false);
      }
    };

    document.getElementById("btn-stop").onclick = async () => {
      const rid = U.getActiveRunID();
      if (!rid || busy) return;
      U.dismissErrorBox("lab-error-box", errState);
      setBusy(true);
      try {
        const st = await U.apiPost("/api/lab/runs/" + encodeURIComponent(rid) + "/stop", {});
        renderStatus(st);
        refreshRuns();
        U.showToast("已停止", "ok");
      } catch (e) {
        U.showToast("停止失败：" + e.message, "err");
      } finally {
        setBusy(false);
      }
    };

    document.getElementById("btn-run-scenario").onclick = async () => {
      const rid = U.getActiveRunID();
      if (!rid || busy) return;
      U.dismissErrorBox("lab-error-box", errState);
      setBusy(true);
      try {
        U.showToast("正在验收…", "");
        const rep = await U.apiPost("/api/lab/runs/" + encodeURIComponent(rid) + "/scenario", { name: "full" });
        renderReport(rep);
        lastLoadedReportKey = rid + ":" + String(rep.passed);
        U.showToast(rep.passed ? "验收全部通过" : "验收存在失败项", rep.passed ? "ok" : "err");
        statusScheduler.requestNow();
        refreshRuns();
      } catch (e) {
        U.showToast("验收失败：" + e.message, "err");
      } finally {
        setBusy(false);
      }
    };

    document.getElementById("btn-issue-credit").onclick = async () => {
      const rid = U.getActiveRunID();
      if (!rid || busy) return;
      U.dismissErrorBox("lab-error-box", errState);
      const manualAcct = document.getElementById("inp-credit-acct").value.trim();
      const selEl = document.getElementById("sel-credit-user");
      const acct = manualAcct || (selEl ? selEl.value.trim() : "");
      const amt = Number(document.getElementById("inp-credit-amt").value);
      if (!Number.isSafeInteger(amt) || amt < 1) return U.showToast("请输入正整数积分", "err");
      if (lastStatus.evm?.enabled) {
        if (!/^0x[0-9a-fA-F]{40}$/.test(acct)) return U.showToast("请填写完整登记账户地址", "err");
        return propose("credit -to " + acct + " -amount " + amt);
      }
      const key = document.getElementById("inp-credit-key").value.trim() || U.newRequestID("lab-credit");
      document.getElementById("inp-credit-key").value = key;
      setBusy(true);
      try {
        const res = await U.apiPost("/api/lab/runs/" + encodeURIComponent(rid) + "/admin/credits", {
          account: acct,
          amount: amt,
          request_id: key,
        }, key);
        document.getElementById("inp-credit-key").value = U.newRequestID("lab-credit");
        U.showToast("已发放，余额 " + U.fmtCredits(res.balance), "ok");
        statusScheduler.requestNow();
      } catch (e) {
        U.showToast("发放失败：" + e.message, "err");
      } finally {
        setBusy(false);
      }
    };

    document.getElementById("btn-toggle-pause").onclick = async () => {
      const rid = U.getActiveRunID();
      if (!rid || busy) return;
      U.dismissErrorBox("lab-error-box", errState);
      const currentlyPaused = !!(lastStatus && lastStatus.escrow_status && lastStatus.escrow_status.paused);
      if (lastStatus.evm?.enabled) return propose(currentlyPaused ? "resume" : "pause");
      setBusy(true);
      try {
        await U.apiPost("/api/lab/runs/" + encodeURIComponent(rid) + "/admin/pause", { paused: !currentlyPaused });
        U.showToast(!currentlyPaused ? "已暂停" : "已恢复", "ok");
        statusScheduler.requestNow();
      } catch (e) {
        U.showToast("操作失败：" + e.message, "err");
      } finally {
        setBusy(false);
      }
    };
  }

  function start() {
    bindHandlers();
    U.initSession("/api/lab/session", "lab", function () {
      statusScheduler.requestNow();
      refreshRuns();
      U.connectSSE("/api/lab/events", function () {
        statusScheduler.recordSSE();
        statusScheduler.request();
      }, function (state, isReconnect) {
        const el = document.getElementById("lab-sse-pill");
        el.className = "pill " + (state === "CONNECTED" ? "ok" : "warn");
        el.textContent = state === "CONNECTED" ? "在线" : "重连中";
        if (state === "CONNECTED" && isReconnect) {
          statusScheduler.request();
          refreshRuns();
        }
      });
    });
  }

  document.addEventListener("DOMContentLoaded", start);
})();
