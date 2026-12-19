(function () {
  "use strict";
  const U = window.DVPN;
  let lastStatus = null;
  let lastProcsSig = "";
  let lastKeysetsSig = "";
  let lastRunsSig = "";
  let lastLoadedReportKey = "";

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
      U.showToast("拉取状态失败: " + e.message, "err");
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
    const prediction = document.getElementById("sel-transfer").value === "stream";
    document.getElementById("sel-reverse-cap").disabled = busy || !prediction;
    document.getElementById("use-buffer").disabled = busy || !prediction;
    document.getElementById("btn-stop").disabled = busy || !active;
    document.getElementById("btn-run-scenario").disabled = busy || !st.scenario_ready;
    document.getElementById("btn-create-start").disabled = busy || active || ["STARTING", "STOPPING"].includes(st.state);
    document.getElementById("btn-issue-credit").disabled = busy || !admin;
    document.getElementById("btn-toggle-pause").disabled = busy || !admin;
  }

  function formatPerfHint(st) {
    const parts = [];
    const bs = st.bus_stats;
    if (bs && typeof bs === "object") {
      parts.push("SSE 订阅 " + (bs.subscribers || 0) + "/丢弃 " + (bs.dropped_slow || 0));
    }
    const pm = st.perf_metrics && st.perf_metrics["GET /api/lab/status"];
    if (pm && pm.count > 0) {
      parts.push("API P95 " + pm.p95_ms + "ms");
    }
    return parts.length ? (" · " + parts.join(" · ")) : "";
  }

  function renderStatus(st) {
    if (lastStatus && st.run_id !== lastStatus.run_id) {
      lastLoadedReportKey = "";
      setTextIfChanged("rep-meta", "本次运行尚无报告");
      document.getElementById("tbl-report").replaceChildren();
    }
    lastStatus = st;
    U.setActiveRunID(st.run_id || "");

    const errBox = document.getElementById("lab-error-box");
    if (st.last_error) {
      errBox.style.display = "block";
      errBox.textContent = "最近错误：" + st.last_error;
    } else {
      errBox.style.display = "none";
    }

    const envBadge = document.getElementById("lab-env-badge");
    if (st.evm && st.evm.enabled) {
      envBadge.textContent = st.evm.network_label || "Local Anvil 31337 · Test Only";
    } else {
      envBadge.textContent = (st.environment || "本地模拟 / Test Only") + " · " + (st.ledger_mode || "none");
    }

    setTextIfChanged(
      "lab-updated",
      "来源：" + (st.source || "lab-supervisor") + " · " + U.fmtTime(st.updated_at) + formatPerfHint(st)
    );
    setTextIfChanged("kpi-run-id", st.run_id || "-");
    setTextIfChanged("kpi-run-dir", st.run_dir || "-");
    document.getElementById("kpi-run-state").innerHTML = U.statePill(st.state || "IDLE");
    setTextIfChanged("kpi-profile", (st.profile || "-") + (st.padding_mode ? " / " + st.padding_mode : ""));
    const t = st.transfer || {};
    const bg = st.background || {};
    const policy = t.mode === "stream"
      ? (t.double_buffer ? " 双缓冲" : " 单缓冲") + (t.reverse_cap === "half" ? " · 反向上限 1/2" : " · 反向上限 1/3")
      : "";
    const options = (t.double_buffer ? " --double-buffer" : "") + (t.reverse_cap === "half" ? " --reverse-cap half" : "");
    const streaming = t.mode === "stream" || t.mode === "control";
    setTextIfChanged("kpi-ledger", (st.ledger_mode || "none") + " · " + (t.mode || "demo"));
    setTextIfChanged("transfer-live", streaming
      ? t.mode + policy + " · 预算 " + t.budget + " · 票面 " + t.denomination + " · 授权 " + t.grant_bytes +
        " B · 未确认上限 " + t.window_bytes + " B · TTL " + t.ttl_sec + " s · 宽限 " + t.grace_sec +
        " s · 本连接后台实付 " + (bg.paid || 0) + " · 异常 " + (bg.errors || 0) + " · 过期未付 " + (bg.unpaid_bytes || 0) + " B"
      : "小额演示使用手动结算");
    document.getElementById("kpi-escrow-reach").innerHTML =
      "Escrow: " + U.statePill(st.escrow_reachable || "N/A");

    if (st.has_report) {
      document.getElementById("kpi-report-state").innerHTML = U.statePill(st.report_passed ? "PASS" : "FAIL");
    } else {
      setTextIfChanged("kpi-report-state", "未执行");
    }

    setBusy(busy);
    setTextIfChanged("scenario-hint", st.scenario_ready
      ? "完整验收会使用本次新运行，失败时回收本次进程。"
      : "完整验收需要全新运行。保留当前演示可另开终端执行 bash scripts/run_lab_e2e.sh --profile " +
        (st.profile || "scheme-a-evm-local") + (streaming ? " --mode " + t.mode + options : "") + " --run-once");

    // Processes table (incremental: skip DOM rebuild when unchanged)
    const procs = st.processes || [];
    const procsSig = JSON.stringify(procs);
    if (procsSig !== lastProcsSig) {
      lastProcsSig = procsSig;
      const tbody = document.getElementById("tbl-processes");
      if (procs.length === 0) {
        tbody.innerHTML = '<tr><td colspan="7" class="muted">当前无托管子进程。</td></tr>';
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

    // EVM Manifest banner
    const evmBox = document.getElementById("evm-info-box");
    if (st.evm && st.evm.enabled) {
      evmBox.style.display = "block";
      evmBox.className = "notice " + (st.evm.verified ? "ok" : "warn");
      evmBox.innerHTML =
        "<strong>" + U.esc(st.evm.network_label) + "</strong> · ChainID=<span class=\"mono\">" + U.esc(st.evm.chain_id) +
        "</span> · Treasury=<span class=\"mono\">" + U.esc(st.evm.contract_address) +
        "</span> · DeployBlock=<span class=\"mono\">" + U.esc(st.evm.deploy_block) +
        "</span> · CodeHash=<span class=\"mono\">" + U.esc(U.shortHex(st.evm.runtime_code_hash, 12)) +
        "</span> · ManifestHash=<span class=\"mono\">" + U.esc(U.shortHex(st.evm.manifest_hash, 12)) + "</span>";
    } else {
      evmBox.style.display = "none";
    }

    // Treasury conservation & keysets
    const escSt = st.escrow_status;
    const consBanner = document.getElementById("cons-banner");
    const ksBody = document.getElementById("tbl-keysets");
    if (!escSt) {
      consBanner.className = "notice";
      consBanner.textContent = st.escrow_reachable === "UNVERIFIED"
        ? "Escrow 状态暂不可核验 (UNVERIFIED)，请检查 escrowd 日志。"
        : "当前 Profile 未启用 Escrow 账本或尚未启动。";
      ["c-deposited", "c-accounts", "c-reserve", "c-locked", "c-relays"].forEach((id) => {
        setTextIfChanged(id, "-");
      });
      if (lastKeysetsSig !== "EMPTY") {
        lastKeysetsSig = "EMPTY";
        ksBody.innerHTML = '<tr><td colspan="5" class="muted">暂无 KeySet 数据</td></tr>';
      }
    } else {
      const c = escSt.conservation || {};
      const isStale = st.escrow_reachable !== "VERIFIED";
      consBanner.className = "notice " + (isStale ? "warn" : (c.conserved ? "ok" : "err"));
      consBanner.innerHTML =
        (isStale ? "<strong>缓存快照 (STALE)</strong>（显示最近一次已核验值） · " : "") +
        "资金守恒核验：<strong>CONSERVED = " + U.esc(String(c.conserved)) + "</strong>" +
        "（总发行 " + U.esc(c.total_deposited) + " = 账户 " + U.esc(c.accounts_total) +
        " + 储备 " + U.esc(c.issuer_reserve) + " + Grant锁仓 " + U.esc(c.grant_locked_total) +
        " + Relay收入 " + U.esc(c.relay_balance_total) + "） · 合约状态：" +
        U.statePill(escSt.paused ? "PAUSED" : "ACTIVE");

      setTextIfChanged("c-deposited", String(c.total_deposited ?? 0));
      setTextIfChanged("c-accounts", String(c.accounts_total ?? 0));
      setTextIfChanged("c-reserve", String(c.issuer_reserve ?? 0));
      setTextIfChanged("c-locked", String(c.grant_locked_total ?? 0));
      setTextIfChanged("c-relays", String(c.relay_balance_total ?? 0));
      setTextIfChanged("btn-toggle-pause", escSt.paused ? "恢复合约 (Unpause)" : "暂停合约 (Pause)");

      const kss = escSt.key_sets || [];
      const ksSig = JSON.stringify(kss);
      if (ksSig !== lastKeysetsSig) {
        lastKeysetsSig = ksSig;
        if (kss.length === 0) {
          ksBody.innerHTML = '<tr><td colspan="5" class="muted">无 KeySet</td></tr>';
        } else {
          ksBody.innerHTML = kss.map((k) =>
            "<tr>" +
            '<td class="mono">' + U.esc(k.key_id) + "</td>" +
            "<td>" + U.statePill(k.status) + "</td>" +
            '<td class="mono">' + U.esc(k.denomination) + "</td>" +
            '<td class="mono">' + new Date(k.not_before * 1000).toLocaleString() + "</td>" +
            '<td class="mono">' + new Date(k.expires_at * 1000).toLocaleString() + "</td>" +
            "</tr>"
          ).join("");
        }
      }
    }
  }

  function renderReport(rep) {
    setTextIfChanged(
      "rep-meta",
      "Run " + rep.run_id + " · 分类: " + rep.test_category + " · 账本: " + rep.ledger_mode +
      " · 结论: " + (rep.passed ? "PASS" : "FAIL")
    );
    const tbody = document.getElementById("tbl-report");
    const checks = rep.checks || [];
    if (checks.length === 0) {
      tbody.innerHTML = '<tr><td colspan="6" class="muted">报告中无检查项</td></tr>';
      return;
    }
    tbody.innerHTML = checks.map((c) =>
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
        tbody.innerHTML = '<tr><td colspan="6" class="muted">暂无历史运行记录</td></tr>';
        return;
      }
      tbody.innerHTML = runs.map((r) =>
        "<tr>" +
        '<td class="mono">' + U.esc(r.run_id) + (r.run_id === data.active_run_id ? " (当前)" : "") + "</td>" +
        '<td class="mono">' + U.esc(r.profile || "-") + "</td>" +
        "<td>" + U.statePill(r.status) + "</td>" +
        '<td class="mono">' + U.esc(r.created_at ? new Date(r.created_at).toLocaleString() : "-") + "</td>" +
        "<td>" + (r.has_report ? U.statePill(r.passed ? "PASS" : "FAIL") : '<span class="muted">无</span>') + "</td>" +
        "<td>" + (r.has_report ? '<button type="button" data-view-report="' + U.esc(r.run_id) + '">查看报告</button>' : "-") + "</td>" +
        "</tr>"
      ).join("");
      tbody.querySelectorAll("[data-view-report]").forEach((btn) => {
        btn.onclick = async () => {
          try {
            const rep = await U.apiGet("/api/lab/runs/" + encodeURIComponent(btn.dataset.viewReport) + "/report");
            renderReport(rep);
            U.showToast("已加载报告: " + rep.run_id, "ok");
          } catch (e) {
            U.showToast("读取报告失败: " + e.message, "err");
          }
        };
      });
    } catch (e) {
      U.showToast("刷新历史运行失败: " + e.message, "err");
    }
  }

  function bindHandlers() {
    document.getElementById("inp-credit-key").value = U.newRequestID("lab-credit");
    document.getElementById("btn-new-credit-key").onclick = () => {
      document.getElementById("inp-credit-key").value = U.newRequestID("lab-credit");
    };
    document.getElementById("btn-refresh").onclick = () => {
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
      const profile = document.getElementById("sel-profile").value;
      const paddingMode = document.getElementById("sel-padding").value;
      const grantTTL = Number(document.getElementById("sel-grant-ttl").value);
      const mode = document.getElementById("sel-transfer").value;
      const transfer = mode === "stream" ? {
        mode, double_buffer: document.getElementById("use-buffer").checked,
        reverse_cap: document.getElementById("sel-reverse-cap").value,
      } : { mode };
      const prediction = mode === "stream"
        ? (transfer.double_buffer ? " · 提前兑券并锁定积分" : " · 单缓冲") +
          (transfer.reverse_cap === "half" ? " · 反向上限 1/2" : " · 反向上限 1/3") : "";
      if (mode !== "demo" && (!profile.startsWith("scheme-a-") || paddingMode !== "fixed")) {
        U.showToast("持续与对照需要 Scheme A 和 fixed 填充", "err");
        return;
      }
      const ok = await U.confirmAction(
        "新建隔离运行并启动 Profile",
        "将创建全新独立运行目录，编译测试二进制到运行目录 bin/，并启动 Profile: " + profile + " · " + mode + prediction + " · " + paddingMode + (mode === "demo" ? "。" : " · 虚拟预算 480 万。")
      );
      if (!ok || busy) return;
      setBusy(true);
      try {
        const created = await U.apiPost("/api/lab/runs", { profile: profile, padding_mode: paddingMode });
        U.showToast("已创建运行目录 " + created.run_id + "，正在启动服务…", "");
        const st = await U.apiPost("/api/lab/runs/" + encodeURIComponent(created.run_id) + "/start", {
          profile: profile,
          padding_mode: paddingMode,
          grant_ttl_sec: grantTTL,
          transfer,
        });
        lastLoadedReportKey = "";
        renderStatus(st);
        refreshRuns();
        U.showToast("环境已就绪：" + created.run_id, "ok");
      } catch (e) {
        U.showToast("启动失败：" + e.message, "err");
        statusScheduler.requestNow();
      } finally {
        setBusy(false);
      }
    };

    document.getElementById("btn-stop").onclick = async () => {
      const rid = U.getActiveRunID();
      if (!rid) return;
      const ok = await U.confirmAction(
        "停止本次运行",
        "将按安全顺序停止 Run " + rid + " 所属子进程，不会删除运行目录或报告，也不会影响系统其他进程。"
      );
      if (!ok || busy) return;
      setBusy(true);
      try {
        const st = await U.apiPost("/api/lab/runs/" + encodeURIComponent(rid) + "/stop", {});
        renderStatus(st);
        refreshRuns();
        U.showToast("已停止 Run " + rid, "ok");
      } catch (e) {
        U.showToast("停止失败：" + e.message, "err");
      } finally {
        setBusy(false);
      }
    };

    document.getElementById("btn-run-scenario").onclick = async () => {
      const rid = U.getActiveRunID();
      if (!rid) return;
      const ok = await U.confirmAction(
        "运行完整自动化场景",
        "将在 Run " + rid + " 上执行完整端到端测试（含盲券/3跳流量/双签结算/幂等重放/退款守恒/密钥审计）并写入 report.json。"
      );
      if (!ok || busy) return;
      setBusy(true);
      try {
        U.showToast("正在执行自动化场景，包含结算重放和退款等待…", "");
        const rep = await U.apiPost("/api/lab/runs/" + encodeURIComponent(rid) + "/scenario", { name: "full" });
        renderReport(rep);
        lastLoadedReportKey = rid + ":" + String(rep.passed);
        if (lastStatus && lastStatus.run_id === rid) lastStatus.scenario_ready = false;
        statusScheduler.requestNow();
        await refreshRuns();
        U.showToast("场景完成：" + (rep.passed ? "全部通过" : "存在失败项"), rep.passed ? "ok" : "err");
      } catch (e) {
        U.showToast("场景执行失败：" + e.message, "err");
      } finally {
        setBusy(false);
      }
    };

    document.getElementById("btn-issue-credit").onclick = async () => {
      const rid = U.getActiveRunID();
      if (!rid) return;
      const acct = document.getElementById("inp-credit-acct").value.trim();
      const amt = parseInt(document.getElementById("inp-credit-amt").value, 10) || 0;
      const reqID = document.getElementById("inp-credit-key").value.trim() || U.newRequestID("lab-credit");
      const ok = await U.confirmAction(
        "发放本地测试积分",
        "Run=" + rid + "，目标账号=" + (acct || "默认 Alice") + "，金额=" + amt + "，Idempotency-Key=" + reqID + "（重复使用同一 Key 将幂等不重复入账）。"
      );
      if (!ok || busy) return;
      setBusy(true);
      try {
        const res = await U.apiPost("/api/lab/runs/" + encodeURIComponent(rid) + "/admin/credits", {
          account: acct,
          amount: amt,
          request_id: reqID,
        }, reqID);
        U.showToast("入账成功：账号 " + res.account + " 当前余额 = " + res.balance, "ok");
        statusScheduler.requestNow();
      } catch (e) {
        U.showToast("发放积分失败：" + e.message, "err");
      } finally {
        setBusy(false);
      }
    };

    document.getElementById("btn-toggle-pause").onclick = async () => {
      const rid = U.getActiveRunID();
      if (!rid || !lastStatus || !lastStatus.escrow_status) return;
      const nextPaused = !lastStatus.escrow_status.paused;
      const ok = await U.confirmAction(
        nextPaused ? "暂停账本合约" : "恢复账本合约",
        "目标 Run=" + rid + "，将设置 paused=" + nextPaused + "。"
      );
      if (!ok || busy) return;
      setBusy(true);
      try {
        await U.apiPost("/api/lab/runs/" + encodeURIComponent(rid) + "/admin/pause", { paused: nextPaused });
        U.showToast("已设置 paused=" + nextPaused, "ok");
        statusScheduler.requestNow();
      } catch (e) {
        U.showToast("切换暂停状态失败：" + e.message, "err");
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
        el.textContent = "SSE " + state;
        if (state === "CONNECTED" && isReconnect) statusScheduler.request();
      });
    });
  }

  document.addEventListener("DOMContentLoaded", start);
})();
