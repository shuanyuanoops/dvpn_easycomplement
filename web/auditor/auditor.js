(function () {
  "use strict";
  const U = window.DVPN;

  let lastRelaysSig = "";
  let lastEventsSig = "";
  let lastAlertsSig = "";

  const scheduler = U.createRefreshScheduler({
    fetchFn: async function () {
      const data = await U.apiGet("/api/auditor/state");
      render(data);
    },
    minIntervalMs: 1200,
    onError: function (e) {
      U.showToast("审计刷新失败：" + e.message, "err");
    },
  });

  function setTextIfChanged(id, txt) {
    const el = document.getElementById(id);
    if (el && el.textContent !== txt) el.textContent = txt;
  }

  function statusPillHTML(st) {
    const map = {
      MATCHED: ["ok", "账实一致"],
      ISOLATED: ["ok", "未入选 · 0 流量"],
      PENDING_SETTLE: ["warn", "待结算"],
      ACTIVE: ["info", "在线"],
      IDLE: ["", "空闲"],
      OVERPAID: ["err", "异常超付"],
      ISOLATION_BREACH: ["err", "隔离异常"],
    };
    const [cls, txt] = map[st] || ["", st || "-"];
    return '<span class="pill ' + cls + '">' + U.esc(txt) + "</span>";
  }

  function render(data) {
    U.setActiveRunID(data.run_id || "");
    setTextIfChanged("a-run-badge", data.run_state === "RUNNING" ? "运行中" : data.run_id ? "非运行中" : "未启动");
    setTextIfChanged("a-source-badge", ({ "evm-direct-rpc":"RPC 快照", "evm-stale":"RPC 缓存 · 已停止更新", "local-escrow-readonly":"本地账本", "escrow-cache":"服务缓存" })[data.verify_source] || "待核验");
    setTextIfChanged("a-block-badge", data.latest_block ? ("块 #" + data.latest_block) : "-");
    setTextIfChanged("a-updated", U.fmtTime(data.updated_at));

    const ov = document.getElementById("a-overall-pill");
    if (ov) {
      const m = {
        OK: ["ok", "✓ 本次核对正常"],
        ALERT_WARN: ["warn", "⚠ 有核对提醒"],
        ALERT_ERR: ["err", "✗ 发现账目异常"],
        WAITING: ["", "待启动"],
        STOPPED: ["", "已停止"],
      }[data.overall_status] || ["info", data.overall_status || "-"];
      ov.className = "pill " + m[0];
      ov.textContent = m[1];
    }

    // Alerts
    const alerts = data.alerts || [];
    const alertsSig = JSON.stringify(alerts);
    if (alertsSig !== lastAlertsSig) {
      lastAlertsSig = alertsSig;
      const box = document.getElementById("a-alerts");
      if (box) {
        if (alerts.length === 0) {
          box.style.display = "none";
          box.innerHTML = "";
        } else {
          box.style.display = "block";
          box.innerHTML = alerts.map((a) =>
            '<div class="notice ' + (a.severity === "err" ? "err" : "warn") + '" style="margin-bottom:8px;">' +
            U.esc(a.message) + "</div>"
          ).join("");
        }
      }
    }

    // Conservation
    const c = data.conservation || {};
    const total = Number(c.total_deposited || 0);
    const pct = (v) => total > 0 ? Math.max(0, Math.min(100, (Number(v || 0) / total) * 100)).toFixed(2) + "%" : "0%";
    setTextIfChanged("a-stake", U.fmtCredits(c.staked || 0));
    document.getElementById("a-seg-stake").style.width = pct(c.staked);
    document.getElementById("a-seg-acct").style.width = pct(c.accounts_total);
    document.getElementById("a-seg-res").style.width = pct(c.issuer_reserve);
    document.getElementById("a-seg-lock").style.width = pct(c.grant_locked_total);
    document.getElementById("a-seg-relay").style.width = pct(c.relay_balance_total);

    if (data.has_ledger) {
      document.getElementById("a-cons-ok").innerHTML = c.conserved
        ? '<span class="pill ok">✓ 守恒 · 差 0</span>'
        : '<span class="pill err">✗ 差 ' + U.esc(data.conservation_diff) + "</span>";
      setTextIfChanged("a-supply", "总发行 " + U.fmtCredits(total));
      setTextIfChanged("a-acct", U.fmtCredits(c.accounts_total));
      setTextIfChanged("a-res", U.fmtCredits(c.issuer_reserve));
      setTextIfChanged("a-lock", U.fmtCredits(c.grant_locked_total));
      setTextIfChanged("a-relays", U.fmtCredits(c.relay_balance_total));
    } else {
      setTextIfChanged("a-cons-ok", "-");
      setTextIfChanged("a-supply", "-");
      ["a-stake", "a-acct", "a-res", "a-lock", "a-relays"].forEach((id) => setTextIfChanged(id, "-"));
    }

    const extra = Number(data.extra_minted || 0);
    setTextIfChanged("a-admin-cnt", extra > 0 ? ("额外增发 +" + U.fmtCredits(extra)) : "无额外增发");
    document.getElementById("a-paused").innerHTML = data.paused
      ? '<span class="pill warn">⚠ 账本已暂停</span>'
      : '<span class="pill ok">账本运行中</span>';

    setTextIfChanged("a-relay-sum", U.fmtCredits(data.sum_settled_amount || 0) + " / " + U.fmtCredits(data.sum_confirmed_amount || 0));

    const fairMap = {
      EQUAL_3_HOP: '<span class="pill ok">✓ 三跳相等</span>',
      EQUAL: '<span class="pill ok">✓ 一致</span>',
      LEGACY_5_VOUCHER: '<span class="pill info">旧 5 券模式</span>',
      UNEQUAL: '<span class="pill warn">⚠ 收益不等</span>',
      PENDING: '<span class="muted">待流量</span>',
    };
    const isoPill = data.unselected_isolated
      ? '<span class="pill ok">未入选 0 流量</span>'
      : '<span class="pill err">隔离异常</span>';
    document.getElementById("a-fairness").innerHTML = (fairMap[data.fairness_status] || "-") + " " + isoPill;

    setTextIfChanged("a-contract", data.contract_address || "-");
    setTextIfChanged("a-admin-addr", data.admin_address || "-");
    setTextIfChanged("a-vva-addr", data.vva_address || "-");

    // 5-relay table
    const relays = data.relays || [];
    const rSig = JSON.stringify(relays);
    if (rSig !== lastRelaysSig) {
      lastRelaysSig = rSig;
      setTextIfChanged("a-relays-meta", relays.length + " 节点");
      const tbody = document.getElementById("tbl-a-relays");
      if (tbody) {
        tbody.innerHTML = relays.length === 0
          ? '<tr><td colspan="7" class="muted">暂无</td></tr>'
          : relays.map((r) => {
              const num = String(r.relay_id || "").replace("relay-", "");
              const roleHtml = (r.roles && r.roles.length)
                ? r.roles.map((x) => '<span class="pill info">' + U.esc(U.roleLabel(x)) + "</span>").join(" ")
                : '<span class="muted">未入选</span>';
              return (
                "<tr>" +
                '<td><strong>节点 ' + U.esc(num) + '</strong> <span class="muted">' + U.esc(r.as || "") + "</span></td>" +
                "<td>" + roleHtml + "</td>" +
                '<td class="mono muted">' + U.esc(r.node_pub_short || "-") + "</td>" +
                '<td class="mono">' + U.esc(U.fmtBytes(r.confirmed_bytes)) + "</td>" +
                '<td class="mono">' + U.esc(U.fmtCreditsDetail(r.confirmed_amount)) + "</td>" +
                '<td class="mono">' + U.esc(U.fmtCreditsDetail(r.settled_balance)) + "</td>" +
                "<td>" + statusPillHTML(r.status) + "</td>" +
                "</tr>"
              );
            }).join("");
      }
    }

    // Events timeline (prefer direct on-chain eth_getLogs; fallback to admin_audit_log)
    const chainEvs = data.chain_events || [];
    const adminEvs = data.admin_audit_log || [];
    const evSig = JSON.stringify(chainEvs) + "|" + JSON.stringify(adminEvs);
    if (evSig !== lastEventsSig) {
      lastEventsSig = evSig;
      const tbody = document.getElementById("tbl-a-events");
      if (tbody) {
        if (chainEvs.length > 0) {
          setTextIfChanged("a-events-meta", "链上 " + chainEvs.length + " 条");
          tbody.innerHTML = chainEvs.slice().reverse().map((e) => {
            const catPill = e.category === "admin"
              ? '<span class="pill warn">管理员</span>'
              : '<span class="pill info">账本</span>';
            return (
              "<tr>" +
              '<td class="mono"><a href="/auditor/chain?q=' + encodeURIComponent(e.tx_hash) + '" target="_blank" rel="noopener">#' + U.esc(e.block) + ' ↗</a></td>'  +
              "<td>" + catPill + "</td>" +
              '<td class="mono">' + U.esc(e.event) + "</td>" +
              "<td>" + U.esc(e.summary) + "</td>" +
              "</tr>"
            );
          }).join("");
        } else if (adminEvs.length > 0) {
          setTextIfChanged("a-events-meta", "审计 " + adminEvs.length + " 条");
          tbody.innerHTML = adminEvs.slice().reverse().map((e) =>
            "<tr>" +
            '<td class="mono">' + U.esc(U.fmtTime(e.timestamp)) + "</td>" +
            '<td><span class="pill warn">管理员</span></td>' +
            '<td class="mono">' + U.esc(e.action) + "</td>" +
            "<td>" + U.esc(e.detail) + "</td>" +
            "</tr>"
          ).join("");
        } else {
          setTextIfChanged("a-events-meta", "0 条");
          tbody.innerHTML = '<tr><td colspan="4" class="muted">暂无</td></tr>';
        }
      }
    }
  }

  function start() {
    document.getElementById("btn-a-refresh").onclick = () => scheduler.requestNow();
    U.initSession("/api/auditor/session", "auditor", function () {
      scheduler.requestNow();
      U.connectSSE("/api/auditor/events", function () {
        scheduler.recordSSE();
        scheduler.request();
      }, function (state, isReconnect) {
        const el = document.getElementById("a-sse-pill");
        el.className = "pill " + (state === "CONNECTED" ? "ok" : "warn");
        el.textContent = state === "CONNECTED" ? "在线" : "重连中";
        if (state === "CONNECTED" && isReconnect) scheduler.request();
      });
    });
  }

  document.addEventListener("DOMContentLoaded", start);
})();
