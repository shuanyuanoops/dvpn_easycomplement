(function () {
  "use strict";
  const U = window.DVPN;

  let lastData = null;
  let lastChatSig = "";
  let lastTotalSeen = 0;
  let replyDirty = false;

  const scheduler = U.createRefreshScheduler({
    fetchFn: async function () {
      const data = await U.apiGet("/api/dest/state");
      render(data);
    },
    minIntervalMs: 800,
    onError: function (e) {
      U.showToast("刷新失败：" + e.message, "err");
    },
  });

  function setTextIfChanged(id, txt) {
    const el = document.getElementById(id);
    if (el && el.textContent !== txt) el.textContent = txt;
  }

  function render(data) {
    lastData = data;
    U.setActiveRunID(data.run_id || "");
    setTextIfChanged("d-run-badge", data.run_id ? "在线" : "未启动");
    setTextIfChanged("d-exit-addr", (data.exit_https_addr || "10.97.0.1:18982"));
    setTextIfChanged("d-updated", U.fmtTime(data.updated_at));

    const inp = document.getElementById("inp-bob-reply");
    if (inp && !replyDirty && data.auto_reply && document.activeElement !== inp) {
      inp.value = data.auto_reply;
    }

    const msgs = data.messages || [];
    const boxSel = document.getElementById("sel-dest-box");
    const boxFilter = (boxSel && boxSel.value) || "all";
    const bobMsgs = boxFilter === "all" ? msgs : msgs.filter((m) => m.to === boxFilter);
    setTextIfChanged("d-bob-count", bobMsgs.length + " 条");
    if (bobMsgs.length > 0) {
      setTextIfChanged("d-last-remote", bobMsgs[bobMsgs.length - 1].observed_remote || "-");
    } else {
      setTextIfChanged("d-last-remote", "-");
    }

    if (lastTotalSeen > 0 && bobMsgs.length > lastTotalSeen) {
      const latest = bobMsgs[bobMsgs.length - 1];
      U.showToast((latest.from_label || "Alice") + "：" + latest.body.slice(0, 32), "ok");
    }
    lastTotalSeen = bobMsgs.length;

    const sig = JSON.stringify(bobMsgs);
    if (sig !== lastChatSig) {
      lastChatSig = sig;
      const feed = document.getElementById("d-chat-feed");
      if (!feed) return;
      if (bobMsgs.length === 0) {
        feed.innerHTML = '<div class="muted" style="text-align:center;padding:24px 0;">暂无消息</div>';
      } else {
        feed.innerHTML = bobMsgs.map((m) => {
          const proto = m.encrypted
            ? '<span class="pill ok">🔒 TLS 1.3</span>'
            : '<span class="pill warn">HTTP 明文</span>';
          const from = String(m.from_label || "Alice").replace(/\s*\(默认用户\)\s*$/, "");
          const replyHtml = m.reply_body
            ? '<div class="chat-row outgoing">' +
              '  <div class="chat-meta"><span>Bob</span><span>' + U.esc(m.received_at || "") + '</span></div>' +
              '  <div class="chat-bubble">' + U.esc(m.reply_body) + '</div>' +
              '</div>'
            : "";
          return (
            '<div class="chat-row incoming">' +
            '  <div class="chat-meta"><strong>' + U.esc(from) + ' → ' + U.esc(m.to || "bob") + '</strong>' + proto +
            '  <span class="mono">' + U.esc(m.observed_remote || "") + '</span>' +
            '  <span>' + U.esc(m.received_at || "") + '</span></div>' +
            '  <div class="chat-bubble">' + U.esc(m.body) + '</div>' +
            '</div>' + replyHtml
          );
        }).join("");
        feed.scrollTop = feed.scrollHeight;
      }
    }
  }

  function bindHandlers() {
    const inp = document.getElementById("inp-bob-reply");
    if (inp) {
      inp.oninput = () => { replyDirty = true; };
    }
    const boxSel = document.getElementById("sel-dest-box");
    if (boxSel) {
      boxSel.onchange = () => { if (lastData) { lastChatSig = ""; render(lastData); } };
    }
    document.getElementById("btn-d-refresh").onclick = () => scheduler.requestNow();
    document.getElementById("btn-save-reply").onclick = async () => {
      const reply = (inp && inp.value || "").trim();
      if (!reply) return;
      try {
        await U.apiPost("/api/dest/reply", { run_id: U.getActiveRunID(), reply });
        replyDirty = false;
        U.showToast("已更新回复内容", "ok");
        scheduler.requestNow();
      } catch (e) {
        U.showToast("保存失败：" + e.message, "err");
      }
    };
    document.getElementById("btn-d-clear").onclick = async () => {
      try {
        await U.apiPost("/api/dest/reply", { run_id: U.getActiveRunID(), clear: true });
        lastTotalSeen = 0;
        scheduler.requestNow();
      } catch (e) {
        U.showToast("清空失败：" + e.message, "err");
      }
    };
  }

  function start() {
    bindHandlers();
    U.initSession("/api/dest/session", "dest", function () {
      scheduler.requestNow();
      U.connectSSE("/api/dest/events", function () {
        scheduler.recordSSE();
        scheduler.request();
      }, function (state, isReconnect) {
        const el = document.getElementById("d-sse-pill");
        el.className = "pill " + (state === "CONNECTED" ? "ok" : "warn");
        el.textContent = state === "CONNECTED" ? "在线" : "重连中";
        if (state === "CONNECTED" && isReconnect) scheduler.request();
      });
    });
  }

  document.addEventListener("DOMContentLoaded", start);
})();
