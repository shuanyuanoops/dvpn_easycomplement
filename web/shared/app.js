(function () {
  "use strict";

  // Keep CSRF token strictly in JS memory (NEVER localStorage, URL, or DOM attributes).
  let csrfToken = "";
  let currentScope = "";
  let activeRunID = "";
  let syncCleanup = null;
  let toastTimer = null;
  const syncChannel = typeof BroadcastChannel === "function" ? new BroadcastChannel("dvpn-sim-ui-sync") : null;

  function notifyOtherTabs() {
    if (!syncChannel) return;
    try { syncChannel.postMessage({ t: Date.now() }); } catch (_) {}
  }

  window.addEventListener("beforeunload", function () {
    csrfToken = "";
    if (syncCleanup) {
      try { syncCleanup(); } catch (_) {}
    }
    if (syncChannel) {
      try { syncChannel.close(); } catch (_) {}
    }
  });

  function esc(v) {
    if (v === null || v === undefined) return "";
    return String(v)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function shortHex(h, n) {
    n = n || 14;
    if (!h) return "-";
    const s = String(h);
    if (s.length <= n + 4) return s;
    return s.slice(0, n) + "…" + s.slice(-4);
  }

  function fmtNum(v) {
    if (v === null || v === undefined || v === "" || isNaN(Number(v))) return "-";
    return Number(v).toLocaleString("en-US");
  }

  // Human-scale virtual credit display: 1 CR = 1,000,000 uCR (ledger integer micro-credits).
  function fmtCredits(v) {
    if (v === null || v === undefined || v === "" || isNaN(Number(v))) return "-";
    const n = Number(v);
    const cr = n / 1000000;
    if (n === 0) return "0 CR";
    if (cr >= 10) return cr.toFixed(2) + " CR";
    if (cr >= 0.01) return cr.toFixed(3).replace(/0+$/, "").replace(/\.$/, "") + " CR";
    return cr.toFixed(4).replace(/0+$/, "").replace(/\.$/, "") + " CR";
  }

  function fmtCreditsDetail(v) {
    if (v === null || v === undefined || v === "" || isNaN(Number(v))) return "-";
    return fmtCredits(v) + " (" + fmtNum(v) + "\u00A0μCR)";
  }

  function fmtBytes(b) {
    const n = Number(b || 0);
    if (!isFinite(n) || n <= 0) return "0 B";
    if (n < 1024) return n + " B";
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB";
    return (n / (1024 * 1024)).toFixed(2) + " MB";
  }

  function fmtTime(iso) {
    if (!iso) return "未知";
    const d = new Date(iso);
    if (isNaN(d.getTime())) return String(iso);
    const diff = Math.max(0, Math.round((Date.now() - d.getTime()) / 1000));
    const clock = d.toLocaleTimeString();
    if (diff < 3) return clock + " · 刚刚";
    if (diff < 60) return clock + " · " + diff + "s 前";
    return clock + " · " + Math.round(diff / 60) + "m 前";
  }

  const STATE_LABELS = {
    RUNNING: "运行中",
    ESTABLISHED: "已连通",
    DISCONNECTED: "未连接",
    VERIFIED: "已核验",
    CONFIRMED: "已确认",
    CONFIRMED_LOCAL: "已确认",
    ACTIVE: "生效中",
    PASS: "通过",
    TRUE: "守恒通过",
    STARTING: "启动中",
    CONNECTING: "连接中",
    STOPPING: "停止中",
    STOPPED: "已停止",
    IDLE: "待启动",
    PENDING: "待确认",
    BROADCAST: "已广播",
    STALE: "缓存快照",
    UNVERIFIED: "待核验",
    UNAVAILABLE: "未启用",
    UNKNOWN: "未知",
    DEGRADED: "降级",
    RETIRED: "已退役",
    CREATED: "已就绪",
    EXPIRED: "已过期",
    LOCAL: "本地",
    FAILED: "失败",
    REVERTED: "已回滚",
    REVOKED: "已吊销",
    FAIL: "未通过",
    FALSE: "异常",
    PAUSED: "已暂停",
    "N/A": "未启用",
  };

  function statePill(state) {
    const s = String(state || "UNKNOWN").toUpperCase();
    let cls = "";
    if (["RUNNING", "ESTABLISHED", "VERIFIED", "CONFIRMED", "CONFIRMED_LOCAL", "ACTIVE", "PASS", "TRUE"].includes(s)) {
      cls = "ok";
    } else if (["STARTING", "CONNECTING", "STOPPING", "PENDING", "BROADCAST", "STALE", "UNVERIFIED", "UNKNOWN", "DEGRADED", "RETIRED", "CREATED"].includes(s)) {
      cls = "warn";
    } else if (["FAILED", "REVERTED", "REVOKED", "FAIL", "FALSE", "PAUSED"].includes(s)) {
      cls = "err";
    }
    const label = STATE_LABELS[s] || s;
    return '<span class="pill ' + cls + '" title="' + esc(s) + '">' + esc(label) + "</span>";
  }

  const ROLE_LABELS = {
    ENTRY: "入口节点",
    MIDDLE: "中继节点",
    EXIT: "出口节点",
    RELAY: "中继节点",
  };

  function roleLabel(role) {
    return ROLE_LABELS[String(role || "").toUpperCase()] || String(role || "-");
  }

  function newRequestID(prefix) {
    const rnd = new Uint8Array(8);
    if (window.crypto && window.crypto.getRandomValues) {
      window.crypto.getRandomValues(rnd);
    } else {
      for (let i = 0; i < rnd.length; i++) rnd[i] = Math.floor(Math.random() * 256);
    }
    const hex = Array.from(rnd).map((b) => b.toString(16).padStart(2, "0")).join("");
    return (prefix || "req") + "-" + Date.now() + "-" + hex;
  }

  function showToast(msg, kind) {
    let el = document.getElementById("dvpn-toast");
    if (!el) {
      el = document.createElement("div");
      el.id = "dvpn-toast";
      el.className = "toast";
      document.body.appendChild(el);
    }
    el.textContent = msg;
    el.className = "toast show " + (kind || "");
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { el.className = "toast"; }, 4500);
  }

  function confirmAction(title, detail) {
    return new Promise((resolve) => {
      let bd = document.getElementById("dvpn-confirm-modal");
      if (!bd) {
        bd = document.createElement("div");
        bd.id = "dvpn-confirm-modal";
        bd.className = "modal-backdrop";
        bd.innerHTML =
          '<div class="modal-box">' +
          '  <h3 id="dvpn-cm-title"></h3>' +
          '  <p id="dvpn-cm-detail"></p>' +
          '  <div class="modal-actions">' +
          '    <button type="button" id="dvpn-cm-cancel">取消</button>' +
          '    <button type="button" class="primary" id="dvpn-cm-ok">确认执行</button>' +
          '  </div>' +
          '</div>';
        document.body.appendChild(bd);
      }
      document.getElementById("dvpn-cm-title").textContent = title;
      document.getElementById("dvpn-cm-detail").textContent = detail;
      bd.classList.add("open");
      const okBtn = document.getElementById("dvpn-cm-ok");
      const cancelBtn = document.getElementById("dvpn-cm-cancel");
      const done = (val) => {
        bd.classList.remove("open");
        okBtn.onclick = null;
        cancelBtn.onclick = null;
        resolve(val);
      };
      okBtn.onclick = () => done(true);
      cancelBtn.onclick = () => done(false);
    });
  }

  function showStrictLoginModal(scope, onSuccess) {
    let bd = document.getElementById("dvpn-login-modal");
    if (!bd) {
      bd = document.createElement("div");
      bd.id = "dvpn-login-modal";
      bd.className = "modal-backdrop";
      bd.innerHTML =
        '<div class="modal-box">' +
        '  <h3>需要角色访问令牌</h3>' +
        '  <p id="dvpn-lm-desc"></p>' +
        '  <input type="password" id="dvpn-lm-token" placeholder="粘贴对应角色令牌（仅保留于内存）" style="width:100%" />' +
        '  <div id="dvpn-lm-err" class="muted" style="color:#b91c1c;margin-top:6px;"></div>' +
        '  <div class="modal-actions">' +
        '    <button type="button" class="primary" id="dvpn-lm-submit">登录该角色</button>' +
        '  </div>' +
        '</div>';
      document.body.appendChild(bd);
    }
    document.getElementById("dvpn-lm-desc").textContent = "目标角色作用域：" + scope + "。令牌不会写入本地存储或网址。";
    const inp = document.getElementById("dvpn-lm-token");
    const errEl = document.getElementById("dvpn-lm-err");
    inp.value = "";
    errEl.textContent = "";
    bd.classList.add("open");
    document.getElementById("dvpn-lm-submit").onclick = async () => {
      try {
        const resp = await fetch("/api/auth/login", {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ scope: scope, token: inp.value.trim() }),
        });
        const data = await resp.json();
        if (!resp.ok) {
          errEl.textContent = data.error || "认证失败";
          return;
        }
        inp.value = "";
        csrfToken = data.csrf_token || "";
        currentScope = data.scope || scope;
        activeRunID = data.run_id || "";
        bd.classList.remove("open");
        if (onSuccess) onSuccess(data);
      } catch (e) {
        errEl.textContent = String(e);
      }
    };
  }

  async function initSession(sessionEndpoint, scopeName, onReady) {
    const resp = await fetch(sessionEndpoint, { credentials: "same-origin" });
    if (resp.status === 401 || resp.status === 403) {
      showStrictLoginModal(scopeName, onReady);
      return null;
    }
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || ("HTTP " + resp.status));
    csrfToken = data.csrf_token || "";
    currentScope = data.scope || scopeName;
    activeRunID = data.run_id || "";
    if (onReady) onReady(data);
    return data;
  }

  async function apiGet(url) {
    const resp = await fetch(url, { credentials: "same-origin" });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      const err = new Error(data.error || ("HTTP " + resp.status));
      err.status = resp.status;
      err.data = data;
      throw err;
    }
    notifyOtherTabs();
    return data;
  }

  async function apiPost(url, body, requestID) {
    const headers = {
      "Content-Type": "application/json",
      "X-CSRF-Token": csrfToken,
      "X-Request-Id": requestID || newRequestID("ui"),
    };
    const resp = await fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers: headers,
      body: JSON.stringify(body || {}),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      const err = new Error(data.error || ("HTTP " + resp.status));
      err.status = resp.status;
      err.data = data;
      throw err;
    }
    notifyOtherTabs();
    return data;
  }

  function createRefreshScheduler(opts) {
    const fetchFn = opts.fetchFn;
    const minIntervalMs = Math.max(250, Number(opts.minIntervalMs || 1000));
    let inFlight = false;
    let dirty = false;
    let pendingWhileHidden = false;
    let timer = null;
    let lastStartMs = 0;
    let getCount = 0;
    let coalescedCount = 0;
    let sseCount = 0;

    async function run(forced) {
      if (!forced && document.hidden) {
        pendingWhileHidden = true;
        return;
      }
      if (inFlight) {
        dirty = true;
        coalescedCount++;
        return;
      }
      const now = Date.now();
      const wait = forced ? 0 : Math.max(0, minIntervalMs - (now - lastStartMs));
      if (wait > 0) {
        dirty = true;
        coalescedCount++;
        if (!timer) {
          timer = setTimeout(function () {
            timer = null;
            if (dirty) {
              dirty = false;
              run(false);
            }
          }, wait);
        }
        return;
      }
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
      inFlight = true;
      dirty = false;
      pendingWhileHidden = false;
      lastStartMs = Date.now();
      getCount++;
      try {
        await fetchFn();
      } catch (e) {
        if (opts.onError) opts.onError(e);
      } finally {
        inFlight = false;
        if (dirty) {
          dirty = false;
          request(false);
        }
      }
    }

    function request(forced) {
      if (!forced && document.hidden) {
        pendingWhileHidden = true;
        return;
      }
      run(!!forced);
    }

    document.addEventListener("visibilitychange", function () {
      if (!document.hidden && (pendingWhileHidden || dirty)) {
        pendingWhileHidden = false;
        dirty = false;
        run(false);
      }
    });

    return {
      request: function () { request(false); },
      requestNow: function () { request(true); },
      recordSSE: function () { sseCount++; },
      stats: function () {
        return {
          get_count: getCount,
          coalesced_count: coalescedCount,
          in_flight: inFlight,
          sse_count: sseCount,
        };
      },
    };
  }

  // Zero-blocking-socket cross-tab live sync.
  // Browsers enforce a strict 6-connection HTTP/1.1 cap per origin; holding permanent
  // EventSource SSE sockets across Lab + Client + Dest + 5 Relays (8 tabs) deadlocks
  // Portal and API requests. Instead, we combine instant BroadcastChannel nudges
  // (zero TCP sockets, zero payload secrets) with gentle visibility-aware polling.
  function connectSSE(_url, onEvent, onStatus) {
    if (syncCleanup) {
      try { syncCleanup(); } catch (_) {}
      syncCleanup = null;
    }
    let closed = false;
    const trigger = function () {
      if (closed || document.hidden || !onEvent) return;
      onEvent("sync", null, null);
    };
    const onMsg = function () { trigger(); };
    const onVis = function () {
      if (!document.hidden) trigger();
    };
    if (syncChannel) {
      syncChannel.addEventListener("message", onMsg);
    }
    document.addEventListener("visibilitychange", onVis);
    const timer = setInterval(trigger, 1800);
    if (onStatus) onStatus("CONNECTED", false);

    const close = function () {
      if (closed) return;
      closed = true;
      clearInterval(timer);
      document.removeEventListener("visibilitychange", onVis);
      if (syncChannel) {
        syncChannel.removeEventListener("message", onMsg);
      }
    };
    syncCleanup = close;
    return close;
  }

  function setStepState(id, state) {
    const el = document.getElementById(id);
    if (!el) return;
    el.className = "flow-step" + (state ? " " + state : "");
  }

  function renderErrorBox(id, errText, state) {
    const el = document.getElementById(id);
    if (!el) return;
    const msg = String(errText || "").trim();
    if (!msg) {
      state.lastText = "";
      state.dismissedText = "";
      el.className = "notice err err-banner";
      el.style.display = "none";
      return;
    }
    state.lastText = msg;
    if (state.dismissedText === msg) {
      el.className = "notice err err-banner";
      el.style.display = "none";
      return;
    }
    el.className = "notice err err-banner open";
    el.style.display = "";
    if (el.dataset.msg !== msg) {
      el.dataset.msg = msg;
      el.innerHTML =
        '<span>' + esc(msg) + '</span>' +
        '<button type="button" class="err-close" aria-label="关闭">×</button>';
      const btn = el.querySelector(".err-close");
      if (btn) {
        btn.onclick = () => {
          state.dismissedText = msg;
          el.className = "notice err err-banner";
          el.style.display = "none";
        };
      }
    }
  }

  function dismissErrorBox(id, state) {
    if (state && state.lastText) {
      state.dismissedText = state.lastText;
    }
    const el = document.getElementById(id);
    if (el) {
      el.className = "notice err err-banner";
      el.style.display = "none";
    }
  }

  window.DVPN = {
    esc: esc,
    shortHex: shortHex,
    fmtNum: fmtNum,
    fmtCredits: fmtCredits,
    fmtCreditsDetail: fmtCreditsDetail,
    fmtBytes: fmtBytes,
    fmtTime: fmtTime,
    statePill: statePill,
    roleLabel: roleLabel,
    setStepState: setStepState,
    renderErrorBox: renderErrorBox,
    dismissErrorBox: dismissErrorBox,
    newRequestID: newRequestID,
    showToast: showToast,
    confirmAction: confirmAction,
    initSession: initSession,
    apiGet: apiGet,
    apiPost: apiPost,
    createRefreshScheduler: createRefreshScheduler,
    connectSSE: connectSSE,
    getActiveRunID: () => activeRunID,
    setActiveRunID: (id) => { activeRunID = id || ""; },
    getScope: () => currentScope,
  };
})();
