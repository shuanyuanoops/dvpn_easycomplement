(function () {
  "use strict";

  // Keep CSRF token strictly in JS memory (NEVER localStorage, URL, or DOM attributes).
  let csrfToken = "";
  let currentScope = "";
  let activeRunID = "";
  let sseConn = null;
  let toastTimer = null;

  window.addEventListener("beforeunload", function () {
    csrfToken = "";
    if (sseConn) {
      try { sseConn.close(); } catch (_) {}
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

  function fmtTime(iso) {
    if (!iso) return "未知";
    const d = new Date(iso);
    if (isNaN(d.getTime())) return String(iso);
    const diff = Math.max(0, Math.round((Date.now() - d.getTime()) / 1000));
    const clock = d.toLocaleTimeString();
    if (diff < 3) return clock + " (刚刚更新)";
    if (diff < 60) return clock + " (" + diff + "s 前)";
    return clock + " (" + Math.round(diff / 60) + "m 前)";
  }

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
    return '<span class="pill ' + cls + '">' + esc(s) + "</span>";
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
        '  <h3>需要角色访问令牌 (Strict Auth)</h3>' +
        '  <p id="dvpn-lm-desc"></p>' +
        '  <input type="password" id="dvpn-lm-token" placeholder="粘贴对应角色令牌（仅保留于内存）" style="width:100%" />' +
        '  <div id="dvpn-lm-err" class="muted" style="color:#b42318;margin-top:6px;"></div>' +
        '  <div class="modal-actions">' +
        '    <button type="button" class="primary" id="dvpn-lm-submit">登录该角色</button>' +
        '  </div>' +
        '</div>';
      document.body.appendChild(bd);
    }
    document.getElementById("dvpn-lm-desc").textContent = "目标角色作用域：" + scope + "。令牌不会写入 localStorage 或 URL。";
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
    return data;
  }

  // Unified single-flight + coalescing + visibility-aware refresh scheduler.
  // Prevents concurrent GET pile-ups, respects minIntervalMs, pauses non-forced
  // background refreshes while document.hidden is true, and performs one clean
  // sync when the tab returns to foreground.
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

  function connectSSE(url, onEvent, onStatus) {
    if (sseConn) {
      try { sseConn.close(); } catch (_) {}
    }
    let backoff = 1000;
    let closed = false;
    let openedOnce = false;

    function dispatch(evType, ev) {
      if (!onEvent) return;
      let parsed = null;
      if (ev && typeof ev.data === "string" && ev.data.length > 0) {
        try { parsed = JSON.parse(ev.data); } catch (_) { parsed = null; }
      }
      onEvent(evType, parsed, ev);
    }

    function open() {
      if (closed) return;
      if (onStatus) onStatus("CONNECTING", openedOnce);
      const es = new EventSource(url, { withCredentials: true });
      sseConn = es;
      es.onopen = function () {
        const isReconnect = openedOnce;
        openedOnce = true;
        backoff = 1000;
        if (onStatus) onStatus("CONNECTED", isReconnect);
      };
      es.onmessage = function (ev) {
        dispatch("message", ev);
      };
      [
        "process.state_changed",
        "client.circuit_state_changed",
        "client.meter_snapshot",
        "client.wallet_summary_changed",
        "relay.metrics_snapshot",
        "grant.state_changed",
        "receipt.batch_closed",
        "settlement.completed",
        "runtime.error",
      ].forEach(function (evType) {
        es.addEventListener(evType, function (ev) {
          dispatch(evType, ev);
        });
      });
      es.onerror = function () {
        try { es.close(); } catch (_) {}
        if (onStatus) onStatus("RECONNECTING", true);
        setTimeout(open, backoff);
        backoff = Math.min(backoff * 2, 10000);
      };
    }
    open();
    return function close() {
      closed = true;
      if (sseConn) {
        try { sseConn.close(); } catch (_) {}
      }
    };
  }

  window.DVPN = {
    esc: esc,
    shortHex: shortHex,
    fmtTime: fmtTime,
    statePill: statePill,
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
