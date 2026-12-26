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

  // ---------------------------------------------------------------------------
  // Universal Custom Dropdown Enhancer (replaces misaligned OS native <select> popups)
  // Zero innerHTML; keeps underlying <select> value, disabled, options & change events in sync.
  // ---------------------------------------------------------------------------
  const nativeSelectValDesc =
    typeof HTMLSelectElement !== "undefined"
      ? Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value")
      : null;

  let activeDropdown = null;

  function closeActiveDropdown(restoreFocus) {
    if (!activeDropdown) return;
    const cur = activeDropdown;
    activeDropdown = null;
    cur.wrapper.classList.remove("open");
    cur.btn.setAttribute("aria-expanded", "false");
    if (cur.menu.parentNode) cur.menu.parentNode.removeChild(cur.menu);
    if (restoreFocus && !cur.btn.disabled) {
      try { cur.btn.focus(); } catch (_) {}
    }
  }

  function positionMenu(btn, menu) {
    const rect = btn.getBoundingClientRect();
    const gap = 6;
    const margin = 10;
    const vw = window.innerWidth || document.documentElement.clientWidth || 1280;
    const vh = window.innerHeight || document.documentElement.clientHeight || 800;

    menu.style.minWidth = Math.round(rect.width) + "px";
    menu.style.maxWidth = Math.max(240, vw - margin * 2) + "px";
    menu.style.visibility = "hidden";
    menu.style.left = "0px";
    menu.style.top = "0px";
    if (!menu.parentNode) document.body.appendChild(menu);

    const mRect = menu.getBoundingClientRect();
    const menuW = Math.min(mRect.width, vw - margin * 2);
    const spaceBelow = vh - rect.bottom - margin;
    const spaceAbove = rect.top - margin;
    const openUp = spaceBelow < Math.min(mRect.height, 260) && spaceAbove > spaceBelow;

    let left = rect.left;
    if (left + menuW > vw - margin) {
      left = Math.max(margin, vw - margin - menuW);
    }
    if (left < margin) left = margin;

    const maxH = Math.max(120, Math.min(300, (openUp ? spaceAbove : spaceBelow) - gap));
    menu.style.maxHeight = Math.round(maxH) + "px";

    const finalH = Math.min(mRect.height, maxH);
    const top = openUp
      ? Math.max(margin, rect.top - gap - finalH)
      : Math.min(vh - margin - finalH, rect.bottom + gap);

    menu.style.left = Math.round(left) + "px";
    menu.style.top = Math.round(top) + "px";
    menu.classList.toggle("open-up", openUp);
    menu.style.visibility = "visible";
  }

  function enhanceSelect(sel) {
    if (!sel || sel.dataset.dvpnSelectEnhanced === "1") return;
    sel.dataset.dvpnSelectEnhanced = "1";

    const wrapper = document.createElement("span");
    wrapper.className = "dvpn-select";

    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "dvpn-select-btn";
    btn.setAttribute("aria-haspopup", "listbox");
    btn.setAttribute("aria-expanded", "false");
    if (sel.getAttribute("aria-label")) {
      btn.setAttribute("aria-label", sel.getAttribute("aria-label"));
    }
    if (sel.title) btn.title = sel.title;

    const textWrap = document.createElement("span");
    textWrap.className = "dvpn-select-text-wrap";
    const labelSpan = document.createElement("span");
    labelSpan.className = "dvpn-select-label";
    textWrap.appendChild(labelSpan);
    btn.appendChild(textWrap);

    const caret = document.createElement("span");
    caret.className = "dvpn-select-caret";
    caret.setAttribute("aria-hidden", "true");
    btn.appendChild(caret);

    const menu = document.createElement("div");
    menu.className = "dvpn-select-menu";
    menu.setAttribute("role", "listbox");

    const parent = sel.parentNode;
    if (!parent) return;
    parent.insertBefore(wrapper, sel);
    // Place custom trigger BEFORE native select so wrapping <label> targets our button cleanly.
    wrapper.appendChild(btn);
    wrapper.appendChild(sel);
    sel.classList.add("dvpn-select-native");
    sel.tabIndex = -1;
    sel.setAttribute("aria-hidden", "true");

    let focusedIdx = -1;

    function getNativeValue() {
      return nativeSelectValDesc ? nativeSelectValDesc.get.call(sel) : sel.value;
    }

    function setNativeValue(v) {
      if (nativeSelectValDesc) nativeSelectValDesc.set.call(sel, v);
      else sel.value = v;
    }

    function syncTrigger() {
      const idx = sel.selectedIndex;
      const opt = idx >= 0 && sel.options[idx] ? sel.options[idx] : null;
      labelSpan.textContent = opt ? opt.textContent : "";
      btn.disabled = !!sel.disabled;
      wrapper.hidden = !!sel.hidden;
      wrapper.classList.toggle("is-disabled", !!sel.disabled);

      // Keep invisible width sizers so inline selects never jump horizontally when switching options.
      const sizers = [labelSpan];
      for (let i = 0; i < sel.options.length; i++) {
        const s = document.createElement("span");
        s.className = "dvpn-select-sizer";
        s.setAttribute("aria-hidden", "true");
        s.textContent = sel.options[i].textContent || "";
        sizers.push(s);
      }
      textWrap.replaceChildren.apply(textWrap, sizers);
    }

    function highlightItem(idx) {
      const items = menu.querySelectorAll(".dvpn-select-opt");
      if (!items.length) return;
      if (idx < 0) idx = items.length - 1;
      if (idx >= items.length) idx = 0;
      focusedIdx = idx;
      for (let i = 0; i < items.length; i++) {
        items[i].classList.toggle("is-focused", i === idx);
      }
      try { items[idx].scrollIntoView({ block: "nearest" }); } catch (_) {}
    }

    function selectByIndex(idx) {
      const opt = sel.options[idx];
      if (!opt || opt.disabled) return;
      const prev = getNativeValue();
      setNativeValue(opt.value);
      syncTrigger();
      closeActiveDropdown(true);
      if (prev !== opt.value) {
        sel.dispatchEvent(new Event("input", { bubbles: true }));
        sel.dispatchEvent(new Event("change", { bubbles: true }));
      }
    }

    function renderMenu() {
      const curVal = getNativeValue();
      const frag = document.createDocumentFragment();
      focusedIdx = Math.max(0, sel.selectedIndex);
      for (let i = 0; i < sel.options.length; i++) {
        const opt = sel.options[i];
        const isSel = sel.selectedIndex === i && opt.value === curVal;
        const item = document.createElement("button");
        item.type = "button";
        item.className = "dvpn-select-opt" + (isSel ? " is-selected" : "");
        item.setAttribute("role", "option");
        item.setAttribute("aria-selected", isSel ? "true" : "false");
        if (opt.disabled) item.disabled = true;

        const txt = document.createElement("span");
        txt.className = "dvpn-select-opt-text";
        txt.textContent = opt.textContent || "";
        item.appendChild(txt);

        if (isSel) {
          const check = document.createElement("span");
          check.className = "dvpn-select-check";
          check.setAttribute("aria-hidden", "true");
          item.appendChild(check);
        }

        (function (optIndex) {
          item.addEventListener("mouseenter", function () { highlightItem(optIndex); });
          item.addEventListener("mousedown", function (e) {
            e.preventDefault();
            e.stopPropagation();
            selectByIndex(optIndex);
          });
        })(i);
        frag.appendChild(item);
      }
      menu.replaceChildren(frag);
    }

    function openMenu() {
      if (btn.disabled || sel.options.length === 0) return;
      if (activeDropdown && activeDropdown.sel === sel) {
        closeActiveDropdown(false);
        return;
      }
      closeActiveDropdown(false);
      renderMenu();
      wrapper.classList.add("open");
      btn.setAttribute("aria-expanded", "true");
      activeDropdown = { sel: sel, wrapper: wrapper, btn: btn, menu: menu };
      positionMenu(btn, menu);
      highlightItem(Math.max(0, sel.selectedIndex));
    }

    btn.addEventListener("click", function (e) {
      e.preventDefault();
      e.stopPropagation();
      openMenu();
    });

    btn.addEventListener("keydown", function (e) {
      if (e.key === "ArrowDown" || e.key === "ArrowUp") {
        e.preventDefault();
        if (!activeDropdown || activeDropdown.sel !== sel) {
          openMenu();
        } else {
          highlightItem(focusedIdx + (e.key === "ArrowDown" ? 1 : -1));
        }
      } else if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        if (activeDropdown && activeDropdown.sel === sel) {
          selectByIndex(focusedIdx >= 0 ? focusedIdx : Math.max(0, sel.selectedIndex));
        } else {
          openMenu();
        }
      } else if (e.key === "Escape") {
        if (activeDropdown && activeDropdown.sel === sel) {
          e.preventDefault();
          closeActiveDropdown(true);
        }
      }
    });

    // If a <label for="..."> explicitly focuses the hidden native select, redirect to custom trigger.
    sel.addEventListener("focus", function () {
      if (!btn.disabled) {
        try { btn.focus(); } catch (_) {}
      }
    });
    sel.addEventListener("change", syncTrigger);

    // Hook programmatic sel.value = "..." assignments so UI stays instantly synchronized.
    if (nativeSelectValDesc && nativeSelectValDesc.get && nativeSelectValDesc.set) {
      Object.defineProperty(sel, "value", {
        configurable: true,
        get: function () { return nativeSelectValDesc.get.call(sel); },
        set: function (v) {
          const prev = nativeSelectValDesc.get.call(sel);
          const prevIdx = sel.selectedIndex;
          nativeSelectValDesc.set.call(sel, v);
          if (prev !== nativeSelectValDesc.get.call(sel) || prevIdx !== sel.selectedIndex) syncTrigger();
        },
      });
    }

    // Watch dynamic option list replacements (e.g. sel-relay, sel-demo-user) and disabled attribute toggles.
    if (typeof MutationObserver !== "undefined") {
      const mo = new MutationObserver(function () {
        syncTrigger();
        if (activeDropdown && activeDropdown.sel === sel) {
          renderMenu();
          positionMenu(btn, menu);
        }
      });
      mo.observe(sel, { childList: true, subtree: true, attributes: true, attributeFilter: ["disabled", "selected", "hidden"] });
    }

    syncTrigger();
  }

  let customSelectsBound = false;

  function initCustomSelects(root) {
    if (!customSelectsBound && typeof document !== "undefined") {
      customSelectsBound = true;
      document.addEventListener("mousedown", function (e) {
        if (!activeDropdown) return;
        if (activeDropdown.wrapper.contains(e.target) || activeDropdown.menu.contains(e.target)) return;
        closeActiveDropdown(false);
      });
      document.addEventListener("keydown", function (e) {
        if (e.key === "Escape" && activeDropdown) {
          e.preventDefault();
          closeActiveDropdown(true);
        }
      });
      window.addEventListener("resize", function () { closeActiveDropdown(false); });
      window.addEventListener("scroll", function (e) {
        if (!activeDropdown) return;
        if (e.target && activeDropdown.menu.contains(e.target)) return;
        positionMenu(activeDropdown.btn, activeDropdown.menu);
      }, true);
    }
    const scope = root || document;
    const list = scope.querySelectorAll("select");
    for (let i = 0; i < list.length; i++) {
      enhanceSelect(list[i]);
    }
  }

  if (typeof document !== "undefined") {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", function () { initCustomSelects(document); });
    } else {
      initCustomSelects(document);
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
    initCustomSelects: initCustomSelects,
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
