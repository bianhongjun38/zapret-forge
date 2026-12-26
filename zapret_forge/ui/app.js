/* zapret-forge v3.0 — Native Desktop Motion Client
 * Strict DOM safety: zero innerHTML (Trusted Types + CSP nonce compliant).
 * Native WebView2 IPC bridge + QQ NT / Fluent 2 micro-interactions + 60fps Canvas telemetry.
 */
(() => {
  "use strict";

  const SVG_NS = "http://www.w3.org/2000/svg";
  const csrfToken = document.querySelector('meta[name="forge-token"]')?.getAttribute("content") || "";
  const hasNativeIpc = Boolean(window.ipc && typeof window.ipc.postMessage === "function");

  function postIpc(msg) {
    if (hasNativeIpc) {
      try { window.ipc.postMessage(msg); } catch {}
    }
  }

  const state = {
    overview: null,
    strategies: [],
    strategyFilter: "all",
    selectedStrategyId: "campus_syndata_badseq",
    selectedPacketSeq: null,
    lastBenchChain: [],
    privacyMode: true,
    navButtons: new Map(),
    waveHistory: [],
    displayedBestMs: null,
    cmdIndex: 0,
    cmdItems: [],
  };

  /* ---------------- Safe DOM / SVG Builders ---------------- */
  function el(tag, attrs = {}, children = []) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (v === undefined || v === null) continue;
      if (k === "className") node.className = v;
      else if (k === "text") node.textContent = String(v);
      else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2).toLowerCase(), v);
      else node.setAttribute(k, String(v));
    }
    for (const child of children) {
      if (child === null || child === undefined) continue;
      node.appendChild(typeof child === "string" ? document.createTextNode(child) : child);
    }
    return node;
  }

  function svgEl(tag, attrs = {}, text = null) {
    const node = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (v !== undefined && v !== null) node.setAttribute(k, String(v));
    }
    if (text !== null) node.textContent = String(text);
    return node;
  }

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function truncate(str, maxLen) {
    const s = String(str || "");
    return s.length > maxLen ? s.slice(0, maxLen - 1) + "…" : s;
  }

  /* ---------------- Sonner-Style Stacked Spring Toasts ---------------- */
  function showToast(msg, tone = "info") {
    const stack = document.getElementById("toast-stack");
    if (!stack) return;
    while (stack.children.length >= 4) {
      stack.firstChild.remove();
    }
    const item = el("div", { className: `toast-item tone-${tone}` }, [
      el("span", { className: "toast-dot", "aria-hidden": "true" }),
      el("span", { text: msg }),
      el("span", { className: "toast-bar-line", "aria-hidden": "true" }),
    ]);
    stack.appendChild(item);

    let timer = setTimeout(dismiss, 3600);
    item.addEventListener("pointerenter", () => clearTimeout(timer));
    item.addEventListener("pointerleave", () => { timer = setTimeout(dismiss, 1800); });
    item.addEventListener("click", dismiss);

    function dismiss() {
      if (item.classList.contains("leaving")) return;
      item.classList.add("leaving");
      setTimeout(() => item.remove(), 240);
    }
  }

  /* ---------------- API Helpers ---------------- */
  async function apiGet(path) {
    const res = await fetch(path, { credentials: "same-origin" });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  async function apiPost(path, body = {}) {
    const res = await fetch(path, {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        "X-Forge-Token": csrfToken,
      },
      body: JSON.stringify(body),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  function setBusy(btn, busy) {
    if (!btn) return;
    btn.classList.toggle("is-busy", busy);
    btn.disabled = busy;
  }

  async function pollJob(jobName, onDone, btn = null) {
    try {
      for (let i = 0; i < 90; i++) {
        await new Promise((r) => setTimeout(r, 700));
        const { jobs } = await apiGet("/api/jobs");
        const job = jobs?.[jobName];
        if (!job) break;
        if (job.status === "done") {
          await onDone(job.result);
          return;
        }
        if (job.status === "error") {
          showToast(`任务失败: ${job.error}`, "err");
          return;
        }
      }
      showToast(`任务 ${jobName} 等待超时，请稍后刷新`, "warn");
    } finally {
      setBusy(btn, false);
    }
  }

  /* ---------------- Native Desktop Window Controls & Dragging ---------------- */
  function initDesktopChrome() {
    if (hasNativeIpc) {
      const winCtrls = document.getElementById("win-controls");
      if (winCtrls) winCtrls.hidden = false;

      document.getElementById("win-min")?.addEventListener("click", () => postIpc("win:minimize"));
      document.getElementById("win-max")?.addEventListener("click", () => postIpc("win:maximize"));
      document.getElementById("win-close")?.addEventListener("click", () => postIpc("win:hide"));

      const tb = document.getElementById("titlebar");
      tb?.addEventListener("mousedown", (e) => {
        if (e.button !== 0) return;
        if (e.target.closest("button, input, label, a, select")) return;
        if (e.target.closest('[data-drag="true"]')) {
          if (e.detail === 2) postIpc("win:maximize");
          else postIpc("win:drag");
        }
      });

      // Native desktop feel: suppress browser right-click menu on non-editable UI chrome
      document.addEventListener("contextmenu", (e) => {
        if (!e.target.closest("input, textarea, pre, code")) {
          e.preventDefault();
        }
      });
    }

    // Sidebar collapse toggle
    const rail = document.getElementById("nav-rail");
    document.getElementById("btn-collapse-rail")?.addEventListener("click", () => {
      rail?.classList.toggle("collapsed");
      setTimeout(syncNavIndicator, 340);
    });

    // Motion pause/resume toggle (WCAG 2.2.2)
    const motionBtn = document.getElementById("btn-hero-motion");
    motionBtn?.addEventListener("click", () => {
      const paused = document.body.classList.toggle("motion-paused");
      motionBtn.textContent = paused ? "恢复动效" : "暂停动效";
    });

    // Fluent 2 Reveal Spotlight pointer tracking (rAF throttled)
    let rafId = 0;
    let lastEv = null;
    document.addEventListener("pointermove", (e) => {
      lastEv = e;
      if (rafId) return;
      rafId = requestAnimationFrame(() => {
        rafId = 0;
        const ev = lastEv;
        if (!ev) return;
        const card = ev.target?.closest?.(".spotlight-card");
        if (!card) return;
        const rect = card.getBoundingClientRect();
        card.style.setProperty("--mx", `${ev.clientX - rect.left}px`);
        card.style.setProperty("--my", `${ev.clientY - rect.top}px`);
      });
    }, { passive: true });
  }

  /* ---------------- Circular-Wipe Theme Toggle (Modern Web Guidance) ---------------- */
  function getEffectiveScheme() {
    const meta = document.querySelector('meta[name="color-scheme"]')?.content || "light dark";
    if (meta === "dark" || meta === "light") return meta;
    return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  }

  function syncNativeTheme() {
    const eff = getEffectiveScheme();
    postIpc(eff === "dark" ? "theme:dark" : "theme:light");
    drawLatencyWave();
  }

  function initTheme() {
    const btn = document.getElementById("btn-theme");
    const meta = document.querySelector('meta[name="color-scheme"]');
    syncNativeTheme();

    window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", syncNativeTheme);

    btn?.addEventListener("click", (e) => {
      const sys = window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
      const cur = getEffectiveScheme();
      const target = cur === "dark" ? "light" : "dark";

      const applyScheme = () => {
        if (target === sys) {
          try { localStorage.removeItem("color-scheme"); } catch {}
          meta.content = "light dark";
        } else {
          try { localStorage.setItem("color-scheme", target); } catch {}
          meta.content = target;
        }
        syncNativeTheme();
      };

      const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      if (!document.startViewTransition || reduced) {
        applyScheme();
        return;
      }

      const rect = btn.getBoundingClientRect();
      const x = e.clientX || (rect.left + rect.width / 2);
      const y = e.clientY || (rect.top + rect.height / 2);
      const maxR = Math.hypot(Math.max(x, innerWidth - x), Math.max(y, innerHeight - y)) + 24;
      const root = document.documentElement;
      root.style.setProperty("--tx", `${x}px`);
      root.style.setProperty("--ty", `${y}px`);
      root.style.setProperty("--tr", `${Math.ceil(maxR)}px`);
      root.classList.add("theme-transition");

      const vt = document.startViewTransition(() => applyScheme());
      vt.finished.finally(() => root.classList.remove("theme-transition"));
    });
  }

  /* ---------------- QQ NT Sliding Indicator Tabs + Staggered Entry ---------------- */
  let activateTabById = () => {};

  function syncNavIndicator() {
    const indicator = document.getElementById("nav-indicator");
    const active = document.querySelector('#main-tablist .nav-item[aria-selected="true"]');
    if (!indicator || !active) return;
    indicator.style.transform = `translateY(${active.offsetTop}px)`;
    indicator.style.height = `${active.offsetHeight}px`;
  }

  function applyStaggerFallback(panel) {
    if (CSS.supports("animation-delay: calc(sibling-index() * 0.1s)")) return;
    panel.querySelectorAll(".stagger-item").forEach((node, idx) => {
      node.style.setProperty("--sibling-index", String(idx));
    });
  }

  function initTabs() {
    const tablist = document.getElementById("main-tablist");
    const tabs = Array.from(tablist.querySelectorAll('[role="tab"]'));
    const panels = tabs.map((t) => document.getElementById(t.dataset.panel));

    function activate(tab, moveFocus = false) {
      const stage = document.getElementById("stage");
      for (let i = 0; i < tabs.length; i++) {
        const active = tabs[i] === tab;
        tabs[i].setAttribute("aria-selected", active ? "true" : "false");
        tabs[i].tabIndex = active ? 0 : -1;
        if (active) {
          panels[i].removeAttribute("hidden");
          panels[i].classList.remove("panel-entering");
          applyStaggerFallback(panels[i]);
          void panels[i].offsetWidth;
          panels[i].classList.add("panel-entering");
          if (panels[i].id === "panel-overview") {
            requestAnimationFrame(drawLatencyWave);
          }
        } else {
          panels[i].hidden = "until-found";
          panels[i].classList.remove("panel-entering");
        }
      }
      syncNavIndicator();
      if (stage) stage.scrollTop = 0;
      if (moveFocus) tab.focus({ preventScroll: true });
    }

    activateTabById = (id) => {
      const t = document.getElementById(id);
      if (t) activate(t, false);
    };

    tabs.forEach((tab) => {
      tab.addEventListener("click", () => activate(tab, false));
      tab.addEventListener("keydown", (e) => {
        const idx = tabs.indexOf(tab);
        if (e.key === "ArrowDown" || e.key === "ArrowRight") { e.preventDefault(); activate(tabs[(idx + 1) % tabs.length], true); }
        else if (e.key === "ArrowUp" || e.key === "ArrowLeft") { e.preventDefault(); activate(tabs[(idx - 1 + tabs.length) % tabs.length], true); }
        else if (e.key === "Home") { e.preventDefault(); activate(tabs[0], true); }
        else if (e.key === "End") { e.preventDefault(); activate(tabs[tabs.length - 1], true); }
      });
    });

    panels.forEach((panel, i) => {
      panel.addEventListener("beforematch", () => activate(tabs[i], false));
    });

    requestAnimationFrame(() => {
      syncNavIndicator();
      panels[0].classList.add("panel-entering");
      applyStaggerFallback(panels[0]);
    });
    window.addEventListener("resize", syncNavIndicator);
  }

  /* ---------------- Animated Odometer Counter ---------------- */
  function animateNumber(node, targetVal) {
    if (!node || !Number.isFinite(targetVal)) return;
    const from = Number.isFinite(state.displayedBestMs) ? state.displayedBestMs : targetVal;
    state.displayedBestMs = targetVal;
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches || Math.abs(from - targetVal) < 1) {
      node.textContent = String(Math.round(targetVal));
      return;
    }
    const t0 = performance.now();
    const dur = 420;
    function step(now) {
      const p = Math.min(1, (now - t0) / dur);
      const eased = 1 - Math.pow(1 - p, 3);
      node.textContent = String(Math.round(from + (targetVal - from) * eased));
      if (p < 1) requestAnimationFrame(step);
    }
    requestAnimationFrame(step);
  }

  /* ---------------- 60fps Canvas Latency Waveform ---------------- */
  function pushWaveSample(ms) {
    if (!Number.isFinite(ms) || ms <= 0) return;
    if (!state.waveHistory.length) {
      // Seed clean flat baseline before real samples stream in
      for (let i = 0; i < 12; i++) {
        state.waveHistory.push(Math.max(15, ms + Math.sin(i * 0.7) * Math.min(8, ms * 0.04)));
      }
    }
    state.waveHistory.push(ms);
    if (state.waveHistory.length > 26) state.waveHistory.shift();
  }

  function drawLatencyWave() {
    const canvas = document.getElementById("latency-wave");
    if (!canvas) return;
    const rect = canvas.getBoundingClientRect();
    if (rect.width < 20 || rect.height < 20) return;

    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = Math.round(rect.width * dpr);
    canvas.height = Math.round(rect.height * dpr);
    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    ctx.scale(dpr, dpr);

    const w = rect.width;
    const h = rect.height;
    const isDark = getEffectiveScheme() === "dark";
    const accent = isDark ? "#2e9bff" : "#0088ff";
    const accentArea = isDark ? "rgba(46, 155, 255, 0.24)" : "rgba(0, 136, 255, 0.20)";
    const accentHalo = isDark ? "rgba(46, 155, 255, 0.28)" : "rgba(0, 136, 255, 0.22)";
    const border = isDark ? "rgba(255, 255, 255, 0.08)" : "rgba(15, 23, 42, 0.08)";
    const text3 = isDark ? "#9ea7b8" : "#4e5969";

    ctx.clearRect(0, 0, w, h);

    // Subtle horizontal grid lines
    ctx.strokeStyle = border;
    ctx.lineWidth = 1;
    ctx.setLineDash([3, 4]);
    for (const frac of [0.25, 0.55, 0.85]) {
      const y = Math.round(h * frac) + 0.5;
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.lineTo(w, y);
      ctx.stroke();
    }
    ctx.setLineDash([]);

    const pts = state.waveHistory;
    if (pts.length < 2) {
      ctx.fillStyle = text3;
      ctx.font = "12px 'Segoe UI Variable Text', 'Microsoft YaHei UI', system-ui, sans-serif";
      ctx.fillText("等待实时探针采样…", 10, h / 2 + 4);
      return;
    }

    const minV = Math.max(0, Math.min(...pts) * 0.78);
    const maxV = Math.max(minV + 40, Math.max(...pts) * 1.18);
    const padY = 10;
    const usableH = h - padY * 2;
    const stepX = (w - 14) / (pts.length - 1);

    const coords = pts.map((v, i) => ({
      x: 5 + i * stepX,
      y: padY + usableH * (1 - (v - minV) / (maxV - minV)),
    }));

    // Smooth quadratic spline path
    const buildCurve = () => {
      ctx.beginPath();
      ctx.moveTo(coords[0].x, coords[0].y);
      for (let i = 0; i < coords.length - 1; i++) {
        const p0 = coords[i];
        const p1 = coords[i + 1];
        const mx = (p0.x + p1.x) / 2;
        const my = (p0.y + p1.y) / 2;
        ctx.quadraticCurveTo(p0.x, p0.y, mx, my);
      }
      const last = coords[coords.length - 1];
      ctx.lineTo(last.x, last.y);
    };

    // Gradient area fill
    buildCurve();
    const last = coords[coords.length - 1];
    ctx.lineTo(last.x, h);
    ctx.lineTo(coords[0].x, h);
    ctx.closePath();
    const grad = ctx.createLinearGradient(0, 0, 0, h);
    grad.addColorStop(0, accentArea);
    grad.addColorStop(1, "rgba(0, 136, 255, 0)");
    ctx.fillStyle = grad;
    ctx.fill();

    // Crisp luminous stroke
    buildCurve();
    ctx.strokeStyle = accent;
    ctx.lineWidth = 2.4;
    ctx.lineJoin = "round";
    ctx.lineCap = "round";
    ctx.stroke();

    // Live terminal dot + halo
    ctx.beginPath();
    ctx.arc(last.x, last.y, 7, 0, Math.PI * 2);
    ctx.fillStyle = accentHalo;
    ctx.fill();
    ctx.beginPath();
    ctx.arc(last.x, last.y, 3.5, 0, Math.PI * 2);
    ctx.fillStyle = accent;
    ctx.fill();
  }

  /* ---------------- Overview Render ---------------- */
  function renderOverview(ov) {
    document.getElementById("app-version").textContent = `v${ov.version}`;

    // Sidebar physical NIC card
    const nicEl = document.getElementById("pill-nic");
    const nicDot = document.getElementById("rail-nic-dot");
    nicEl.textContent = ov.physical_source_ip || "未检测到网卡";
    nicDot.className = `dot-badge ${ov.physical_source_ip ? "tone-ok" : "tone-warn"}`;

    // Privilege button
    const admBtn = document.getElementById("pill-admin");
    const admLbl = document.getElementById("admin-label");
    admBtn.className = `priv-pill ${ov.is_admin ? "tone-ok" : "tone-warn"}`;
    admLbl.textContent = ov.is_admin ? "管理员权限" : "普通权限 · 点此提权";

    const tel = ov.telemetry;
    const leg = ov.legacy_winws;
    const bnd = ov.boundary?.summary;
    const legTargets = leg?.targets ? Object.entries(leg.targets) : [];
    const legOk = legTargets.filter(([, v]) => v.state === "OK").length;
    const legTot = legTargets.length;

    const dState = ov.daemon_state || (tel?.state) || (leg ? "COEXIST" : "STANDBY");
    const isCoexist = dState === "COEXIST" || (!ov.daemon_running && Boolean(leg));
    const isHealthy = dState === "HEALTHY" || (isCoexist && legTot > 0 && legOk === legTot);

    // Titlebar live pill + Hero Orb
    const tbPill = document.getElementById("tb-state-pill");
    const tbTxt = document.getElementById("tb-state-text");
    const heroOrb = document.getElementById("hero-shield-orb");
    const heroTitle = document.getElementById("hero-title");
    const heroSub = document.getElementById("hero-sub");
    const heroChip = document.getElementById("hero-mode-chip");
    const railSub = document.getElementById("rail-sub-line");
    const badgeOv = document.getElementById("badge-overview");
    const daemonBtn = document.getElementById("btn-daemon-toggle");
    const daemonLbl = document.getElementById("daemon-toggle-label");

    if (ov.daemon_running) {
      tbPill.className = `live-chip ${isHealthy ? "tone-ok" : "tone-warn"}`;
      tbTxt.textContent = `独立守护 · ${dState}`;
      heroOrb.dataset.tone = isHealthy ? "ok" : "warn";
      heroChip.textContent = "独立守护模式 · Rust 托盘接管";
      heroTitle.textContent = isHealthy ? "抗 DPI 多引擎运行正常" : `守护状态: ${dState}`;
      heroSub.textContent = `当前策略 ${ov.config.active_strategy} · circular 轮换已${ov.config.circular_enabled ? "启用" : "关闭"}`;
      railSub.textContent = `独立守护 · ${dState}`;
      badgeOv.textContent = "LIVE";
      daemonBtn.className = "btn btn-soft btn-full tone-ok";
      daemonLbl.textContent = "停止后台守护";
    } else if (isCoexist) {
      tbPill.className = "live-chip tone-coexist";
      tbTxt.textContent = `联动共存 · ${legOk}/${legTot} OK`;
      heroOrb.dataset.tone = "coexist";
      heroChip.textContent = `与 winws-dpi-shield ${leg?.version || ""} 零冲突共存`;
      heroTitle.textContent = legOk === legTot && legTot > 0 ? "双项目联动守护稳定运行" : `联动监控异常 (${legOk}/${legTot})`;
      heroSub.textContent = `外部 ${leg?.engine || "winws2"} 正在守护 · 轮换 ${leg?.rotations ?? 0} 次 · 最近心跳 ${leg?.updated_at || "-"}`;
      railSub.textContent = `联动 ${leg?.engine || "winws2"} · ${legOk}/${legTot} OK`;
      badgeOv.textContent = legTot ? `${legOk}/${legTot}` : "联动";
      daemonBtn.className = "btn btn-soft btn-full tone-coexist";
      daemonLbl.textContent = "共存监控模式";
    } else {
      tbPill.className = "live-chip";
      tbTxt.textContent = "待机模式";
      heroOrb.dataset.tone = "standby";
      heroChip.textContent = "控制台待机 · 按需启动";
      heroTitle.textContent = "就绪 — 可随时启动或压测";
      heroSub.textContent = "支持策略可视化模拟、6 维网络边界测绘与隔离策略寻优";
      railSub.textContent = "控制台待机";
      badgeOv.textContent = "";
      daemonBtn.className = "btn btn-soft btn-full";
      daemonLbl.textContent = "启动后台守护";
    }

    // Live Canary Latency Waveform & Strip
    const strip = document.getElementById("hero-canary-strip");
    clear(strip);
    const msSamples = [];
    for (const [k, v] of legTargets) {
      const ok = v.state === "OK";
      if (ok && Number.isFinite(Number(v.ms))) msSamples.push(Number(v.ms));
      strip.appendChild(el("span", { className: `canary-pill ${ok ? "" : "bad"}` }, [
        el("span", { className: "c-dot", "aria-hidden": "true" }),
        el("span", { text: k }),
        el("span", { className: "c-ms", text: v.ms != null ? `${v.ms}ms` : v.state }),
      ]));
    }
    if (!legTargets.length && ov.selfcheck?.checks) {
      const liveStage = ov.selfcheck.checks.find((c) => c.stage === "live_canaries");
      if (liveStage?.byedpi_orthogonal?.rtt_ms) msSamples.push(liveStage.byedpi_orthogonal.rtt_ms);
    }
    if (msSamples.length) {
      const best = Math.min(...msSamples);
      animateNumber(document.getElementById("hero-best-ms"), best);
      document.getElementById("wave-meta").textContent = `最低 ${Math.round(best)}ms · ${legTargets.length} 探针实时采样`;
      pushWaveSample(best);
      drawLatencyWave();
    }

    // 4 KPI Bento Cards
    const kpis = document.getElementById("overview-kpis");
    clear(kpis);
    const cfCount = ov.cf_pool?.pool?.length || 0;
    const snapCount = ov.snapshots?.length || 0;
    document.getElementById("badge-cf").textContent = cfCount ? String(cfCount) : "";

    const cards = [
      {
        label: "当前默认策略",
        val: ov.config.active_strategy,
        sub: ov.config.circular_enabled
          ? `内核 circular 已启用（${(ov.config.circular?.strategies || []).length} 条自动轮换）`
          : "单策略固定模式",
        tone: "tone-accent",
      },
      {
        label: "6 维网络边界",
        val: bnd ? `${bnd.udp_class}` : "未测绘",
        sub: bnd ? `ICMP: ${bnd.icmp_class} · Fake TTL=${bnd.recommended_fake_ttl}` : "前往「网络边界」5 秒精准识别",
        tone: bnd?.udp_class === "UDP_OPEN" ? "tone-ok" : (bnd ? "tone-warn" : ""),
      },
      {
        label: "CF 优选节点池",
        val: `${cfCount} 个可用 IP`,
        sub: ov.cf_pool?.updated_at ? `更新于 ${ov.cf_pool.updated_at}` : "支持 /16 与 /24 多子网离散优选",
        tone: cfCount > 0 ? "tone-ok" : "",
      },
      {
        label: "原子回滚快照",
        val: `${snapCount} 个历史版本`,
        sub: "每次改配置自动留存，支持秒级回滚",
        tone: "",
      },
    ];
    for (const c of cards) {
      kpis.appendChild(el("div", { className: "kpi-card spotlight-card" }, [
        el("div", { className: "kpi-label", text: c.label }),
        el("div", { className: `kpi-val ${c.tone}`, text: c.val }),
        el("div", { className: "kpi-sub", text: c.sub }),
      ]));
    }

    // Engine Matrix
    const circBadge = document.getElementById("circular-badge");
    circBadge.textContent = ov.config.circular_enabled ? "Lua circular: ON" : "Lua circular: OFF";
    circBadge.className = `badge ${ov.config.circular_enabled ? "tone-ok" : ""}`;

    const engList = document.getElementById("engines-list");
    clear(engList);
    const procMap = ov.running_processes || {};
    const engDefs = [
      ["winws2", "winws2.exe · zapret2 Lua 内核", "winws2.exe"],
      ["winws", "winws.exe · zapret v72 降级内核", "winws.exe"],
      ["byedpi", "ciadpi.exe · ByeDPI L7 正交代理", "ciadpi.exe"],
      ["spoofdpi", "spoofdpi.exe · SpoofDPI Go 备用", "spoofdpi.exe"],
    ];
    for (const [key, label, img] of engDefs) {
      const info = ov.engines_available?.[key] || {};
      const procs = procMap[img] || [];
      const runningTxt = procs.length ? `运行中 · ${procs.map((p) => p.pid).join(",")}` : "未运行";
      engList.appendChild(el("div", { className: "engine-row" }, [
        el("div", {}, [
          el("strong", { text: label }),
          el("div", { className: "muted", text: info.exe || "" }),
        ]),
        el("div", { className: "pill-row" }, [
          el("span", { className: `pill ${info.available ? "tone-ok" : "tone-warn"}`, text: info.available ? "就绪" : "未放置" }),
          el("span", { className: `pill ${procs.length ? "tone-ok" : ""}`, text: runningTxt }),
        ]),
      ]));
    }

    // Kernel Rotations & Self-Check Summary
    const events = tel?.kernel_rotations || [];
    document.getElementById("rot-count-badge").textContent = `${events.length} 次`;
    const rotBox = document.getElementById("kernel-rotations");
    rotBox.textContent = events.length
      ? events.map((e) => `[${e.ts}] host=${e.host} 策略 ${e.from} → ${e.to}/${e.total}`).join("\n")
      : "暂无内核级轮换事件（当前通道稳定，无丢包/RST 触发切换）。";

    const scWrap = document.getElementById("selfcheck-summary");
    clear(scWrap);
    const sc = ov.selfcheck;
    if (sc && Array.isArray(sc.checks)) {
      for (const item of sc.checks) {
        const detail = item.stage === "live_canaries"
          ? `金丝雀 ${item.passed}/${item.total} OK${item.byedpi_orthogonal ? ` · ByeDPI ${item.byedpi_orthogonal.ok ? item.byedpi_orthogonal.rtt_ms + "ms" : "FAIL"}` : ""}`
          : item.stage === "crlf_bridge_selftest"
            ? (item.result?.ok ? `200 OK · ${item.result.colo} · ${item.result.rtt_ms}ms` : (item.result?.error || "SKIP"))
            : item.stage === "network_boundary"
              ? `${item.summary?.udp_class} / ${item.summary?.icmp_class} · Fake TTL=${item.summary?.recommended_fake_ttl}`
              : item.stage === "compiler_dryrun"
                ? `winws2 (${item.details?.winws2_arg_count || 0} args)`
                : item.stage;
        scWrap.appendChild(el("div", { className: "engine-row" }, [
          el("div", {}, [el("strong", { text: item.stage }), el("div", { className: "muted", text: detail })]),
          el("span", { className: `pill ${item.ok ? "tone-ok" : "tone-err"}`, text: item.ok ? "PASS" : "FAIL" }),
        ]));
      }
    } else {
      scWrap.appendChild(el("div", { className: "muted", text: "点击上方「全链路自检」对配置、二进制、金丝雀、CRLF 桥接与 6 维网络边界执行完整验活。" }));
    }

    const preview = document.getElementById("compiled-preview");
    preview.textContent = ov.compile_error ? `编译提示: ${ov.compile_error}` : `winws2.exe ${ov.compiled_winws2_preview}`;
  }

  /* ---------------- Interactive Animated 3-Lane SVG Packet Flow Engine ---------------- */
  function renderPacketFlowSvg(flow) {
    const wrap = document.getElementById("viz-canvas-wrap");
    clear(wrap);
    const packets = flow.packets || [];
    const rowH = 60;
    const headerH = 54;
    const width = 880;
    const height = headerH + Math.max(1, packets.length) * rowH + 18;

    const svg = svgEl("svg", {
      viewBox: `0 0 ${width} ${height}`,
      preserveAspectRatio: "xMidYMin meet",
      role: "img",
      "aria-label": `${flow.strategy_id} 动态报文发送时序模拟`,
    });

    const lanes = [
      { x: 105, label: "本机 winws2", color: "var(--accent)" },
      { x: 455, label: "校园网 / ISP DPI 中间盒", color: "var(--warn)" },
      { x: 775, label: "目标服务器 / VPS", color: "var(--ok)" },
    ];
    for (const lane of lanes) {
      svg.appendChild(svgEl("rect", {
        x: lane.x - 90, y: 8, width: 180, height: 32, rx: 10,
        fill: "var(--bg-surface)", stroke: lane.color, "stroke-width": 1.5,
      }));
      svg.appendChild(svgEl("text", {
        x: lane.x, y: 28, "text-anchor": "middle",
        fill: "var(--text)", "font-size": 12.5, "font-weight": 700,
      }, lane.label));
      svg.appendChild(svgEl("line", {
        x1: lane.x, y1: 42, x2: lane.x, y2: height - 8,
        stroke: "var(--border-strong)", "stroke-dasharray": "4 5", "stroke-width": 1.2,
      }));
    }

    packets.forEach((pkt, idx) => {
      const y = headerH + idx * rowH + 26;
      const isFake = pkt.kind === "fake";
      const isMeta = pkt.kind === "meta";
      const color = isFake ? "var(--fake)" : (pkt.kind === "oob" ? "var(--warn)" : (pkt.kind === "syn" ? "var(--accent)" : "var(--ok)"));

      const g = svgEl("g", { class: "viz-pkt-row" });
      g.addEventListener("click", () => {
        state.selectedPacketSeq = pkt.seq;
        highlightInspector(pkt.seq);
      });

      if (isMeta) {
        g.appendChild(svgEl("rect", {
          class: "pkt-box",
          x: 24, y: y - 16, width: 356, height: 30, rx: 8,
          fill: "var(--bg-surface)", stroke: "var(--teal)", "stroke-dasharray": "4 3", "stroke-width": 1.4,
        }));
        g.appendChild(svgEl("text", {
          x: 36, y: y + 3, fill: "var(--text)", "font-size": 11.5, "font-weight": 700,
        }, truncate(`#${pkt.seq} [${pkt.flags}] ${pkt.label}`, 42)));
        g.appendChild(svgEl("text", {
          x: 396, y: y + 3, fill: "var(--text-2)", "font-size": 11,
        }, truncate(pkt.detail, 54)));
        svg.appendChild(g);
        return;
      }

      const startX = 112;
      const endX = pkt.dropped_before_server ? 575 : 764;
      const travel = endX - startX;
      const dur = `${(2.1 + (idx % 3) * 0.25).toFixed(2)}s`;
      const delay = `${(idx * 0.32).toFixed(2)}s`;

      // Base wire track
      g.appendChild(svgEl("line", {
        x1: startX, y1: y, x2: endX, y2: y,
        stroke: color, "stroke-opacity": 0.45, "stroke-width": isFake ? 2 : 2.3,
        "stroke-dasharray": isFake ? "7 4" : "none",
      }));

      // Animated traveling packet capsule (GPU transform)
      const pulse = svgEl("rect", {
        class: "pkt-pulse",
        x: startX - 9, y: y - 4, width: 18, height: 8, rx: 4,
        fill: color,
      });
      pulse.style.setProperty("--travel", `${travel}px`);
      pulse.style.setProperty("--dur", dur);
      pulse.style.setProperty("--delay", delay);
      g.appendChild(pulse);

      // Endpoint badge / arrowhead
      if (pkt.dropped_before_server) {
        g.appendChild(svgEl("rect", {
          x: endX + 8, y: y - 12, width: 118, height: 24, rx: 7,
          fill: "var(--err-soft)", stroke: "var(--err)", "stroke-width": 1,
        }));
        g.appendChild(svgEl("text", {
          x: endX + 67, y: y + 4, "text-anchor": "middle",
          fill: "var(--err)", "font-size": 11, "font-weight": 700,
        }, "✕ 抵达前丢弃"));
      } else {
        g.appendChild(svgEl("polygon", {
          points: `${endX + 4},${y} ${endX - 7},${y - 5} ${endX - 7},${y + 5}`,
          fill: color,
        }));
        g.appendChild(svgEl("circle", { cx: 775, cy: y, r: 4.5, fill: "var(--ok)" }));
      }

      // DPI middlebox node + shockwave ring for Fake decoys
      if (isFake) {
        const shock = svgEl("circle", {
          class: "dpi-shock",
          cx: 455, cy: y, r: 6,
          fill: "none", stroke: "var(--fake)", "stroke-width": 1.8,
        });
        shock.style.setProperty("--dur", dur);
        shock.style.setProperty("--delay", delay);
        g.appendChild(shock);
      }
      g.appendChild(svgEl("circle", {
        cx: 455, cy: y, r: 4.8,
        fill: isFake ? "var(--fake)" : "var(--bg-surface)",
        stroke: color, "stroke-width": 2,
      }));

      // Packet Pill
      g.appendChild(svgEl("rect", {
        class: "pkt-box",
        x: 122, y: y - 17, width: 312, height: 25, rx: 7,
        fill: "var(--bg-surface)", stroke: color, "stroke-width": 1.3,
      }));
      g.appendChild(svgEl("text", {
        x: 132, y: y - 1, fill: "var(--text)", "font-size": 11.2, "font-weight": 700,
      }, truncate(`#${pkt.seq} [${pkt.flags}] ${pkt.label}`, 36)));

      const foolTxt = (pkt.fooling && pkt.fooling.length) ? pkt.fooling.join(" · ") : pkt.detail;
      g.appendChild(svgEl("text", {
        x: 124, y: y + 22, fill: "var(--text-3)", "font-size": 10.5,
      }, truncate(foolTxt, 56)));

      svg.appendChild(g);
    });

    wrap.appendChild(svg);
  }

  function highlightInspector(seq) {
    document.querySelectorAll("#packet-inspector .pkt-card").forEach((c) => {
      c.classList.toggle("active", Number(c.dataset.seq) === seq);
    });
  }

  function renderPacketInspector(flow) {
    const grid = document.getElementById("packet-inspector");
    clear(grid);
    for (const pkt of flow.packets || []) {
      grid.appendChild(el("div", {
        className: `pkt-card kind-${pkt.kind}`,
        "data-seq": pkt.seq,
        onClick: () => {
          state.selectedPacketSeq = pkt.seq;
          highlightInspector(pkt.seq);
        },
      }, [
        el("div", { className: "pkt-card-head" }, [
          el("span", { text: `#${pkt.seq} ${pkt.label}` }),
          el("span", { className: "pill", text: pkt.flags }),
        ]),
        el("div", { className: "pkt-card-line", text: `DPI 视角: ${pkt.dpi_sees}` }),
        el("div", { className: "pkt-card-line", text: `服务端: ${pkt.server_sees}` }),
      ]));
    }
  }

  function buildStrategyList() {
    const nav = document.getElementById("strategy-list");
    const prevScroll = nav.scrollTop;
    clear(nav);
    state.navButtons.clear();

    const filtered = state.strategies.filter((s) => {
      if (state.strategyFilter === "all") return true;
      if (state.strategyFilter === "tls") return s.transport === "tcp" && s.protocols.includes("tls");
      if (state.strategyFilter === "nontls") return s.transport === "tcp" && (s.protocols.includes("unknown") || s.protocols.includes("http"));
      if (state.strategyFilter === "udp") return s.transport === "udp";
      return true;
    });

    document.getElementById("strategy-count").textContent = `${filtered.length}/${state.strategies.length}`;
    document.getElementById("badge-strategies").textContent = String(state.strategies.length);

    if (filtered.length && !filtered.some((s) => s.id === state.selectedStrategyId)) {
      state.selectedStrategyId = filtered[0].id;
    }

    for (const s of filtered) {
      const btn = el("button", {
        type: "button",
        role: "option",
        className: "strategy-item",
        "aria-selected": s.id === state.selectedStrategyId ? "true" : "false",
        onClick: () => selectStrategy(s.id),
      }, [
        el("div", { className: "strategy-item-title", text: s.name }),
        el("div", { className: "strategy-item-meta" }, [
          el("span", { className: "origin-tag", text: s.origin }),
          el("span", { text: `${s.transport.toUpperCase()} · ${s.protocols.join("/")}` }),
        ]),
      ]);
      state.navButtons.set(s.id, btn);
      nav.appendChild(btn);
    }
    nav.scrollTop = prevScroll;
    renderSelectedStrategyDetail();
  }

  function selectStrategy(strategyId) {
    if (state.selectedStrategyId === strategyId) return;
    state.selectedStrategyId = strategyId;
    state.selectedPacketSeq = null;
    for (const [id, btn] of state.navButtons.entries()) {
      btn.setAttribute("aria-selected", id === strategyId ? "true" : "false");
    }
    renderSelectedStrategyDetail();
  }

  function renderSelectedStrategyDetail() {
    const cur = state.strategies.find((x) => x.id === state.selectedStrategyId) || state.strategies[0];
    if (!cur) return;

    document.getElementById("viz-title").textContent = cur.name;
    document.getElementById("viz-summary").textContent = cur.summary;

    const meta = document.getElementById("viz-meta");
    clear(meta);
    meta.appendChild(el("span", { className: "badge badge-accent", text: cur.origin }));
    meta.appendChild(el("span", { className: "pill", text: `协议: ${cur.protocols.join(", ")}` }));
    meta.appendChild(el("span", { className: "pill", text: `隐蔽度: ${"★".repeat(cur.stealth_rating)}${"☆".repeat(5 - cur.stealth_rating)}` }));
    if (cur.needs_inbound) meta.appendChild(el("span", { className: "pill tone-warn", text: "需入向抓包" }));
    for (const tag of cur.tags || []) {
      meta.appendChild(el("span", { className: "pill", text: `#${tag}` }));
    }

    renderPacketFlowSvg(cur.packet_flow);
    renderPacketInspector(cur.packet_flow);
    document.getElementById("viz-winws1").textContent = cur.winws1_preview || "(仅 winws2 原生)";
    document.getElementById("viz-byedpi").textContent = cur.byedpi_preview || "(UDP 协议无 ByeDPI 等价)";
  }

  /* ---------------- Boundary Radar & Visual TTL Hop Ruler ---------------- */
  function renderBoundary(rep) {
    const vgrid = document.getElementById("boundary-verdicts");
    const ruler = document.getElementById("ttl-ruler");
    const recs = document.getElementById("boundary-recs");
    const tbody = document.getElementById("boundary-tbody");
    clear(vgrid); clear(ruler); clear(recs); clear(tbody);

    if (!rep) {
      ruler.hidden = true;
      vgrid.appendChild(el("div", { className: "muted", text: "尚未运行网络边界测绘，点击右上角「立即测绘当前网络」。" }));
      return;
    }

    const sum = rep.summary;
    const cards = [
      { l: "UDP 边界判定", v: sum.udp_class, s: sum.udp_verdict, t: sum.udp_class === "UDP_OPEN" ? "tone-ok" : "tone-warn" },
      { l: "ICMP 边界判定", v: sum.icmp_class, s: sum.icmp_verdict, t: sum.icmp_class === "ICMP_OPEN" ? "tone-ok" : "tone-warn" },
      { l: "推荐安全 Fake TTL", v: `ip_ttl = ${sum.recommended_fake_ttl}`, s: `最小可达 ${sum.min_working_ttl ?? "未知"} 跳 · 耗时 ${rep.duration_ms}ms`, t: "tone-accent" },
    ];
    for (const c of cards) {
      vgrid.appendChild(el("div", { className: "kpi-card spotlight-card" }, [
        el("div", { className: "kpi-label", text: c.l }),
        el("div", { className: `kpi-val ${c.t}`, text: c.v }),
        el("div", { className: "kpi-sub", text: c.s }),
      ]));
    }

    // Visual TTL Hop Ruler
    const fakeTtl = Number(sum.recommended_fake_ttl) || 3;
    const minTtl = Number(sum.min_working_ttl) || (fakeTtl + 5);
    const maxHop = Math.min(16, Math.max(minTtl + 1, fakeTtl + 4));
    ruler.hidden = false;
    ruler.appendChild(el("div", { className: "ttl-ruler-title", text: `路径跳数标尺（Fake 诱饵将在第 ${fakeTtl} 跳安全消亡，真实报文于 ≥${minTtl} 跳抵达目标）` }));
    const track = el("div", { className: "ttl-track" });
    for (let h = 1; h <= maxHop; h++) {
      const cls = h === fakeTtl ? "ttl-hop is-fake" : (h >= minTtl ? "ttl-hop is-reach" : "ttl-hop");
      const sub = h === fakeTtl ? "诱饵丢弃" : (h === minTtl ? "抵达目标" : (h < fakeTtl ? "穿过DPI" : "路由中转"));
      track.appendChild(el("div", { className: cls }, [
        el("div", { className: "mono", text: `TTL ${h}` }),
        el("div", { text: sub }),
      ]));
    }
    ruler.appendChild(track);

    for (const r of rep.recommendations || []) {
      recs.appendChild(el("div", { className: "rec-item", text: r }));
    }

    const labels = {
      domestic_tls: "国内 TLS (223.5.5.5:443)",
      overseas_tls: "海外 TLS 直连",
      overseas_http: "海外明文 HTTP",
      domestic_udp53: "国内 UDP/53 DNS",
      domestic_udp443_quic: "国内 UDP/443 QUIC",
      overseas_udp53: "海外 UDP/53 DNS",
      overseas_udp443_quic: "海外 UDP/443 QUIC",
      domestic_icmp: "国内 ICMP Echo",
      overseas_icmp: "海外 ICMP Echo",
    };
    for (const [k, name] of Object.entries(labels)) {
      const p = rep.probes?.[k];
      if (!p) continue;
      const targetStr = p.host ? `${p.host}${p.port ? ":" + p.port : ""}` : "-";
      const detail = p.ok ? `${p.rtt_ms ?? "-"} ms` : (p.error || "超时 / 丢弃");
      tbody.appendChild(el("tr", {}, [
        el("td", { text: name }),
        el("td", { className: "mono", text: targetStr }),
        el("td", {}, [el("span", { className: `pill ${p.ok ? "tone-ok" : "tone-err"}`, text: p.ok ? "PASS" : "BLOCKED" })]),
        el("td", { className: "mono", text: detail }),
      ]));
    }
  }

  /* ---------------- Smart Blockcheck Leaderboard ---------------- */
  function renderBench(rep) {
    const status = document.getElementById("bench-status");
    const tbody = document.getElementById("bench-tbody");
    const forgeBtn = document.getElementById("btn-forge-chain");
    clear(tbody);
    if (!rep) {
      status.textContent = "尚未运行策略压测。";
      forgeBtn.disabled = true;
      return;
    }
    status.textContent = `模式: ${rep.mode} · 时间: ${rep.timestamp || "-"} · 目标数: ${rep.targets_tested || 0} ${rep.note ? "· " + rep.note : ""}`;
    state.lastBenchChain = rep.recommended_circular_chain || [];
    forgeBtn.disabled = state.lastBenchChain.length < 2;

    const maxScore = Math.max(100, ...(rep.results || []).map((r) => Number(r.score) || 0));
    for (const r of rep.results || []) {
      const label = r.name || r.id || r.strategy_id || "-";
      const cov = r.coverage_pct !== undefined ? `${r.coverage_pct}% (${r.passed}/${r.total})` : (r.ok ? "OK" : r.error || "FAIL");
      const rtt = r.p50_ms !== undefined && r.p50_ms !== null ? `${r.p50_ms} ms` : (r.rtt_ms ? `${r.rtt_ms} ms` : "-");
      const scNum = Number(r.score);
      const scoreCell = Number.isFinite(scNum)
        ? el("div", { className: "score-bar-wrap" }, [
            el("div", { className: "score-bar" }, [el("div", { className: "score-fill", style: `width:${Math.max(4, Math.min(100, (scNum / maxScore) * 100))}%` })]),
            el("span", { className: "mono", text: String(scNum) }),
          ])
        : el("span", { text: "-" });

      tbody.appendChild(el("tr", {}, [
        el("td", { text: label }),
        el("td", { text: r.origin || r.mode || "-" }),
        el("td", {}, [el("span", { className: `pill ${(r.coverage_pct >= 80 || r.ok) ? "tone-ok" : "tone-warn"}`, text: cov })]),
        el("td", { className: "mono", text: rtt }),
        el("td", {}, [scoreCell]),
      ]));
    }
  }

  /* ---------------- Target Sets Editor ---------------- */
  function renderSets(cfg) {
    document.getElementById("chk-applist").checked = Boolean(cfg.process_filter?.enabled);
    const wrap = document.getElementById("sets-editor");
    clear(wrap);
    for (const s of cfg.sets || []) {
      const chk = el("input", { type: "checkbox", switch: "" });
      chk.checked = Boolean(s.enabled);
      chk.addEventListener("change", () => { s.enabled = chk.checked; });

      const portsInp = el("input", { type: "text", value: s.ports || "" });
      portsInp.addEventListener("input", () => { s.ports = portsInp.value; });

      const modeSel = el("select", {}, [
        el("option", { value: "circular", text: "内核级 circular 自动轮换" }),
        el("option", { value: "single", text: "单策略固定" }),
      ]);
      modeSel.value = s.strategy_mode || "single";
      modeSel.addEventListener("change", () => { s.strategy_mode = modeSel.value; });

      wrap.appendChild(el("div", { className: "set-card" }, [
        el("div", { className: "set-card-head" }, [
          el("div", { className: "pill-row" }, [
            el("strong", { text: s.name }),
            el("span", { className: "pill", text: `${(s.transport || "tcp").toUpperCase()} / ${s.protocol}` }),
          ]),
          chk,
        ]),
        el("div", { className: "form-grid" }, [
          el("label", { className: "field" }, [el("span", { text: "端口范围" }), portsInp]),
          el("label", { className: "field" }, [el("span", { text: "调度模式" }), modeSel]),
        ]),
        el("div", { className: "muted mono", text: `IPSet: ${s.ipset_file || "(未配置)"}` }),
      ]));
    }
  }

  /* ---------------- CF Pool & Time Machine Snapshots ---------------- */
  function renderOps(ov) {
    const tbody = document.getElementById("cf-tbody");
    clear(tbody);
    const poolRows = ov.cf_pool?.pool || [];
    if (!poolRows.length) {
      tbody.appendChild(el("tr", {}, [
        el("td", { colspan: "4", className: "muted", text: "暂无优选数据，点击上方「刷新优选池」开始扫描。" }),
      ]));
    }
    for (const row of poolRows) {
      const ms = Number(row.rtt_ms) || 0;
      const msTone = ms > 0 && ms < 160 ? "tone-ok" : (ms < 260 ? "tone-accent" : "tone-warn");
      tbody.appendChild(el("tr", {}, [
        el("td", { className: "mono", text: row.ip }),
        el("td", {}, [el("span", { className: "pill", text: row.colo || "-" })]),
        el("td", {}, [el("span", { className: `pill mono ${msTone}`, text: `${row.rtt_ms} ms` })]),
        el("td", {}, [el("span", { className: `pill ${row.ws_ok ? "tone-ok" : "tone-warn"}`, text: row.ws_ok ? "WS PASS" : "TRACE" })]),
      ]));
    }

    const sWrap = document.getElementById("snapshots-list");
    clear(sWrap);
    const snaps = ov.snapshots || [];
    if (!snaps.length) {
      sWrap.appendChild(el("div", { className: "muted", text: "暂无历史快照。" }));
      return;
    }
    for (const sn of snaps) {
      sWrap.appendChild(el("div", { className: "snap-card" }, [
        el("div", {}, [
          el("strong", { className: "mono", text: sn.id }),
          el("div", { className: "muted", text: `${sn.created_at} · 策略=${sn.active_strategy} · ${sn.reason}` }),
        ]),
        el("button", {
          type: "button",
          className: "btn btn-secondary btn-sm",
          text: "原子回滚",
          onClick: async () => {
            try {
              await apiPost("/api/snapshots/rollback", { snapshot_id: sn.id });
              showToast(`已原子回滚至快照 ${sn.id}`, "ok");
              await refreshAll();
            } catch (e) { showToast(`回滚失败: ${e.message}`, "err"); }
          },
        }),
      ]));
    }
  }

  /* ---------------- Top-Layer Command Palette (<dialog> per Modern Web Guidance) ---------------- */
  let supportsDisplayTransition;
  function canTransitionDisplay() {
    if (supportsDisplayTransition !== undefined) return supportsDisplayTransition;
    if (!window.CSS?.supports?.("transition-behavior", "allow-discrete") || !document.body) return false;
    const probe = document.createElement("div");
    probe.style.cssText = "transition: display 1s allow-discrete !important; display: block;";
    document.body.appendChild(probe);
    getComputedStyle(probe).display;
    probe.style.display = "none";
    supportsDisplayTransition = getComputedStyle(probe).display === "block";
    probe.remove();
    return supportsDisplayTransition;
  }

  async function closeCmdDialog() {
    const dlg = document.getElementById("cmd-dialog");
    if (!dlg || !dlg.open) return;
    if (!(window.CSS?.supports?.("overlay", "auto") && canTransitionDisplay())) {
      dlg.setAttribute("data-closing", "");
      const anims = dlg.getAnimations({ subtree: true });
      if (anims.length) {
        await Promise.race([Promise.allSettled(anims.map((a) => a.finished)), new Promise((r) => setTimeout(r, 300))]);
      }
      dlg.removeAttribute("data-closing");
    }
    dlg.close();
  }

  function buildCommandItems() {
    const items = [
      { label: "切换到：总览监控", cat: "视图", run: () => activateTabById("tab-overview") },
      { label: "切换到：策略实验室（动态报文模拟）", cat: "视图", run: () => activateTabById("tab-visualizer") },
      { label: "切换到：6 维网络边界雷达", cat: "视图", run: () => activateTabById("tab-boundary") },
      { label: "切换到：智能策略寻优", cat: "视图", run: () => activateTabById("tab-bench") },
      { label: "切换到：节点分流与分组", cat: "视图", run: () => activateTabById("tab-sets") },
      { label: "切换到：CF 优选池与快照", cat: "视图", run: () => activateTabById("tab-ops") },
      { label: "运行全链路 6 阶段自检", cat: "操作", run: () => document.getElementById("btn-run-selfcheck")?.click() },
      { label: "立即测绘 6 维网络边界", cat: "操作", run: () => { activateTabById("tab-boundary"); document.getElementById("btn-run-boundary")?.click(); } },
      { label: "执行仓库零泄露隐私审计", cat: "安全", run: () => document.getElementById("btn-privacy-audit")?.click() },
      { label: "导出 100% 脱敏诊断包", cat: "安全", run: () => document.getElementById("btn-export-sanitized")?.click() },
      { label: "切换浅色 / 深色主题", cat: "外观", run: () => document.getElementById("btn-theme")?.click() },
    ];
    if (hasNativeIpc) {
      items.push({ label: "隐藏主窗口到系统托盘", cat: "窗口", run: () => postIpc("win:hide") });
    }
    for (const s of state.strategies) {
      items.push({
        label: `查看策略：${s.name} (${s.origin})`,
        cat: "策略",
        run: () => {
          activateTabById("tab-visualizer");
          selectStrategy(s.id);
        },
      });
    }
    return items;
  }

  function renderCmdList(query = "") {
    const list = document.getElementById("cmd-list");
    clear(list);
    const q = query.trim().toLowerCase();
    const all = buildCommandItems();
    state.cmdItems = q ? all.filter((x) => `${x.label} ${x.cat}`.toLowerCase().includes(q)) : all.slice(0, 12);
    state.cmdIndex = Math.min(state.cmdIndex, Math.max(0, state.cmdItems.length - 1));

    state.cmdItems.forEach((item, idx) => {
      list.appendChild(el("button", {
        type: "button",
        role: "option",
        className: `cmd-option ${idx === state.cmdIndex ? "active" : ""}`,
        onClick: () => {
          closeCmdDialog();
          item.run();
        },
      }, [
        el("span", { text: item.label }),
        el("span", { className: "cmd-opt-cat", text: item.cat }),
      ]));
    });
  }

  function initCommandPalette() {
    const dlg = document.getElementById("cmd-dialog");
    const inp = document.getElementById("cmd-input");
    const open = () => {
      if (!dlg) return;
      inp.value = "";
      state.cmdIndex = 0;
      renderCmdList("");
      dlg.showModal();
      inp.focus();
    };

    document.getElementById("btn-cmd-palette")?.addEventListener("click", open);
    dlg?.addEventListener("cancel", (e) => { e.preventDefault(); closeCmdDialog(); });
    dlg?.addEventListener("click", (e) => { if (e.target === dlg) closeCmdDialog(); });

    inp?.addEventListener("input", () => {
      state.cmdIndex = 0;
      renderCmdList(inp.value);
    });
    inp?.addEventListener("keydown", (e) => {
      if (e.key === "ArrowDown") {
        e.preventDefault();
        state.cmdIndex = (state.cmdIndex + 1) % Math.max(1, state.cmdItems.length);
        renderCmdList(inp.value);
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        state.cmdIndex = (state.cmdIndex - 1 + Math.max(1, state.cmdItems.length)) % Math.max(1, state.cmdItems.length);
        renderCmdList(inp.value);
      } else if (e.key === "Enter" && state.cmdItems[state.cmdIndex]) {
        e.preventDefault();
        const chosen = state.cmdItems[state.cmdIndex];
        closeCmdDialog();
        chosen.run();
      }
    });

    window.addEventListener("keydown", (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        if (dlg?.open) closeCmdDialog();
        else open();
      }
    });
  }

  /* ---------------- Data Refresh & Actions ---------------- */
  async function refreshAll(silent = false) {
    const refBtn = document.getElementById("btn-refresh");
    if (!silent && refBtn) {
      refBtn.classList.remove("spinning");
      void refBtn.offsetWidth;
      refBtn.classList.add("spinning");
    }
    try {
      const q = state.privacyMode ? "?privacy=1" : "";
      const [ov, stratData] = await Promise.all([apiGet(`/api/overview${q}`), apiGet("/api/strategies")]);
      state.overview = ov;
      const stratChanged = state.strategies.length !== (stratData.strategies || []).length;
      state.strategies = stratData.strategies || [];
      renderOverview(ov);
      if (stratChanged || !state.navButtons.size) buildStrategyList();
      renderBoundary(ov.boundary);
      renderBench(ov.benchmark);
      if (!silent) renderSets(ov.config);
      renderOps(ov);
    } catch (e) {
      if (!silent) showToast(`加载状态失败: ${e.message}`, "err");
    }
  }

  function wireActions() {
    document.getElementById("btn-refresh")?.addEventListener("click", () => refreshAll(false));

    // Privacy Shield Toggle
    const privChk = document.getElementById("chk-privacy");
    if (privChk) {
      if (!("switch" in HTMLInputElement.prototype)) privChk.setAttribute("role", "switch");
      const syncPriv = () => {
        privChk.setAttribute("aria-checked", privChk.checked ? "true" : "false");
        const lbl = document.getElementById("privacy-label");
        if (lbl) lbl.textContent = privChk.checked ? "隐私打码" : "原值显示";
      };
      privChk.checked = state.privacyMode;
      syncPriv();
      privChk.addEventListener("change", async () => {
        state.privacyMode = privChk.checked;
        syncPriv();
        await refreshAll(false);
        showToast(state.privacyMode ? "隐私护盾已开启（IP/域名/本地路径自动脱敏）" : "已显示完整本地配置与真实 IP", "info");
      });
    }

    // Privilege pill -> offer native UAC elevation in desktop mode
    document.getElementById("pill-admin")?.addEventListener("click", () => {
      if (state.overview?.is_admin) {
        showToast("当前已具备管理员权限，支持 WinDivert 内核与隔离压测", "ok");
      } else if (hasNativeIpc) {
        showToast("正在请求以管理员身份重启桌面端…", "info");
        postIpc("app:relaunch-admin");
      } else {
        showToast("请右键托盘图标选择「以管理员身份重启」", "warn");
      }
    });

    // Daemon quick toggle (with Coexistence safety guard!)
    document.getElementById("btn-daemon-toggle")?.addEventListener("click", async () => {
      const ov = state.overview;
      if (!ov) return;
      if (ov.daemon_running) {
        try {
          await apiPost("/api/daemon", { action: "stop" });
          showToast("已停止独立后台抗 DPI 守护", "info");
          await refreshAll(false);
        } catch (e) { showToast(`停止失败: ${e.message}`, "err"); }
      } else if (ov.daemon_state === "COEXIST" || (!ov.daemon_running && ov.legacy_winws)) {
        showToast("当前正与 winws-dpi-shield 零冲突共存，无需重复启动守护", "ok");
      } else {
        try {
          await apiPost("/api/daemon", { action: "start" });
          showToast("已启动独立后台抗 DPI 守护", "ok");
          await refreshAll(false);
        } catch (e) { showToast(`启动失败: ${e.message}`, "err"); }
      }
    });

    // Packet animation pause/play
    const pktAnimBtn = document.getElementById("btn-toggle-pkt-anim");
    pktAnimBtn?.addEventListener("click", () => {
      const paused = document.body.classList.toggle("pkt-paused");
      pktAnimBtn.textContent = paused ? "播放流动画" : "暂停流动画";
    });

    // Segmented Protocol Filter with Spring Sliding Thumb
    const filterBar = document.getElementById("strategy-filters");
    const segThumb = document.getElementById("seg-filter-thumb");
    const segBtns = Array.from(filterBar.querySelectorAll(".seg-btn"));
    segBtns.forEach((chip, idx) => {
      chip.addEventListener("click", () => {
        state.strategyFilter = chip.dataset.filter || "all";
        segBtns.forEach((c) => c.classList.toggle("active", c === chip));
        if (segThumb) segThumb.style.transform = `translateX(${idx * 100}%)`;
        buildStrategyList();
      });
    });

    document.getElementById("btn-privacy-audit")?.addEventListener("click", async () => {
      try {
        const rep = await apiGet("/api/privacy/audit");
        if (rep.ok) showToast(`仓库泄露审计 PASS：已扫描 ${rep.files_scanned} 个跟踪文件，0 泄露`, "ok");
        else showToast(`发现 ${rep.finding_count} 处潜在隐私/IP 泄露`, "warn");
      } catch (e) { showToast(`审计失败: ${e.message}`, "err"); }
    });

    document.getElementById("btn-export-sanitized")?.addEventListener("click", async () => {
      try {
        const res = await fetch("/api/export/sanitized", { credentials: "same-origin" });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const blob = await res.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = "zapret-forge-diagnostics-sanitized.json";
        a.click();
        setTimeout(() => URL.revokeObjectURL(url), 2000);
        showToast("已导出 100% 脱敏诊断包（零真实 IP/域名/凭据）", "ok");
      } catch (e) { showToast(`导出失败: ${e.message}`, "err"); }
    });

    document.getElementById("btn-run-selfcheck")?.addEventListener("click", async (e) => {
      const btn = e.currentTarget;
      setBusy(btn, true);
      try {
        showToast("正在执行 6 阶段全链路融合自检…", "info");
        await apiPost("/api/selfcheck/run", { include_boundary: true, include_bridge: true });
        await pollJob("selfcheck", async (res) => {
          showToast(res?.overall_ok ? "全链路 6 阶段自检全部 PASS！" : "全链路自检完成，请查看详情", res?.overall_ok ? "ok" : "warn");
          await refreshAll(false);
        }, btn);
      } catch (err) { setBusy(btn, false); showToast(`自检启动失败: ${err.message}`, "err"); }
    });

    document.getElementById("btn-test-bridge")?.addEventListener("click", async (e) => {
      const btn = e.currentTarget;
      setBusy(btn, true);
      try {
        const res = await apiPost("/api/bridge/test", {});
        if (res.ok) showToast(`CRLF 桥接自测 PASS · ${res.colo} (${res.rtt_ms}ms)`, "ok");
        else showToast(`CRLF 桥接未通过: ${res.error}`, "warn");
      } catch (err) { showToast(`桥接测试失败: ${err.message}`, "err"); }
      finally { setBusy(btn, false); }
    });

    document.getElementById("btn-copy-cmd")?.addEventListener("click", async () => {
      const txt = document.getElementById("compiled-preview").textContent;
      try { await navigator.clipboard.writeText(txt); showToast("已复制 winws2 编译命令到剪贴板", "ok"); }
      catch { showToast("剪贴板复制失败，请手动选中复制", "warn"); }
    });

    document.getElementById("btn-apply-strategy")?.addEventListener("click", async () => {
      try {
        await apiPost("/api/strategy/apply", { strategy_id: state.selectedStrategyId });
        showToast(`已切换默认策略为 ${state.selectedStrategyId}（已自动快照）`, "ok");
        await refreshAll(false);
      } catch (e) { showToast(`应用失败: ${e.message}`, "err"); }
    });

    document.getElementById("btn-add-circular")?.addEventListener("click", async () => {
      const cur = state.overview?.config?.circular?.strategies || [];
      const next = Array.from(new Set([...cur, state.selectedStrategyId]));
      try {
        await apiPost("/api/strategy/apply", { circular_chain: next, circular_enabled: true });
        showToast(`已加入内核级 circular 链（共 ${next.length} 条）`, "ok");
        await refreshAll(false);
      } catch (e) { showToast(`更新失败: ${e.message}`, "err"); }
    });

    document.getElementById("btn-run-boundary")?.addEventListener("click", async (e) => {
      const btn = e.currentTarget;
      setBusy(btn, true);
      try {
        showToast("正在物理网卡直出测绘 6 维网络边界…", "info");
        await apiPost("/api/boundary/run");
        await pollJob("boundary", async () => {
          showToast("6 维网络边界测绘完成", "ok");
          await refreshAll(false);
        }, btn);
      } catch (err) { setBusy(btn, false); showToast(`测绘失败: ${err.message}`, "err"); }
    });

    document.getElementById("btn-run-bench")?.addEventListener("click", async (e) => {
      const btn = e.currentTarget;
      const mode = document.getElementById("bench-mode").value;
      const trials = Number(document.getElementById("bench-trials").value) || 2;
      const rawLines = document.getElementById("bench-targets").value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
      const targets = rawLines.map((line) => {
        const [host, port, probe_mode = "tls", sni = ""] = line.split(":");
        return { id: `${host}:${port}`, host, port: Number(port || 443), probe_mode, sni, http_host: sni };
      }).filter((t) => t.host && t.port);
      setBusy(btn, true);
      try {
        showToast("Smart Blockcheck 隔离压测已启动…", "info");
        await apiPost("/api/benchmark/run", { mode, trials, targets: targets.length ? targets : null });
        await pollJob("benchmark", async () => {
          showToast("策略矩阵压测完成", "ok");
          await refreshAll(false);
        }, btn);
      } catch (err) { setBusy(btn, false); showToast(`压测失败: ${err.message}`, "err"); }
    });

    document.getElementById("btn-forge-chain")?.addEventListener("click", async () => {
      if (state.lastBenchChain.length < 2) return;
      try {
        await apiPost("/api/strategy/apply", { circular_chain: state.lastBenchChain, circular_enabled: true });
        showToast(`已锻造最优 Circular 链: ${state.lastBenchChain.join(" → ")}`, "ok");
        await refreshAll(false);
      } catch (e) { showToast(`应用失败: ${e.message}`, "err"); }
    });

    document.getElementById("btn-save-sets")?.addEventListener("click", async () => {
      const cfg = state.overview?.config;
      if (!cfg) return;
      cfg.process_filter = cfg.process_filter || {};
      cfg.process_filter.enabled = document.getElementById("chk-applist").checked;
      try {
        await apiPost("/api/sets/update", { sets: cfg.sets, process_filter: cfg.process_filter });
        showToast("分组与进程白名单已保存（已自动快照）", "ok");
        await refreshAll(false);
      } catch (e) { showToast(`保存失败: ${e.message}`, "err"); }
    });

    document.getElementById("btn-import-nodes")?.addEventListener("click", async (e) => {
      const btn = e.currentTarget;
      const text = document.getElementById("nodes-input").value;
      setBusy(btn, true);
      try {
        const res = await apiPost("/api/nodes/import", { text, resolve_dns: true, apply: true });
        document.getElementById("nodes-output").textContent = JSON.stringify({ counts: res.extracted.counts, written: res.written }, null, 2);
        showToast(`成功提取 ${res.extracted.total_nodes} 个节点并分流至 IPSet`, "ok");
        await refreshAll(false);
      } catch (err) { showToast(`导入失败: ${err.message}`, "err"); }
      finally { setBusy(btn, false); }
    });

    document.getElementById("btn-refresh-cf")?.addEventListener("click", async (e) => {
      const btn = e.currentTarget;
      const ws_host = document.getElementById("cf-ws-host").value.trim();
      const ws_path = document.getElementById("cf-ws-path").value.trim() || "/";
      const port = Number(document.getElementById("cf-port").value) || 8880;
      setBusy(btn, true);
      try {
        showToast("正在物理网卡扫描 Cloudflare 多子网…", "info");
        await apiPost("/api/cf-pool/refresh", { ws_host, ws_path, port });
        await pollJob("cf_pool", async () => {
          showToast("CF 优选池刷新完成", "ok");
          await refreshAll(false);
        }, btn);
      } catch (err) { setBusy(btn, false); showToast(`扫描失败: ${err.message}`, "err"); }
    });

    document.getElementById("btn-create-snap")?.addEventListener("click", async () => {
      try {
        await apiPost("/api/snapshots/create", { reason: "manual-ui" });
        showToast("已创建手动配置快照", "ok");
        await refreshAll(false);
      } catch (e) { showToast(`创建失败: ${e.message}`, "err"); }
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    initDesktopChrome();
    initTheme();
    initTabs();
    initCommandPalette();
    wireActions();
    refreshAll(false);

    // Responsive wave redraw + silent 6s live telemetry stream
    const waveBox = document.querySelector(".wave-canvas-box");
    if (waveBox && "ResizeObserver" in window) {
      new ResizeObserver(() => drawLatencyWave()).observe(waveBox);
    }
    setInterval(() => {
      if (!document.hidden) refreshAll(true);
    }, 6000);
  });
})();
