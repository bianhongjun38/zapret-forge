/* zapret-forge Zero-Dependency Safe DOM Client
 * Strict DOM safety: creates all HTML & SVG elements via createElement/createElementNS + textContent.
 * Zero scroll-jump architecture: sidebar list DOM is preserved across selections.
 */
(() => {
  "use strict";

  const SVG_NS = "http://www.w3.org/2000/svg";
  const csrfToken = document.querySelector('meta[name="forge-token"]')?.getAttribute("content") || "";

  const state = {
    overview: null,
    strategies: [],
    strategyFilter: "all",
    selectedStrategyId: "campus_syndata_badseq",
    selectedPacketSeq: null,
    lastBenchChain: [],
    themeMode: "system",
    privacyMode: true,
    navButtons: new Map(),
  };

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

  let toastTimer = null;
  function showToast(msg) {
    const bar = document.getElementById("toast-bar");
    bar.textContent = msg;
    bar.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { bar.hidden = true; }, 3500);
  }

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

  async function pollJob(jobName, onDone) {
    for (let i = 0; i < 90; i++) {
      await new Promise((r) => setTimeout(r, 700));
      const { jobs } = await apiGet("/api/jobs");
      const job = jobs?.[jobName];
      if (!job) break;
      if (job.status === "done") {
        onDone(job.result);
        return;
      }
      if (job.status === "error") {
        showToast(`任务失败: ${job.error}`);
        return;
      }
    }
    showToast(`任务 ${jobName} 等待超时，请稍后刷新状态。`);
  }

  /* ---------------- Accessible Tabs + Find-in-Page beforematch ---------------- */
  function initTabs() {
    const tablist = document.getElementById("main-tablist");
    const tabs = Array.from(tablist.querySelectorAll('[role="tab"]'));
    const panels = tabs.map((t) => document.getElementById(t.dataset.panel));

    function activate(tab, moveFocus = false) {
      for (let i = 0; i < tabs.length; i++) {
        const active = tabs[i] === tab;
        tabs[i].setAttribute("aria-selected", active ? "true" : "false");
        tabs[i].tabIndex = active ? 0 : -1;
        if (active) {
          panels[i].removeAttribute("hidden");
          panels[i].tabIndex = 0;
        } else {
          panels[i].hidden = "until-found";
          panels[i].removeAttribute("tabindex");
        }
      }
      if (moveFocus) tab.focus({ preventScroll: true });
    }

    tabs.forEach((tab) => {
      tab.addEventListener("click", () => activate(tab, false));
      tab.addEventListener("keydown", (e) => {
        const idx = tabs.indexOf(tab);
        if (e.key === "ArrowRight") { e.preventDefault(); activate(tabs[(idx + 1) % tabs.length], true); }
        else if (e.key === "ArrowLeft") { e.preventDefault(); activate(tabs[(idx - 1 + tabs.length) % tabs.length], true); }
        else if (e.key === "Home") { e.preventDefault(); activate(tabs[0], true); }
        else if (e.key === "End") { e.preventDefault(); activate(tabs[tabs.length - 1], true); }
      });
    });

    panels.forEach((panel, i) => {
      panel.addEventListener("beforematch", () => activate(tabs[i], false));
    });
  }

  /* ---------------- Theme Toggle ---------------- */
  function initTheme() {
    const btn = document.getElementById("btn-theme");
    const modes = ["system", "dark", "light"];
    const labels = { system: "主题: 跟随系统", dark: "主题: 深色", light: "主题: 浅色" };
    btn.addEventListener("click", () => {
      const next = modes[(modes.indexOf(state.themeMode) + 1) % modes.length];
      state.themeMode = next;
      if (next === "system") document.documentElement.removeAttribute("data-theme");
      else document.documentElement.setAttribute("data-theme", next);
      btn.textContent = labels[next];
    });
  }

  /* ---------------- Overview ---------------- */
  function renderOverview(ov) {
    document.getElementById("app-version").textContent = `v${ov.version}`;

    const nicPill = document.getElementById("pill-nic");
    clear(nicPill);
    nicPill.className = `pill ${ov.physical_source_ip ? "tone-ok" : "tone-warn"}`;
    nicPill.appendChild(el("span", { className: "dot", "aria-hidden": "true" }));
    nicPill.appendChild(el("span", { text: `物理网卡: ${ov.physical_source_ip || "未检测到"}` }));

    const admPill = document.getElementById("pill-admin");
    admPill.textContent = ov.is_admin ? "管理员 (WinDivert 隔离压测可用)" : "普通权限 (ByeDPI 隔离压测可用)";
    admPill.className = `pill ${ov.is_admin ? "tone-ok" : "tone-warn"}`;

    const kpis = document.getElementById("overview-kpis");
    clear(kpis);
    const tel = ov.telemetry;
    const leg = ov.legacy_winws;
    const bnd = ov.boundary?.summary;
    const legOk = leg ? Object.values(leg.targets || {}).filter((x) => x.state === "OK").length : 0;
    const legTot = leg ? Object.keys(leg.targets || {}).length : 0;
    const cards = [
      {
        label: "守护状态",
        val: tel ? tel.state : (leg ? `联动运行 (${leg.version} ${leg.engine})` : "待机 / 仅控制台"),
        sub: tel
          ? `引擎: ${tel.primary_engine} · 宏观轮换 ${tel.macro_rotations} 次`
          : (leg ? `实时监控 ${legOk}/${legTot} OK · 轮换 ${leg.rotations ?? 0} 次 · 更新于 ${leg.updated_at}` : "可直接在页面跑全链路自检与策略压测"),
        tone: (tel?.state === "HEALTHY" || (leg && legOk === legTot && legTot > 0)) ? "tone-ok" : "",
      },
      {
        label: "当前活跃策略",
        val: ov.config.active_strategy,
        sub: ov.config.circular_enabled
          ? `内核 circular 已启用 (${(ov.config.circular?.strategies || []).length} 策略自动轮换)`
          : "单策略固定模式",
        tone: "",
      },
      {
        label: "UDP / ICMP 边界",
        val: bnd ? `${bnd.udp_class} / ${bnd.icmp_class}` : "未测绘",
        sub: bnd ? `推荐 Fake TTL=${bnd.recommended_fake_ttl} (最小可达=${bnd.min_working_ttl ?? "?"} 跳)` : "前往「6 维边界测绘」约 5 秒识别",
        tone: bnd?.udp_class === "L4_UDP_DROP" ? "tone-warn" : (bnd?.udp_class === "UDP_OPEN" ? "tone-ok" : ""),
      },
      {
        label: "CF 优选池 / 快照",
        val: `${ov.cf_pool?.pool?.length || 0} IP / ${ov.snapshots?.length || 0} 快照`,
        sub: ov.cf_pool?.updated_at ? `CF 更新于 ${ov.cf_pool.updated_at}` : "支持多子网 WS 实测与秒级回滚",
        tone: "",
      },
    ];
    for (const c of cards) {
      kpis.appendChild(
        el("div", { className: "kpi-card" }, [
          el("div", { className: "kpi-label", text: c.label }),
          el("div", { className: `kpi-val ${c.tone}`, text: c.val }),
          el("div", { className: "kpi-sub", text: c.sub }),
        ])
      );
    }

    const circBadge = document.getElementById("circular-badge");
    circBadge.textContent = ov.config.circular_enabled ? "Lua circular: ON" : "Lua circular: OFF";
    circBadge.className = `badge ${ov.config.circular_enabled ? "tone-ok" : ""}`;

    const engList = document.getElementById("engines-list");
    clear(engList);
    const procMap = ov.running_processes || {};
    const engDefs = [
      ["winws2", "winws2.exe (zapret2 v1.0.9 Lua 内核)", "winws2.exe"],
      ["winws", "winws.exe (zapret v72.13 降级内核)", "winws.exe"],
      ["byedpi", "ciadpi.exe (ByeDPI L7 正交用户态)", "ciadpi.exe"],
      ["spoofdpi", "spoofdpi.exe (SpoofDPI Go 用户态)", "spoofdpi.exe"],
    ];
    for (const [key, label, img] of engDefs) {
      const info = ov.engines_available?.[key] || {};
      const procs = procMap[img] || [];
      const runningTxt = procs.length ? `运行中 PID=${procs.map((p) => p.pid).join(",")}` : "未运行";
      engList.appendChild(
        el("div", { className: "engine-row" }, [
          el("div", {}, [
            el("strong", { text: label }),
            el("div", { className: "muted", text: info.exe || "" }),
          ]),
          el("div", { className: "pill-row" }, [
            el("span", {
              className: `pill ${info.available ? "tone-ok" : "tone-warn"}`,
              text: info.available ? "二进制就绪" : "未放置",
            }),
            el("span", {
              className: `pill ${procs.length ? "tone-ok" : ""}`,
              text: runningTxt,
            }),
          ]),
        ])
      );
    }

    const rotBox = document.getElementById("kernel-rotations");
    const events = tel?.kernel_rotations || [];
    rotBox.textContent = events.length
      ? events.map((e) => `[${e.ts}] host=${e.host} 策略 ${e.from} -> ${e.to}/${e.total}`).join("\n")
      : "暂无内核轮换事件（当前连接稳定或守护尚未启动）。";

    const preview = document.getElementById("compiled-preview");
    preview.textContent = ov.compile_error
      ? `编译提示: ${ov.compile_error}`
      : `winws2.exe ${ov.compiled_winws2_preview}`;

    const scWrap = document.getElementById("selfcheck-summary");
    if (scWrap) {
      clear(scWrap);
      if (leg) {
        const targetsStr = Object.entries(leg.targets || {})
          .map(([k, v]) => `${k}:${v.state}(${v.ms ?? "-"}ms)`)
          .join(" · ");
        scWrap.appendChild(
          el("div", { className: "engine-row" }, [
            el("div", {}, [
              el("strong", { text: `已联动本机 winws 守护 (${leg.version} · ${leg.engine})` }),
              el("div", { className: "muted", text: targetsStr || "暂无目标数据" }),
            ]),
            el("span", {
              className: `pill ${legOk === legTot && legTot > 0 ? "tone-ok" : "tone-warn"}`,
              text: `${legOk}/${legTot} OK`,
            }),
          ])
        );
      }
      const sc = ov.selfcheck;
      if (sc && Array.isArray(sc.checks)) {
        for (const item of sc.checks) {
          const detail = item.stage === "live_canaries"
            ? `金丝雀 ${item.passed}/${item.total} OK${item.byedpi_orthogonal ? ` · ByeDPI=${item.byedpi_orthogonal.ok ? item.byedpi_orthogonal.rtt_ms + "ms" : "FAIL"}` : ""}`
            : item.stage === "crlf_bridge_selftest"
              ? (item.result?.ok ? `200 OK · colo=${item.result.colo} · ${item.result.rtt_ms}ms` : (item.result?.error || "SKIP"))
              : item.stage === "network_boundary"
                ? `${item.summary?.udp_class} / ${item.summary?.icmp_class} · Fake TTL=${item.summary?.recommended_fake_ttl}`
                : item.stage === "compiler_dryrun"
                  ? `winws2(${item.details?.winws2_arg_count || 0} args, circular=${item.details?.winws2_circular}, allproto=${item.details?.winws2_allproto})`
                  : item.stage;
          scWrap.appendChild(
            el("div", { className: "engine-row" }, [
              el("div", {}, [
                el("strong", { text: item.stage }),
                el("div", { className: "muted", text: detail }),
              ]),
              el("span", {
                className: `pill ${item.ok ? "tone-ok" : "tone-err"}`,
                text: item.ok ? "PASS" : "FAIL",
              }),
            ])
          );
        }
      } else if (!leg) {
        scWrap.appendChild(el("div", { className: "muted", text: "点击右侧「运行全链路自检」对配置、二进制、金丝雀、CRLF 桥接与 6 维网络边界进行一次完整验活。" }));
      }
    }
  }

  /* ---------------- Fluid 3-Lane SVG Packet Flow Visualizer (Zero Clipping!) ---------------- */
  function renderPacketFlowSvg(flow) {
    const wrap = document.getElementById("viz-canvas-wrap");
    clear(wrap);
    const packets = flow.packets || [];
    const rowH = 58;
    const headerH = 52;
    const width = 880;
    const height = headerH + Math.max(1, packets.length) * rowH + 18;

    const svg = svgEl("svg", {
      viewBox: `0 0 ${width} ${height}`,
      preserveAspectRatio: "xMidYMin meet",
      role: "img",
      "aria-label": `${flow.strategy_id} 报文发送时序图`,
    });

    // Subtle column lane backgrounds
    const lanes = [
      { x: 105, label: "本机 winws2", color: "var(--accent)" },
      { x: 455, label: "校园网 / ISP DPI 中间盒", color: "var(--warn)" },
      { x: 775, label: "目标服务器 / VPS", color: "var(--ok)" },
    ];
    for (const lane of lanes) {
      svg.appendChild(svgEl("rect", {
        x: lane.x - 90, y: 8, width: 180, height: 30, rx: 8,
        fill: "var(--surface)", stroke: lane.color, "stroke-width": 1.5,
      }));
      svg.appendChild(svgEl("text", {
        x: lane.x, y: 27, "text-anchor": "middle",
        fill: "var(--text)", "font-size": 12.5, "font-weight": 700,
      }, lane.label));
      svg.appendChild(svgEl("line", {
        x1: lane.x, y1: 40, x2: lane.x, y2: height - 8,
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
          x: 24, y: y - 16, width: 356, height: 30, rx: 7,
          fill: "var(--surface)", stroke: "var(--accent)", "stroke-dasharray": "4 3", "stroke-width": 1.3,
        }));
        g.appendChild(svgEl("text", {
          x: 36, y: y + 3, fill: "var(--text)", "font-size": 11.5, "font-weight": 700,
        }, truncate(`#${pkt.seq} [${pkt.flags}] ${pkt.label}`, 42)));
        g.appendChild(svgEl("text", {
          x: 396, y: y + 3, fill: "var(--muted)", "font-size": 11,
        }, truncate(pkt.detail, 54)));
        svg.appendChild(g);
        return;
      }

      // Wire trajectory line
      const startX = 112;
      const endX = pkt.dropped_before_server ? 575 : 764;
      g.appendChild(svgEl("line", {
        x1: startX, y1: y, x2: endX, y2: y,
        stroke: color, "stroke-width": isFake ? 2 : 2.4,
        "stroke-dasharray": isFake ? "7 4" : "none",
      }));

      // Endpoint marker (Drop badge cleanly inside viewBox vs Arrival arrowhead)
      if (pkt.dropped_before_server) {
        g.appendChild(svgEl("rect", {
          x: endX + 6, y: y - 12, width: 122, height: 24, rx: 6,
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
        g.appendChild(svgEl("circle", { cx: 775, cy: y, r: 4, fill: "var(--ok)" }));
      }

      // DPI intersection node
      g.appendChild(svgEl("circle", {
        cx: 455, cy: y, r: 4.5,
        fill: isFake ? "var(--fake)" : "var(--surface)",
        stroke: color, "stroke-width": 2,
      }));

      // Compact Packet Pill cleanly between Client and DPI
      g.appendChild(svgEl("rect", {
        class: "pkt-box",
        x: 122, y: y - 16, width: 312, height: 24, rx: 6,
        fill: "var(--surface)", stroke: color, "stroke-width": 1.3,
      }));
      g.appendChild(svgEl("text", {
        x: 132, y: y - 0.5, fill: "var(--text)", "font-size": 11.2, "font-weight": 700,
      }, truncate(`#${pkt.seq} [${pkt.flags}] ${pkt.label}`, 36)));

      // Crisp short fooling pill below line (full details live in Packet Inspector cards!)
      const foolTxt = (pkt.fooling && pkt.fooling.length) ? pkt.fooling.join(" · ") : pkt.detail;
      g.appendChild(svgEl("text", {
        x: 124, y: y + 21, fill: "var(--muted)", "font-size": 10.5,
      }, truncate(foolTxt, 56)));

      svg.appendChild(g);
    });

    wrap.appendChild(svg);
  }

  function highlightInspector(seq) {
    const cards = document.querySelectorAll("#packet-inspector .pkt-card");
    cards.forEach((c) => c.classList.toggle("active", Number(c.dataset.seq) === seq));
  }

  function renderPacketInspector(flow) {
    const grid = document.getElementById("packet-inspector");
    clear(grid);
    for (const pkt of flow.packets || []) {
      const card = el("div", {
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
      ]);
      grid.appendChild(card);
    }
  }

  /* Build sidebar list ONLY when data or filter changes (NEVER on item click -> zero scroll jump!) */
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
    // Update aria-selected in place without touching DOM structure or scrollTop!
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
    if (cur.needs_inbound) meta.appendChild(el("span", { className: "pill tone-warn", text: "需 --wf-tcp-in 入向抓包" }));
    for (const tag of cur.tags || []) {
      meta.appendChild(el("span", { className: "pill", text: `#${tag}` }));
    }

    renderPacketFlowSvg(cur.packet_flow);
    renderPacketInspector(cur.packet_flow);
    document.getElementById("viz-winws1").textContent = cur.winws1_preview || "(仅 winws2 原生)";
    document.getElementById("viz-byedpi").textContent = cur.byedpi_preview || "(UDP 协议无 ByeDPI 等价)";
  }

  /* ---------------- Boundary Lab ---------------- */
  function renderBoundary(rep) {
    const vgrid = document.getElementById("boundary-verdicts");
    const recs = document.getElementById("boundary-recs");
    const tbody = document.getElementById("boundary-tbody");
    clear(vgrid); clear(recs); clear(tbody);

    if (!rep) {
      vgrid.appendChild(el("div", { className: "muted", text: "尚未运行网络边界测绘，点击右上角「立即测绘当前网络」。" }));
      return;
    }

    const sum = rep.summary;
    const cards = [
      { l: "UDP 边界判定", v: sum.udp_class, s: sum.udp_verdict, t: sum.udp_class === "UDP_OPEN" ? "tone-ok" : "tone-warn" },
      { l: "ICMP 边界判定", v: sum.icmp_class, s: sum.icmp_verdict, t: sum.icmp_class === "ICMP_OPEN" ? "tone-ok" : "tone-warn" },
      { l: "路径跳数 & Fake TTL", v: `ip_ttl=${sum.recommended_fake_ttl}`, s: `最小可达 TTL=${sum.min_working_ttl ?? "未知"} 跳 · 耗时 ${rep.duration_ms}ms`, t: "tone-ok" },
    ];
    for (const c of cards) {
      vgrid.appendChild(el("div", { className: "kpi-card" }, [
        el("div", { className: "kpi-label", text: c.l }),
        el("div", { className: `kpi-val ${c.t}`, text: c.v }),
        el("div", { className: "kpi-sub", text: c.s }),
      ]));
    }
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
        el("td", { "data-label": "探测项", text: name }),
        el("td", { "data-label": "目标", text: targetStr }),
        el("td", { "data-label": "结果" }, [
          el("span", { className: `pill ${p.ok ? "tone-ok" : "tone-err"}`, text: p.ok ? "PASS" : "BLOCKED" }),
        ]),
        el("td", { "data-label": "耗时 / 细节", text: detail }),
      ]));
    }
  }

  /* ---------------- Smart Blockcheck ---------------- */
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
    status.textContent = `模式: ${rep.mode} | 时间: ${rep.timestamp || "-"} | 目标数: ${rep.targets_tested || 0} ${rep.note ? "| " + rep.note : ""}`;
    state.lastBenchChain = rep.recommended_circular_chain || [];
    forgeBtn.disabled = state.lastBenchChain.length < 2;

    for (const r of rep.results || []) {
      const label = r.name || r.id || r.strategy_id || "-";
      const cov = r.coverage_pct !== undefined ? `${r.coverage_pct}% (${r.passed}/${r.total})` : (r.ok ? "OK" : r.error || "FAIL");
      const rtt = r.p50_ms !== undefined && r.p50_ms !== null ? `${r.p50_ms} ms` : (r.rtt_ms ? `${r.rtt_ms} ms` : "-");
      const score = r.score !== undefined ? String(r.score) : "-";
      tbody.appendChild(el("tr", {}, [
        el("td", { "data-label": "策略", text: label }),
        el("td", { "data-label": "来源", text: r.origin || r.mode || "-" }),
        el("td", { "data-label": "覆盖率" }, [
          el("span", { className: `pill ${(r.coverage_pct >= 80 || r.ok) ? "tone-ok" : "tone-warn"}`, text: cov }),
        ]),
        el("td", { "data-label": "P50 延迟", text: rtt }),
        el("td", { "data-label": "综合评分", text: score }),
      ]));
    }
  }

  /* ---------------- Target Sets Editor ---------------- */
  function renderSets(cfg) {
    document.getElementById("chk-applist").checked = Boolean(cfg.process_filter?.enabled);
    const wrap = document.getElementById("sets-editor");
    clear(wrap);
    for (const s of cfg.sets || []) {
      const chk = el("input", { type: "checkbox" });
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
        el("label", { className: "checkbox-label" }, [
          chk,
          el("strong", { text: `${s.name} (${s.id})` }),
          el("span", { className: "pill", text: `${(s.transport || "tcp").toUpperCase()} / ${s.protocol}` }),
        ]),
        el("div", { className: "form-grid" }, [
          el("label", { className: "field" }, [el("span", { text: "端口范围" }), portsInp]),
          el("label", { className: "field" }, [el("span", { text: "调度模式" }), modeSel]),
        ]),
        el("div", { className: "muted", text: `IPSet: ${s.ipset_file || "(未配置)"}` }),
      ]));
    }
  }

  /* ---------------- CF Pool & Snapshots ---------------- */
  function renderOps(ov) {
    const tbody = document.getElementById("cf-tbody");
    clear(tbody);
    const poolRows = ov.cf_pool?.pool || [];
    if (!poolRows.length) {
      tbody.appendChild(el("tr", {}, [
        el("td", { colspan: "4", className: "muted", text: "暂无优选数据，点击上方「刷新 CF 优选池」开始扫描。" }),
      ]));
    }
    for (const row of poolRows) {
      tbody.appendChild(el("tr", {}, [
        el("td", { "data-label": "IP", text: row.ip }),
        el("td", { "data-label": "POP", text: row.colo }),
        el("td", { "data-label": "延迟", text: `${row.rtt_ms} ms` }),
        el("td", { "data-label": "WS 校验" }, [
          el("span", { className: `pill ${row.ws_ok ? "tone-ok" : "tone-warn"}`, text: row.ws_ok ? "PASS" : "TRACE" }),
        ]),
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
          el("strong", { text: sn.id }),
          el("div", { className: "muted", text: `${sn.created_at} · 策略=${sn.active_strategy} · 原因=${sn.reason}` }),
        ]),
        el("button", {
          type: "button",
          className: "btn btn-secondary",
          text: "回滚到此版本",
          onClick: async () => {
            try {
              await apiPost("/api/snapshots/rollback", { snapshot_id: sn.id });
              showToast(`已原子回滚至快照 ${sn.id}`);
              await refreshAll();
            } catch (e) { showToast(`回滚失败: ${e.message}`); }
          },
        }),
      ]));
    }
  }

  async function refreshAll() {
    try {
      const q = state.privacyMode ? "?privacy=1" : "";
      const [ov, stratData] = await Promise.all([apiGet(`/api/overview${q}`), apiGet("/api/strategies")]);
      state.overview = ov;
      state.strategies = stratData.strategies || [];
      renderOverview(ov);
      buildStrategyList();
      renderBoundary(ov.boundary);
      renderBench(ov.benchmark);
      renderSets(ov.config);
      renderOps(ov);
    } catch (e) {
      showToast(`加载状态失败: ${e.message}`);
    }
  }

  function wireActions() {
    document.getElementById("btn-refresh").addEventListener("click", refreshAll);

    const privChk = document.getElementById("chk-privacy");
    if (privChk) {
      if (!("switch" in HTMLInputElement.prototype)) {
        privChk.setAttribute("role", "switch");
      }
      const syncPrivLabel = () => {
        privChk.setAttribute("aria-checked", privChk.checked ? "true" : "false");
        const lbl = document.getElementById("privacy-label");
        if (lbl) lbl.textContent = privChk.checked ? "隐私打码: 开" : "隐私打码: 关";
      };
      privChk.checked = state.privacyMode;
      syncPrivLabel();
      privChk.addEventListener("change", async () => {
        state.privacyMode = privChk.checked;
        syncPrivLabel();
        await refreshAll();
        showToast(state.privacyMode ? "已开启隐私打码（IP/域名/本地路径自动脱敏）" : "已显示完整本地配置与真实 IP");
      });
    }

    const auditBtn = document.getElementById("btn-privacy-audit");
    if (auditBtn) {
      auditBtn.addEventListener("click", async () => {
        try {
          const rep = await apiGet("/api/privacy/audit");
          if (rep.ok) showToast(`仓库泄露审计 PASS：已扫描 ${rep.files_scanned} 个跟踪文件，0 泄露！`);
          else showToast(`警告：发现 ${rep.finding_count} 处潜在隐私/IP 泄露，请运行 forge.py privacy-audit 查看`);
        } catch (e) { showToast(`审计失败: ${e.message}`); }
      });
    }

    const exportBtn = document.getElementById("btn-export-sanitized");
    if (exportBtn) {
      exportBtn.addEventListener("click", async () => {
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
          showToast("已导出 100% 脱敏诊断包（不含真实 IP、域名或凭据）");
        } catch (e) { showToast(`导出失败: ${e.message}`); }
      });
    }

    const scBtn = document.getElementById("btn-run-selfcheck");
    if (scBtn) {
      scBtn.addEventListener("click", async () => {
        try {
          showToast("正在运行 6 阶段全链路融合自检（约 6 秒）…");
          await apiPost("/api/selfcheck/run", { include_boundary: true, include_bridge: true });
          await pollJob("selfcheck", async (res) => {
            showToast(res?.overall_ok ? "全链路自检全部 PASS！" : "全链路自检完成，请查看异常项。");
            await refreshAll();
          });
        } catch (e) { showToast(`自检启动失败: ${e.message}`); }
      });
    }

    const brBtn = document.getElementById("btn-test-bridge");
    if (brBtn) {
      brBtn.addEventListener("click", async () => {
        try {
          showToast("正在测试本地 RFC 7230 CRLF 桥接…");
          const res = await apiPost("/api/bridge/test", {});
          if (res.ok) showToast(`CRLF 桥接自测 PASS: colo=${res.colo} (${res.rtt_ms}ms)`);
          else showToast(`CRLF 桥接自测未通过: ${res.error}`);
        } catch (e) { showToast(`桥接测试失败: ${e.message}`); }
      });
    }

    // Strategy protocol filter chips
    const filterBar = document.getElementById("strategy-filters");
    filterBar.querySelectorAll(".chip").forEach((chip) => {
      chip.addEventListener("click", () => {
        state.strategyFilter = chip.dataset.filter || "all";
        filterBar.querySelectorAll(".chip").forEach((c) => c.classList.toggle("active", c === chip));
        buildStrategyList();
      });
    });

    document.getElementById("btn-copy-cmd").addEventListener("click", async () => {
      const txt = document.getElementById("compiled-preview").textContent;
      try { await navigator.clipboard.writeText(txt); showToast("已复制 winws2 编译命令"); }
      catch { showToast("剪贴板复制失败，请手动选中复制"); }
    });

    document.getElementById("btn-apply-strategy").addEventListener("click", async () => {
      try {
        await apiPost("/api/strategy/apply", { strategy_id: state.selectedStrategyId });
        showToast(`已将 ${state.selectedStrategyId} 设为默认策略（已自动快照）`);
        await refreshAll();
      } catch (e) { showToast(`应用失败: ${e.message}`); }
    });

    document.getElementById("btn-add-circular").addEventListener("click", async () => {
      const cur = state.overview?.config?.circular?.strategies || [];
      const next = Array.from(new Set([...cur, state.selectedStrategyId]));
      try {
        await apiPost("/api/strategy/apply", { circular_chain: next, circular_enabled: true });
        showToast(`已加入内核级 circular 链（共 ${next.length} 条策略）`);
        await refreshAll();
      } catch (e) { showToast(`更新失败: ${e.message}`); }
    });

    document.getElementById("btn-run-boundary").addEventListener("click", async () => {
      try {
        showToast("正在物理网卡直出测绘 6 维网络边界（约 5 秒）…");
        await apiPost("/api/boundary/run");
        await pollJob("boundary", async () => {
          showToast("网络边界测绘完成！");
          await refreshAll();
        });
      } catch (e) { showToast(`测绘失败: ${e.message}`); }
    });

    document.getElementById("btn-run-bench").addEventListener("click", async () => {
      const mode = document.getElementById("bench-mode").value;
      const trials = Number(document.getElementById("bench-trials").value) || 2;
      const rawLines = document.getElementById("bench-targets").value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
      const targets = rawLines.map((line) => {
        const [host, port, probe_mode = "tls", sni = ""] = line.split(":");
        return { id: `${host}:${port}`, host, port: Number(port || 443), probe_mode, sni, http_host: sni };
      }).filter((t) => t.host && t.port);
      try {
        showToast("Smart Blockcheck 隔离压测已启动…");
        await apiPost("/api/benchmark/run", { mode, trials, targets: targets.length ? targets : null });
        await pollJob("benchmark", async () => {
          showToast("策略压测完成！");
          await refreshAll();
        });
      } catch (e) { showToast(`压测失败: ${e.message}`); }
    });

    document.getElementById("btn-forge-chain").addEventListener("click", async () => {
      if (state.lastBenchChain.length < 2) return;
      try {
        await apiPost("/api/strategy/apply", { circular_chain: state.lastBenchChain, circular_enabled: true });
        showToast(`已锻造最优 Circular 链: ${state.lastBenchChain.join(" → ")}`);
        await refreshAll();
      } catch (e) { showToast(`应用失败: ${e.message}`); }
    });

    document.getElementById("btn-save-sets").addEventListener("click", async () => {
      const cfg = state.overview?.config;
      if (!cfg) return;
      cfg.process_filter = cfg.process_filter || {};
      cfg.process_filter.enabled = document.getElementById("chk-applist").checked;
      try {
        await apiPost("/api/sets/update", { sets: cfg.sets, process_filter: cfg.process_filter });
        showToast("分组与进程白名单已保存（已自动快照）");
        await refreshAll();
      } catch (e) { showToast(`保存失败: ${e.message}`); }
    });

    document.getElementById("btn-import-nodes").addEventListener("click", async () => {
      const text = document.getElementById("nodes-input").value;
      try {
        const res = await apiPost("/api/nodes/import", { text, resolve_dns: true, apply: true });
        document.getElementById("nodes-output").textContent = JSON.stringify({ counts: res.extracted.counts, written: res.written }, null, 2);
        showToast(`成功解析 ${res.extracted.total_nodes} 个节点并分流至 IPSet`);
        await refreshAll();
      } catch (e) { showToast(`导入失败: ${e.message}`); }
    });

    document.getElementById("btn-refresh-cf").addEventListener("click", async () => {
      const ws_host = document.getElementById("cf-ws-host").value.trim();
      const ws_path = document.getElementById("cf-ws-path").value.trim() || "/";
      const port = Number(document.getElementById("cf-port").value) || 8880;
      try {
        showToast("正在物理网卡扫描 Cloudflare 多子网…");
        await apiPost("/api/cf-pool/refresh", { ws_host, ws_path, port });
        await pollJob("cf_pool", async () => {
          showToast("CF 优选池更新完成！");
          await refreshAll();
        });
      } catch (e) { showToast(`扫描失败: ${e.message}`); }
    });

    document.getElementById("btn-create-snap").addEventListener("click", async () => {
      try {
        await apiPost("/api/snapshots/create", { reason: "manual-ui" });
        showToast("已创建手动配置快照");
        await refreshAll();
      } catch (e) { showToast(`创建失败: ${e.message}`); }
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    initTabs();
    initTheme();
    wireActions();
    refreshAll();
  });
})();
