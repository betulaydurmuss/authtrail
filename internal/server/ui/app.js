// Panel controller: data loading, live stream, hash routing and pages.
"use strict";

(() => {
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const reduced = matchMedia("(prefers-reduced-motion: reduce)").matches;

  const SEV = { critical: "#ff3d6e", high: "#ff7a3d", medium: "#ffc247", low: "#5cb8ff", info: "#7d8799" };
  const SEV_ORDER = ["critical", "high", "medium", "low", "info"];
  const KIND = {
    failed: ["#ff5a36", "failed"],
    accepted: ["#2fd4b4", "accepted"],
    invalid_user: ["#a78bff", "invalid"],
    max_attempts: ["#ff3d6e", "max tries"],
    preauth_close: ["#7d8799", "closed"],
    sudo: ["#ffbf4d", "sudo"],
    sudo_fail: ["#ff3d6e", "sudo denied"],
  };

  const token = (() => {
    const q = new URLSearchParams(location.search).get("token");
    try {
      if (q) sessionStorage.setItem("authtrail.token", q);
      return q || sessionStorage.getItem("authtrail.token") || "";
    } catch {
      return q || "";
    }
  })();

  const state = { meta: null, summary: null, findings: [], rules: null, events: [], rate: new Array(36).fill(0) };

  // ---------- helpers ----------
  async function api(path) {
    const u = new URL(path, location.origin);
    if (token) u.searchParams.set("token", token);
    const r = await fetch(u, { headers: { Accept: "application/json" } });
    if (!r.ok) throw new Error(`${path}: ${r.status}`);
    return r.json();
  }

  const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
  const n = v => Number(v || 0).toLocaleString("en-US");
  const when = t => new Date(t).toLocaleString("en-GB", { month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" });
  const clockTime = t => new Date(t).toLocaleTimeString("en-GB");
  const ago = t => {
    const s = Math.max(0, (Date.now() - new Date(t)) / 1000);
    if (s < 60) return `${Math.round(s)}s ago`;
    if (s < 3600) return `${Math.round(s / 60)}m ago`;
    if (s < 86400) return `${Math.round(s / 3600)}h ago`;
    return `${Math.round(s / 86400)}d ago`;
  };
  const dur = ms => {
    const s = Math.round(ms / 1000);
    if (s < 60) return `${s}s`;
    if (s < 3600) return `${Math.floor(s / 60)}m ${s % 60}s`;
    return `${Math.floor(s / 3600)}h ${Math.round((s % 3600) / 60)}m`;
  };
  const sev = s => `<span class="sev" data-c="${SEV[s] || SEV.info}">${esc(s)}</span>`;
  const kind = k => `<span class="kind" data-c="${(KIND[k] || KIND.preauth_close)[0]}">${esc((KIND[k] || [0, k])[1])}</span>`;
  const techLink = t => `<a class="tech" href="#/attack" title="${esc(t.name)}">${esc(t.id)}</a>`;

  // CSP forbids inline style attributes, so dynamic styling goes through
  // data attributes and the CSSOM.
  function hydrate(root) {
    $$("[data-c]", root).forEach(el => el.style.setProperty("--c", el.dataset.c));
    $$("[data-hc]", root).forEach(el => el.style.setProperty("--hc", el.dataset.hc));
    $$("[data-d]", root).forEach(el => el.style.setProperty("--d", el.dataset.d));
    $$("[data-w]", root).forEach(el => { el.style.width = el.dataset.w; });
    $$("[data-h]", root).forEach(el => { el.style.height = el.dataset.h; });
    return root;
  }

  function empty(title, text) {
    return `<div class="empty">
      <svg viewBox="0 0 150 90" fill="none" stroke-linecap="round">
        <path d="M10 70c22-4 30-30 55-34s40 16 75-20" stroke="#ff5a36" stroke-opacity=".35" stroke-width="2" stroke-dasharray="2 7"/>
        <ellipse cx="38" cy="55" rx="5" ry="8" transform="rotate(-25 38 55)" fill="#ff5a36" fill-opacity=".18"/>
        <ellipse cx="64" cy="40" rx="5" ry="8" transform="rotate(-10 64 40)" fill="#ff5a36" fill-opacity=".28"/>
        <ellipse cx="94" cy="38" rx="5" ry="8" transform="rotate(15 94 38)" fill="#ffbf4d" fill-opacity=".35"/>
        <circle cx="128" cy="22" r="9" stroke="#2fd4b4" stroke-width="2"/>
        <path d="m124 22 3 3 6-6" stroke="#2fd4b4" stroke-width="2"/>
      </svg>
      <b>${esc(title)}</b><span>${esc(text)}</span></div>`;
  }

  // ---------- tooltip & toasts ----------
  const tip = {
    el: $("#tip"),
    show(ev, html) {
      this.el.innerHTML = html;
      this.el.classList.add("on");
      const r = this.el.getBoundingClientRect();
      let x = ev.clientX + 14, y = ev.clientY + 14;
      if (x + r.width > innerWidth - 8) x = ev.clientX - r.width - 14;
      if (y + r.height > innerHeight - 8) y = ev.clientY - r.height - 14;
      this.el.style.left = x + "px";
      this.el.style.top = y + "px";
    },
    hide() { this.el.classList.remove("on"); },
  };

  function toast(f) {
    const stack = $("#toasts");
    const a = document.createElement("a");
    a.className = "toast";
    a.href = `#/finding/${encodeURIComponent(f.id)}`;
    a.innerHTML = `<i class="stripe" data-c="${SEV[f.severity]}"></i><div><b>${esc(f.title)}</b> ${sev(f.severity)}<p>${esc(f.summary)}</p></div>`;
    hydrate(a);
    stack.prepend(a);
    while (stack.children.length > 3) stack.lastChild.remove();
    setTimeout(() => { a.classList.add("out"); setTimeout(() => a.remove(), 400); }, 6500);
  }

  // ---------- chrome ----------
  function chrome() {
    const s = state.summary;
    if (!s) return;
    const risk = $("#risk-pill");
    risk.querySelector("b").textContent = s.risk;
    risk.style.setProperty("--rc", s.risk >= 70 ? SEV.critical : s.risk >= 40 ? SEV.high : s.risk >= 15 ? SEV.medium : "#2fd4b4");
    $("#span-chip").textContent = s.events ? `${when(s.from).slice(0, 13)}  to  ${when(s.to).slice(0, 13)}` : "no events yet";
    const urgent = (s.by_severity?.critical || 0) + (s.by_severity?.high || 0);
    $("#nav-findings").textContent = urgent;
    $("#nav-findings").hidden = !urgent;
    if (state.meta) $("#mode").textContent = `${state.meta.mode} · ${state.meta.version}`;
  }

  function rateTick() {
    state.rate.push(0);
    state.rate.shift();
    Viz.sparkline($("#rate-spark"), state.rate, "#2fd4b4");
    const perMin = state.rate.slice(-12).reduce((a, b) => a + b, 0);
    $("#rate-text").textContent = `${perMin} events / min`;
  }

  // ---------- pages ----------
  const pages = {};
  let current = null;

  pages.overview = {
    title: "Overview",
    sub: "Authentication activity, risk and the latest signals",
    render(view) {
      const s = state.summary;
      const bySev = s.by_severity || {};
      const maxSev = Math.max(1, ...SEV_ORDER.map(k => bySev[k] || 0));
      const peak = s.heatmap.flat().reduce((m, v, i) => (v > m.v ? { v, i } : m), { v: -1, i: 0 });
      const days = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
      const hourly = Array.from({ length: 24 }, (_, h) => s.heatmap.reduce((a, row) => a + row[h], 0));
      const busiest = hourly.indexOf(Math.max(...hourly));
      const top = state.findings.slice(0, 4);

      view.innerHTML = `
        <div class="grid g-hero">
          <div class="hero-left">
            <div class="card">
              <div class="card-head"><h2>Risk score</h2><span class="hint">${n(s.findings)} findings</span></div>
              <div class="gauge"><svg id="gauge"></svg>
                <div class="sev-list">${SEV_ORDER.slice(0, 4).map(k => `
                  <div class="sev-row"><span>${k}</span><div class="bar"><span data-c="${SEV[k]}" data-w="${((bySev[k] || 0) / maxSev) * 100}%"></span></div><b>${bySev[k] || 0}</b></div>`).join("")}
                </div>
              </div>
            </div>
            <div class="card">
              <div class="card-head"><h2>Most urgent</h2><a class="hint" href="#/findings">all findings</a></div>
              ${top.length ? top.map(f => `
                <a class="finding-mini" href="#/finding/${encodeURIComponent(f.id)}">
                  <i class="stripe" data-c="${SEV[f.severity]}"></i>
                  <div><div class="ttl">${esc(f.title)}</div><div class="meta">${esc(f.summary)}</div></div>
                  <div class="meta">${ago(f.last)}</div>
                </a>`).join("") : empty("Nothing flagged", "No finding has fired yet.")}
            </div>
          </div>
          <div class="card">
            <div class="card-head"><h2>Threat clock</h2><span class="hint">failed logins by hour of day, every day folded together</span></div>
            <div class="clock-wrap">
              <svg class="clock" id="clock" role="img" aria-label="Failures by hour of day"></svg>
              <div class="clock-legend">
                <div class="legend-item" data-c="#ff5a36"><i data-c="#ff5a36"></i>failed and invalid attempts</div>
                <div class="legend-item dot"><i data-c="#2fd4b4"></i>accepted logins</div>
                <div class="legend-item dot"><i data-c="#ffffff"></i>current hour</div>
                <div class="big-stat"><b>${String(busiest).padStart(2, "0")}:00</b>busiest hour</div>
                <div class="big-stat"><b>${days[Math.floor(peak.i / 24)]} ${String(peak.i % 24).padStart(2, "0")}:00</b>peak window, ${n(peak.v)} failures</div>
                <div class="big-stat"><b>${n(s.unique_sources)}</b>distinct sources</div>
              </div>
            </div>
          </div>
        </div>

        <div class="grid g-kpi mt">
          ${kpi("Failed logins", s.failed, "#ff5a36", "spark-failed", `${n(s.lines)} lines read`)}
          ${kpi("Accepted logins", s.accepted, "#2fd4b4", "spark-accepted", `${n(s.unique_users)} accounts seen`)}
          ${kpi("Invalid users", s.invalid, "#a78bff", "spark-invalid", "names that do not exist")}
          ${kpi("Sources", s.unique_sources, "#ffbf4d", "spark-sources", "top 16 by failures")}
        </div>

        <div class="grid g-2 mt">
          <div class="card">
            <div class="card-head"><h2>Activity</h2><span class="hint"><span class="kind" data-c="#ff5a36">failed</span> <span class="kind" data-c="#2fd4b4">accepted</span></span></div>
            <svg class="chart" id="activity"></svg>
          </div>
          <div class="card">
            <div class="card-head"><h2>Live feed</h2><a class="hint" href="#/events">event log</a></div>
            <div class="feed" id="feed"></div>
          </div>
        </div>`;
      hydrate(view);
      Viz.gauge($("#gauge"), s.risk);
      const stopClock = Viz.clock($("#clock"), hourly, s.accepted_hours, tip);
      const tl = s.timeline || [];
      Viz.sparkline($("#spark-failed"), tl.map(b => b.failed), "#ff5a36");
      Viz.sparkline($("#spark-accepted"), tl.map(b => b.accepted), "#2fd4b4");
      Viz.sparkline($("#spark-invalid"), tl.map(b => b.invalid), "#a78bff");
      Viz.sparkline($("#spark-sources"), (s.sources || []).slice(0, 16).map(x => x.failed + x.invalid), "#ffbf4d", { bars: true });
      Viz.activity($("#activity"), tl, tip);
      const feed = $("#feed");
      feed.innerHTML = state.events.slice(0, 10).map(feedRow).join("");
      hydrate(feed);
      return () => stopClock();
    },
    live(u) {
      const feed = $("#feed");
      if (!feed) return;
      for (const e of u.events) feed.insertAdjacentHTML("afterbegin", feedRow(e));
      while (feed.children.length > 10) feed.lastElementChild.remove();
      hydrate(feed);
    },
  };

  function kpi(label, value, color, id, delta) {
    return `<div class="card kpi"><div class="label"><i data-c="${color}"></i>${label}</div>
      <div class="value">${n(value)}</div><div class="delta">${delta}</div><svg class="spark" id="${id}"></svg></div>`;
  }

  function feedRow(e) {
    const who = e.source ? `${esc(e.user || "?")} <span class="t">from</span> ${esc(e.source)}` : `${esc(e.user)} <span class="t">ran</span> ${esc(e.command || "")}`;
    return `<div class="feed-row"><span class="t">${clockTime(e.time)}</span>${kind(e.kind)}<span>${who}</span></div>`;
  }

  pages.trail = {
    title: "Attack trail",
    sub: "Who is knocking on which account: ribbons scale with attempts, sparks are live events",
    render(view) {
      const s = state.summary;
      const worst = (s.sources || [])[0];
      view.innerHTML = `
        <div class="grid g-trail">
          <div class="card trail-card">
            <div class="trail-top">
              <div class="card-head"><h2>Source to account flow</h2></div>
              <div class="toolbar">
                <span class="legend-item"><i data-c="#ff5a36"></i>failures only</span>
                <span class="legend-item"><i data-c="#ffbf4d"></i>failures then success</span>
                <span class="legend-item"><i data-c="#2fd4b4"></i>clean success</span>
              </div>
            </div>
            <div class="trail-stage"><canvas id="trail" aria-label="Source to account flow"></canvas></div>
          </div>
          <div class="trail-side">
            <div class="card node-card" id="node-card"></div>
            <div class="card">
              <div class="card-head"><h3>Most targeted accounts</h3></div>
              <table class="tbl"><tbody>${(s.users || []).slice(0, 8).map(u => `
                <tr><td>${esc(u.name)}</td><td><div class="minibar"><span data-c="#ff5a36" data-w="${(u.failed / Math.max(1, s.users[0].failed + s.users[0].accepted)) * 100}%"></span><span data-c="#2fd4b4" data-w="${(u.accepted / Math.max(1, s.users[0].failed + s.users[0].accepted)) * 100}%"></span></div></td><td class="num dim">${n(u.sources)} src</td></tr>`).join("")}
              </tbody></table>
            </div>
          </div>
        </div>`;
      $$(".minibar span", view).forEach(el => { el.style.background = el.dataset.c; });
      hydrate(view);
      const card = $("#node-card");
      const showNode = node => {
        if (!node) node = worst ? { side: "L", id: worst.addr } : null;
        if (!node) { card.innerHTML = empty("No sources", "Nothing has connected yet."); return; }
        if (node.side === "L") {
          const src = (s.sources || []).find(x => x.addr === node.id) || { addr: node.id };
          card.innerHTML = `<div class="card-head"><h3>Source</h3>${src.severity ? sev(src.severity) : ""}</div>
            <div class="addr">${esc(src.addr)}</div>
            <dl class="kv mt">
              <dt>failed</dt><dd>${n(src.failed)}</dd><dt>accepted</dt><dd>${n(src.accepted)}</dd>
              <dt>invalid users</dt><dd>${n(src.invalid)}</dd><dt>accounts tried</dt><dd>${n(src.users)}</dd>
              <dt>first seen</dt><dd>${src.first ? when(src.first) : "-"}</dd><dt>last seen</dt><dd>${src.last ? when(src.last) : "-"}</dd>
            </dl>
            <div class="tags mt">${(src.rules || []).map(r => `<span class="tag">${esc(r)}</span>`).join("")}</div>
            <a class="btn mt" href="#/events/${encodeURIComponent(src.addr)}">open its events</a>`;
        } else {
          const u = (s.users || []).find(x => x.name === node.id) || { name: node.id };
          card.innerHTML = `<div class="card-head"><h3>Account</h3></div><div class="addr">${esc(u.name)}</div>
            <dl class="kv mt"><dt>failed</dt><dd>${n(u.failed)}</dd><dt>accepted</dt><dd>${n(u.accepted)}</dd><dt>sources</dt><dd>${n(u.sources)}</dd></dl>`;
        }
        hydrate(card);
      };
      showNode(null);
      const trail = new Viz.Trail($("#trail"), {
        onHover: showNode,
        onSelect: node => { if (node.side === "L") location.hash = `#/events/${encodeURIComponent(node.id)}`; },
      });
      trail.resize();
      trail.setData(s);
      trail.start();
      this.trail = trail;
      return () => trail.stop();
    },
    live(u) {
      for (const e of u.events) if (e.source && e.user) this.trail?.spark(e.source, e.user, e.kind);
    },
    refresh() { this.trail?.setData(state.summary); },
  };

  pages.heatmap = {
    title: "Heatmap",
    sub: "Failed logins by weekday and hour: automated guessing never sleeps",
    render(view) {
      const s = state.summary;
      const days = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
      const max = Math.max(1, ...s.heatmap.flat());
      const cols = Array.from({ length: 24 }, (_, h) => s.heatmap.reduce((a, r) => a + r[h], 0));
      const rows = s.heatmap.map(r => r.reduce((a, b) => a + b, 0));
      const cmax = Math.max(1, ...cols), rmax = Math.max(1, ...rows);
      const cells = s.heatmap.flatMap((r, d) => r.map((v, h) => ({ d, h, v }))).filter(c => c.v).sort((a, b) => b.v - a.v).slice(0, 6);

      let grid = `<div></div>${cols.map((v, h) => `<div class="colbar" data-h="${4 + (v / cmax) * 44}px" title="${v}"></div>`).join("")}<div></div>`;
      grid += `<div></div>${cols.map((_, h) => `<div class="hh">${h % 3 === 0 ? String(h).padStart(2, "0") : ""}</div>`).join("")}<div></div>`;
      s.heatmap.forEach((r, d) => {
        grid += `<div class="hl">${days[d]}</div>`;
        grid += r.map((v, h) => `<div class="cell" data-v="${v}" data-day="${d}" data-hour="${h}" data-hc="${heat(v / max)}" data-d="${((d * 24 + h) * 4) / 1000}s"></div>`).join("");
        grid += `<div class="rowbar" data-w="${(rows[d] / rmax) * 100}%"></div>`;
      });

      view.innerHTML = `
        <div class="card">
          <div class="card-head"><h2>Failures by weekday and hour</h2><div class="ramp">0<span></span>${n(max)}</div></div>
          <div class="heat" id="heat">${grid}</div>
        </div>
        <div class="grid g-2e mt">
          <div class="card"><div class="card-head"><h2>Hottest windows</h2></div>
            ${cells.length ? `<table class="tbl"><tbody>${cells.map(c => `<tr><td>${days[c.d]}</td><td class="mono">${String(c.h).padStart(2, "0")}:00 to ${String(c.h + 1).padStart(2, "0")}:00</td><td><div class="minibar"><span data-c="#ff5a36" data-w="${(c.v / max) * 100}%"></span></div></td><td class="num">${n(c.v)}</td></tr>`).join("")}</tbody></table>` : empty("Quiet week", "No failed logins recorded.")}
          </div>
          <div class="card"><div class="card-head"><h2>Accepted logins by hour</h2><span class="hint">work hours ${state.meta?.config?.work_start ?? 7}:00 to ${state.meta?.config?.work_end ?? 21}:00</span></div>
            <svg class="chart" id="acc-hours"></svg>
          </div>
        </div>`;
      $$(".minibar span", view).forEach(el => { el.style.background = el.dataset.c; });
      hydrate(view);
      $$(".heat .cell", view).forEach(el => {
        el.addEventListener("mousemove", ev => tip.show(ev, `<b>${days[el.dataset.day]} ${String(el.dataset.hour).padStart(2, "0")}:00</b><br>${n(el.dataset.v)} failed logins`));
        el.addEventListener("mouseleave", () => tip.hide());
      });
      const ws = state.meta?.config?.work_start ?? 7, we = state.meta?.config?.work_end ?? 21;
      const acc = s.accepted_hours;
      const el = $("#acc-hours"), w = el.clientWidth || 600, h = 210, amax = Math.max(1, ...acc), bw = (w - 20) / 24;
      el.setAttribute("viewBox", `0 0 ${w} ${h}`);
      el.innerHTML = acc.map((v, i) => {
        const bh = 4 + (v / amax) * (h - 50), off = i < ws || i >= we;
        return `<rect x="${10 + i * bw + 2}" y="${h - 24 - bh}" width="${bw - 4}" height="${bh}" rx="3" fill="${off ? "#ff7a3d" : "#2fd4b4"}" opacity="${v ? 0.9 : 0.15}"><title>${i}:00 ${v} accepted</title></rect>` +
          (i % 3 === 0 ? `<text x="${10 + i * bw + bw / 2}" y="${h - 8}" text-anchor="middle" class="axis">${String(i).padStart(2, "0")}</text>` : "");
      }).join("");
    },
  };

  function heat(t) {
    if (t <= 0) return "#141822";
    const stops = [[0, [74, 31, 26]], [0.35, [255, 90, 54]], [0.7, [255, 191, 77]], [1, [255, 241, 201]]];
    const v = Math.pow(t, 0.6);
    for (let i = 1; i < stops.length; i++) {
      if (v <= stops[i][0]) {
        const [a, ca] = stops[i - 1], [b, cb] = stops[i], k = (v - a) / (b - a);
        return `rgb(${ca.map((c, j) => Math.round(c + (cb[j] - c) * k)).join(",")})`;
      }
    }
    return "rgb(255,241,201)";
  }

  pages.findings = {
    title: "Findings",
    sub: "Every rule hit, worst first, each mapped to an ATT&CK technique",
    floor: "info",
    rule: "",
    q: "",
    render(view, arg) {
      if (arg) this.q = decodeURIComponent(arg);
      const rules = [...new Set(state.findings.map(f => f.rule))].sort();
      view.innerHTML = `
        <div class="toolbar">
          <div class="seg" id="floor">${["info", "low", "medium", "high", "critical"].map(k => `<button data-v="${k}" class="${k === this.floor ? "on" : ""}">${k === "info" ? "all" : k + "+"}</button>`).join("")}</div>
          <select class="input" id="rule"><option value="">every rule</option>${rules.map(r => `<option ${r === this.rule ? "selected" : ""}>${esc(r)}</option>`).join("")}</select>
          <input class="input" id="q" placeholder="filter by source, account or technique" value="${esc(this.q)}">
        </div>
        <div class="card flush"><div class="scroll" id="ftable"></div></div>`;
      $("#floor").addEventListener("click", e => {
        const b = e.target.closest("button");
        if (!b) return;
        this.floor = b.dataset.v;
        $$("#floor button").forEach(x => x.classList.toggle("on", x === b));
        this.table();
      });
      $("#rule").addEventListener("change", e => { this.rule = e.target.value; this.table(); });
      $("#q").addEventListener("input", e => { this.q = e.target.value.trim(); this.table(); });
      this.table();
    },
    table() {
      const floor = SEV_ORDER.indexOf(this.floor);
      const q = this.q.toLowerCase();
      const rows = state.findings.filter(f =>
        SEV_ORDER.indexOf(f.severity) <= floor &&
        (!this.rule || f.rule === this.rule) &&
        (!q || [f.source, ...(f.sources || []), ...(f.users || []), f.technique.id, f.technique.name, f.summary].join(" ").toLowerCase().includes(q)));
      const el = $("#ftable");
      if (!el) return;
      el.innerHTML = rows.length ? `<table class="tbl"><thead><tr><th>Severity</th><th>Finding</th><th>Technique</th><th>Source</th><th class="num">Events</th><th>Last seen</th></tr></thead><tbody>
        ${rows.map(f => `<tr class="click" data-id="${esc(f.id)}">
          <td>${sev(f.severity)}</td>
          <td><b>${esc(f.title)}</b><div class="dim">${esc(f.summary)}</div></td>
          <td>${techLink(f.technique)}<div class="dim">${esc(f.technique.tactic)}</div></td>
          <td class="mono">${esc(f.source || (f.sources ? `${f.sources.length} sources` : "local"))}</td>
          <td class="num">${n(f.count)}</td>
          <td class="dim">${when(f.last)}</td></tr>`).join("")}</tbody></table>` : empty("No findings match", "Loosen the severity floor or clear the filter.");
      hydrate(el);
      $$("tr.click", el).forEach(tr => tr.addEventListener("click", e => { if (!e.target.closest("a")) location.hash = `#/finding/${encodeURIComponent(tr.dataset.id)}`; }));
    },
    refresh() { this.table(); },
  };

  pages.finding = {
    title: "Finding",
    sub: "Evidence, timing and the surrounding events",
    nav: "findings",
    async render(view, id) {
      view.innerHTML = `<div class="card">${empty("Loading", "Fetching the finding.")}</div>`;
      let f;
      try {
        f = await api(`/api/findings/${encodeURIComponent(id)}`);
      } catch {
        view.innerHTML = `<a class="back" href="#/findings">&larr; findings</a><div class="card">${empty("Finding not found", "It may have been recomputed with a new id.")}</div>`;
        return;
      }
      const evidence = new Set(f.evidence);
      const span = new Date(f.last) - new Date(f.first);
      view.innerHTML = `
        <a class="back" href="#/findings">&larr; all findings</a>
        <div class="card">
          <div class="detail-head">
            <div>${sev(f.severity)} <span class="tag">${esc(f.rule)}</span>
              <h2>${esc(f.title)}</h2><p>${esc(f.summary)}</p></div>
            <a class="btn" href="${esc(f.technique_url)}" target="_blank" rel="noopener noreferrer">${esc(f.technique.id)} ${esc(f.technique.name)} &nearr;</a>
          </div>
          <div class="stats4">
            <div class="stat"><span>events</span><b>${n(f.count)}</b></div>
            <div class="stat"><span>first seen</span><b>${when(f.first)}</b></div>
            <div class="stat"><span>last seen</span><b>${when(f.last)}</b></div>
            <div class="stat"><span>duration</span><b>${dur(span)}</b></div>
          </div>
        </div>
        <div class="grid g-2 mt">
          <div class="card"><div class="card-head"><h2>Evidence</h2><span class="hint">${f.evidence.length} of ${n(f.count)} lines</span></div>
            <pre class="evidence">${f.evidence.map(l => `<span class="hl">${esc(l.slice(0, 15))}</span>${esc(l.slice(15))}`).join("\n")}</pre></div>
          <div class="card"><div class="card-head"><h2>Context</h2></div>
            <dl class="kv">
              <dt>tactic</dt><dd>${esc(f.technique.tactic)}</dd>
              <dt>source</dt><dd class="mono">${esc(f.source || "-")}</dd>
              <dt>accounts</dt><dd>${esc((f.users || []).slice(0, 6).join(", ") || "-")}${(f.users || []).length > 6 ? ` +${f.users.length - 6}` : ""}</dd>
              ${f.sources ? `<dt>sources</dt><dd>${f.sources.length}</dd>` : ""}
              <dt>finding id</dt><dd class="mono">${esc(f.id)}</dd>
            </dl>
            ${f.sources ? `<div class="tags mt">${f.sources.slice(0, 18).map(x => `<span class="tag">${esc(x)}</span>`).join("")}</div>` : ""}
          </div>
        </div>
        <div class="card mt"><div class="card-head"><h2>Burst</h2><span class="hint">related events over time, evidence ringed</span></div><svg class="burst" id="burst"></svg></div>
        <div class="card flush mt"><div class="card-head"><h2>Related events</h2><span class="hint">latest ${f.related.length}</span></div>
          <div class="log scroll">${f.related.map(logRow).join("") || empty("No related events", "This finding has no shared source or account.")}</div></div>`;
      hydrate(view);
      // Only the finding's own window, padded, so a burst is not squeezed
      // against unrelated activity from days earlier.
      const pad = Math.max(span, 5 * 60 * 1000);
      const lo = new Date(f.first) - pad, hi = +new Date(f.last) + pad;
      Viz.burst($("#burst"), f.related.filter(e => { const t = +new Date(e.time); return t >= lo && t <= hi; }).reverse(), evidence);
    },
  };

  pages.sources = {
    title: "Sources",
    sub: "Remote addresses ranked by their worst finding, then by failures",
    q: "",
    render(view) {
      view.innerHTML = `
        <div class="toolbar"><input class="input" id="sq" placeholder="filter addresses" value="${esc(this.q)}">
          <span class="chip">${n(state.summary.unique_sources)} sources, top ${state.summary.sources.length} shown</span></div>
        <div class="card flush"><div class="scroll" id="stable"></div></div>`;
      $("#sq").addEventListener("input", e => { this.q = e.target.value.trim(); this.table(); });
      this.table();
    },
    table() {
      const el = $("#stable");
      if (!el) return;
      const list = (state.summary.sources || []).filter(s => !this.q || s.addr.includes(this.q));
      const max = Math.max(1, ...list.map(s => s.failed + s.accepted + s.invalid));
      el.innerHTML = list.length ? `<table class="tbl"><thead><tr><th>Address</th><th>Worst</th><th>Attempts</th><th class="num">Failed</th><th class="num">Accepted</th><th class="num">Invalid</th><th class="num">Accounts</th><th>Active</th><th>Rules</th></tr></thead><tbody>
        ${list.map(s => `<tr class="click" data-addr="${esc(s.addr)}">
          <td class="mono">${esc(s.addr)}</td><td>${s.severity ? sev(s.severity) : `<span class="dim">-</span>`}</td>
          <td><div class="minibar"><span data-c="#ff5a36" data-w="${(s.failed / max) * 100}%"></span><span data-c="#a78bff" data-w="${(s.invalid / max) * 100}%"></span><span data-c="#2fd4b4" data-w="${(s.accepted / max) * 100}%"></span></div></td>
          <td class="num">${n(s.failed)}</td><td class="num">${n(s.accepted)}</td><td class="num">${n(s.invalid)}</td><td class="num">${n(s.users)}</td>
          <td class="dim">${dur(new Date(s.last) - new Date(s.first))}<div>${ago(s.last)}</div></td>
          <td><div class="tags">${(s.rules || []).map(r => `<span class="tag">${esc(r)}</span>`).join("")}</div></td></tr>`).join("")}</tbody></table>` : empty("No sources", "Nothing matches that filter.");
      $$(".minibar span", el).forEach(x => { x.style.background = x.dataset.c; });
      hydrate(el);
      $$("tr.click", el).forEach(tr => tr.addEventListener("click", () => { location.hash = `#/events/${encodeURIComponent(tr.dataset.addr)}`; }));
    },
    refresh() { this.table(); },
  };

  pages.attack = {
    title: "ATT&CK",
    sub: "Techniques the logs gave evidence for, laid out by tactic",
    render(view) {
      const hits = new Map((state.summary.techniques || []).map(t => [t.id, t]));
      const rulesBy = new Map();
      for (const r of state.rules.rules) rulesBy.set(r.technique.id, [...(rulesBy.get(r.technique.id) || []), r.name]);
      view.innerHTML = `
        <div class="card">
          <div class="card-head"><h2>Enterprise matrix, authentication slice</h2><span class="hint">tinted cells have at least one finding</span></div>
          <div class="matrix">${state.rules.tactics.map(tac => {
            const techs = state.rules.techniques.filter(t => t.tactic === tac);
            const hot = techs.some(t => hits.get(t.id)?.count);
            return `<div class="tactic"><h3 class="${hot ? "hot" : ""}">${esc(tac)}</h3>${techs.map(t => {
              const h = hits.get(t.id);
              return `<a class="tcell ${h?.count ? "hit" : ""}" ${h?.count ? `data-c="${SEV[h.severity]}"` : ""} href="#/findings/${encodeURIComponent(t.id)}">
                <span class="id">${esc(t.id)}</span><span class="nm">${esc(t.name.replace(/^[^:]+: /, ""))}</span>
                <span class="ct">${h?.count ? `${h.count} finding${h.count > 1 ? "s" : ""}, worst ${h.severity}` : "no evidence"}</span>
                <span class="rules">${(rulesBy.get(t.id) || []).map(r => `<span class="tag">${esc(r)}</span>`).join("")}</span></a>`;
            }).join("")}</div>`;
          }).join("")}</div>
        </div>`;
      hydrate(view);
    },
    refresh() { if (current === this) render(); },
  };

  function logRow(e, fresh) {
    const who = e.source ? `<a class="src" href="#/events/${encodeURIComponent(e.source)}">${esc(e.source)}</a>` : `<span class="dim">${esc(e.host)}</span>`;
    return `<div class="log-row ${fresh ? "fresh" : ""}"><span class="dim">${when(e.time)}</span>${kind(e.kind)}${who}<span class="raw" title="${esc(e.raw)}">${esc(e.raw.replace(/^.*?\]: /, ""))}</span></div>`;
  }

  pages.events = {
    title: "Event log",
    sub: "Parsed authentication events, newest first, streaming live",
    kind: "",
    paused: false,
    async render(view, arg) {
      this.source = arg ? decodeURIComponent(arg) : "";
      view.innerHTML = `
        <div class="toolbar">
          <div class="seg" id="kinds">${[["", "all"], ["failed", "failed"], ["accepted", "accepted"], ["invalid_user", "invalid"], ["sudo", "sudo"]].map(([k, l]) => `<button data-v="${k}" class="${k === this.kind ? "on" : ""}">${l}</button>`).join("")}</div>
          ${this.source ? `<span class="chip">source <b class="mono">${esc(this.source)}</b> <a href="#/events">&times;</a></span>` : ""}
          <button class="btn" id="pause">${this.paused ? "resume" : "pause"} stream</button>
        </div>
        <div class="card flush"><div class="log scroll" id="log"></div></div>`;
      $("#kinds").addEventListener("click", e => {
        const b = e.target.closest("button");
        if (!b) return;
        this.kind = b.dataset.v;
        $$("#kinds button").forEach(x => x.classList.toggle("on", x === b));
        this.load();
      });
      $("#pause").addEventListener("click", e => { this.paused = !this.paused; e.target.textContent = `${this.paused ? "resume" : "pause"} stream`; });
      await this.load();
    },
    async load() {
      const q = new URLSearchParams({ limit: 400 });
      if (this.kind) q.set("kind", this.kind);
      if (this.source) q.set("source", this.source);
      const evs = await api(`/api/events?${q}`);
      const el = $("#log");
      if (!el) return;
      el.innerHTML = evs.length ? evs.map(e => logRow(e)).join("") : empty("No events", "Nothing matches this filter yet.");
      hydrate(el);
    },
    live(u) {
      const el = $("#log");
      if (!el || this.paused) return;
      const match = u.events.filter(e => (!this.kind || e.kind === this.kind) && (!this.source || e.source === this.source));
      if (!match.length) return;
      if (el.querySelector(".empty")) el.innerHTML = "";
      for (const e of match) el.insertAdjacentHTML("afterbegin", logRow(e, true));
      while (el.children.length > 400) el.lastElementChild.remove();
      hydrate(el);
    },
  };

  pages.about = {
    title: "About",
    sub: "What this instance reads and how it decides",
    render(view) {
      const m = state.meta, c = m.config || {};
      const gap = v => (typeof v === "number" ? dur(v / 1e6) : v);
      view.innerHTML = `
        <div class="grid g-2">
          <div class="card prose">
            <h2>authtrail</h2>
            <p>authtrail reads OpenSSH and sudo lines from <code>auth.log</code>, <code>secure</code> or a short-format journal export, groups them into bursts per source and per account, and raises findings that map to MITRE ATT&amp;CK techniques. It is passive: it never sends traffic anywhere, and the panel listens on loopback unless started with <code>-allow-remote</code>.</p>
            <p>Findings are recomputed whenever new lines arrive. A finding's id is derived from its rule, source, accounts and first timestamp, so links stay stable while a burst grows.</p>
            <h2>This instance</h2>
            <dl class="kv"><dt>version</dt><dd>${esc(m.version)}</dd><dt>mode</dt><dd>${esc(m.mode)}</dd><dt>started</dt><dd>${when(m.started)}</dd><dt>inputs</dt><dd>${esc((m.inputs || []).join(", ") || "-")}</dd><dt>lines read</dt><dd>${n(state.summary.lines)}</dd><dt>events kept</dt><dd>${n(state.summary.events)}</dd></dl>
          </div>
          <div class="card">
            <div class="card-head"><h2>Thresholds</h2></div>
            <dl class="kv">
              <dt>burst gap</dt><dd>${gap(c.gap)}</dd><dt>lookback before a success</dt><dd>${gap(c.lookback)}</dd>
              <dt>brute force at</dt><dd>${c.brute_failures} failures</dd><dt>spraying at</dt><dd>${c.spray_users} accounts</dd>
              <dt>enumeration at</dt><dd>${c.enum_invalid} invalid names</dd><dt>distributed at</dt><dd>${c.distributed_sources} sources</dd>
              <dt>failures before a win</dt><dd>${c.failures_before_win}</dd><dt>work hours</dt><dd>${c.work_start}:00 to ${c.work_end}:00</dd>
            </dl>
          </div>
        </div>
        <div class="card flush mt"><div class="card-head"><h2>Rules</h2></div>
          <table class="tbl"><thead><tr><th>Rule</th><th>Technique</th><th>Tactic</th><th>Fires when</th></tr></thead><tbody>
          ${state.rules.rules.map(r => `<tr><td class="mono">${esc(r.name)}</td><td>${techLink(r.technique)} <span class="dim">${esc(r.technique.name)}</span></td><td class="dim">${esc(r.technique.tactic)}</td><td>${esc(r.describe)}</td></tr>`).join("")}
          </tbody></table></div>`;
      hydrate(view);
    },
  };

  // ---------- routing ----------
  let cleanup = null;

  async function render() {
    const [, name = "overview", ...rest] = location.hash.replace(/^#/, "").split("/");
    const page = pages[name] || pages.overview;
    const arg = rest.join("/");
    if (cleanup) { cleanup(); cleanup = null; }
    tip.hide();
    current = page;
    const navName = page.nav || (pages[name] ? name : "overview");
    $$(".nav a").forEach(a => a.classList.toggle("active", a.dataset.page === navName));
    $("#page-title").textContent = page.title;
    $("#page-sub").textContent = page.sub;
    document.title = `${page.title} · authtrail`;
    const view = $("#view");
    view.style.animation = "none";
    view.offsetHeight;
    view.style.animation = "";
    const out = await page.render(view, arg);
    if (typeof out === "function") cleanup = out;
  }

  // ---------- data & live stream ----------
  let refreshTimer = 0;
  function scheduleRefresh() {
    if (refreshTimer) return;
    refreshTimer = setTimeout(async () => {
      refreshTimer = 0;
      try {
        [state.summary, state.findings] = await Promise.all([api("/api/summary"), api("/api/findings")]);
        chrome();
        current?.refresh?.();
      } catch { /* the next update retries */ }
    }, 1500);
  }

  function connect() {
    const live = $("#live");
    const url = new URL("/api/stream", location.origin);
    if (token) url.searchParams.set("token", token);
    const es = new EventSource(url);
    es.addEventListener("hello", () => { live.className = "live on"; live.lastElementChild.textContent = "live"; });
    es.addEventListener("update", ev => {
      const u = JSON.parse(ev.data);
      state.events.unshift(...u.events.slice().reverse());
      state.events.length = Math.min(state.events.length, 500);
      state.rate[state.rate.length - 1] += u.events.length;
      current?.live?.(u);
      for (const f of u.new_findings || []) if (f.severity === "critical" || f.severity === "high") toast(f);
      scheduleRefresh();
    });
    es.onerror = () => { live.className = "live off"; live.lastElementChild.textContent = "reconnecting"; };
  }

  async function boot() {
    try {
      [state.meta, state.summary, state.findings, state.rules, state.events] = await Promise.all([
        api("/api/meta"), api("/api/summary"), api("/api/findings"), api("/api/rules"), api("/api/events?limit=60"),
      ]);
    } catch (err) {
      $("#view").innerHTML = `<div class="card">${empty("Cannot reach the API", String(err.message).includes("401") ? "This panel needs its token: open the URL printed by authtrail serve." : String(err.message))}</div>`;
      return;
    }
    chrome();
    window.addEventListener("hashchange", render);
    await render();
    connect();
    rateTick();
    setInterval(rateTick, 5000);
  }

  boot();
})();
